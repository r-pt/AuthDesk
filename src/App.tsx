// [ENC-HEX::727074:67616d:726f64]
import React, { useState, useEffect, useCallback, useRef } from "react";
import { PaletteView } from "./components/PaletteView";
import { LockScreen } from "./components/LockScreen";
import { useAutoLock } from "./hooks/useAutoLock";
import {
  VaultStatusDto,
  ThemeMode,
  Language,
  AppSettingsDto,
  DEFAULT_APP_SETTINGS,
  normalizeAppSettings,
  normalizeWindowMode,
  extractLegacyLocalStorageSettings,
  clearLegacyLocalStorageSettings,
} from "./types";
import "./styles/global.css";

const THEMES: ThemeMode[] = ["dark", "light", "coffee"];

export const App: React.FC = () => {
  const [appSettings, setAppSettings] = useState<AppSettingsDto>(DEFAULT_APP_SETTINGS);
  const appSettingsRef = useRef<AppSettingsDto>(appSettings);
  appSettingsRef.current = appSettings;

  const [vaultStatus, setVaultStatus] = useState<VaultStatusDto | null>(null);
  const [resetBackupNotice, setResetBackupNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadAppSettings = useCallback(async () => {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const remote = await invoke<AppSettingsDto>("get_app_settings");
      const normalized = normalizeAppSettings(remote);
      const { migrated, hasLegacyKeys } = extractLegacyLocalStorageSettings(normalized);
      if (hasLegacyKeys) {
        const persisted = await invoke<AppSettingsDto>("update_app_settings", {
          settings: migrated,
        });
        clearLegacyLocalStorageSettings();
        setAppSettings(normalizeAppSettings(persisted));
      } else {
        setAppSettings(normalized);
      }
    } catch (e) {
      console.error("Failed to load app settings", e);
    }
  }, []);

  const updateAppSettings = useCallback(
    async (next: AppSettingsDto): Promise<AppSettingsDto> => {
      const normalized = normalizeAppSettings(next);
      const { invoke } = await import("@tauri-apps/api/core");
      const persisted = await invoke<AppSettingsDto>("update_app_settings", {
        settings: normalized,
      });
      const resolved = normalizeAppSettings(persisted);
      setAppSettings(resolved);
      return resolved;
    },
    []
  );

  const syncAppSettings = useCallback((next: AppSettingsDto) => {
    setAppSettings(normalizeAppSettings(next));
  }, []);

  const handleToggleWindowMode = useCallback(async () => {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const updated = await invoke<AppSettingsDto>("toggle_window_mode");
      setAppSettings(normalizeAppSettings(updated));
    } catch (e) {
      console.error("Failed to toggle window mode", e);
    }
  }, []);

  const handleMinimizeWindow = useCallback(async () => {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("minimize_window");
    } catch (e) {
      console.error("Failed to minimize window", e);
    }
  }, []);

  const cycleTheme = useCallback(() => {
    const prev = appSettingsRef.current;
    const nextTheme =
      THEMES[(THEMES.indexOf(prev.appearance.theme) + 1) % THEMES.length];
    const updated: AppSettingsDto = {
      ...prev,
      appearance: {
        ...prev.appearance,
        theme: nextTheme,
      },
    };
    setAppSettings(updated);
    void updateAppSettings(updated).catch((err) => {
      console.error("Failed to persist theme", err);
      setAppSettings(prev);
    });
  }, [updateAppSettings]);

  const toggleLang = useCallback(() => {
    const prev = appSettingsRef.current;
    const nextLang: Language = prev.appearance.lang === "es" ? "en" : "es";
    const updated: AppSettingsDto = {
      ...prev,
      appearance: {
        ...prev.appearance,
        lang: nextLang,
      },
    };
    setAppSettings(updated);
    void updateAppSettings(updated).catch((err) => {
      console.error("Failed to persist language", err);
      setAppSettings(prev);
    });
  }, [updateAppSettings]);

  const refreshVaultStatus = useCallback(async () => {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const status = await invoke<VaultStatusDto>("get_vault_status");
      setVaultStatus(status);
    } catch {
      setVaultStatus({
        initialized: false,
        locked: true,
        account_count: 0,
        pin_available: false,
        pin_enabled: false,
        pin_attempts_remaining: null,
        passwordless: false,
      });
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    Promise.all([loadAppSettings(), refreshVaultStatus()]).finally(() => {
      if (!cancelled) {
        setLoading(false);
      }
    });

    window.addEventListener("focus", refreshVaultStatus);

    let unlistenFocus: (() => void) | undefined;
    let unlistenStatus: (() => void) | undefined;
    let unlistenSettings: (() => void) | undefined;

    (async () => {
      try {
        const webviewModule = await import("@tauri-apps/api/webviewWindow");
        if (webviewModule.getCurrentWebviewWindow) {
          const win = webviewModule.getCurrentWebviewWindow();
          const uFocus = await win.listen("tauri://focus", refreshVaultStatus);
          if (cancelled) {
            uFocus();
          } else {
            unlistenFocus = uFocus;
          }

          const uStatus = await win.listen("vault-status-changed", refreshVaultStatus);
          if (cancelled) {
            uStatus();
          } else {
            unlistenStatus = uStatus;
          }

          const uSettings = await win.listen("app-settings-changed", () => {
            void loadAppSettings();
          });
          if (cancelled) {
            uSettings();
          } else {
            unlistenSettings = uSettings;
          }
        }
      } catch {}
    })();

    return () => {
      cancelled = true;
      window.removeEventListener("focus", refreshVaultStatus);
      if (unlistenFocus) unlistenFocus();
      if (unlistenStatus) unlistenStatus();
      if (unlistenSettings) unlistenSettings();
    };
  }, [refreshVaultStatus, loadAppSettings]);

  const isUnlocked = Boolean(vaultStatus?.initialized && !vaultStatus?.locked);
  const canLock = Boolean(
    vaultStatus?.initialized && (!vaultStatus?.passwordless || vaultStatus?.pin_enabled)
  );

  useAutoLock({
    enabled: isUnlocked && canLock,
  });

  const handleVaultUnlocked = useCallback(() => {
    setResetBackupNotice(null);
    void refreshVaultStatus();
  }, [refreshVaultStatus]);

  const handleManualLock = useCallback(async () => {
    if (!canLock) {
      return;
    }
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("lock_vault");
    } catch {}
    await refreshVaultStatus();
  }, [canLock, refreshVaultStatus]);

  const theme = appSettings.appearance.theme;
  const lang = appSettings.appearance.lang;
  const windowMode = normalizeWindowMode(appSettings.window.mode);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  return (
    <div
      className="palette-container"
      data-theme={theme}
      data-window-mode={windowMode}
      data-normal-decorations={String(appSettings.window.normal_decorations)}
    >
      {loading ? (
        <div className="skeleton-loading-view">
          <div className="skeleton-spinner" />
        </div>
      ) : !vaultStatus?.initialized || vaultStatus.locked ? (
        <LockScreen
          initialized={vaultStatus?.initialized ?? false}
          accountCount={vaultStatus?.account_count ?? 0}
          pinAvailable={vaultStatus?.pin_available ?? false}
          pinEnabled={vaultStatus?.pin_enabled ?? false}
          pinAttemptsRemaining={vaultStatus?.pin_attempts_remaining ?? null}
          passwordless={vaultStatus?.passwordless ?? false}
          resetBackupNotice={resetBackupNotice}
          windowMode={windowMode}
          normalDecorations={appSettings.window.normal_decorations}
          onToggleWindowMode={handleToggleWindowMode}
          onMinimizeWindow={handleMinimizeWindow}
          onVaultStatusChanged={refreshVaultStatus}
          theme={theme}
          lang={lang}
          onCycleTheme={cycleTheme}
          onToggleLang={toggleLang}
          onSuccess={handleVaultUnlocked}
        />
      ) : (
        <PaletteView
          theme={theme}
          lang={lang}
          windowMode={windowMode}
          normalDecorations={appSettings.window.normal_decorations}
          appSettings={appSettings}
          onUpdateSettings={updateAppSettings}
          onSyncSettings={syncAppSettings}
          onReloadSettings={loadAppSettings}
          onToggleWindowMode={handleToggleWindowMode}
          onMinimizeWindow={handleMinimizeWindow}
          pinAvailable={vaultStatus?.pin_available ?? false}
          pinEnabled={vaultStatus?.pin_enabled ?? false}
          onCycleTheme={cycleTheme}
          onLock={canLock ? handleManualLock : undefined}
          onVaultStatusChanged={refreshVaultStatus}
          onVaultReset={(backupPath) => {
            setResetBackupNotice(backupPath);
          }}
        />
      )}
    </div>
  );
};

export default App;
