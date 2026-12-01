// [ENC-B64::cnB0|Z2Ft|cm9k]
import React, { useState, useEffect, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getTranslation, Language } from "../i18n";
import { AppSettingsDto, SettingsTab, VaultStatusDto } from "../types";
import { DragBar } from "./DragBar";
import { BrandLogo } from "./BrandLogo";
import {
  IconClose,
  IconDatabase,
  IconLayout,
  IconLock,
  IconPalette,
} from "./Icons";
import { SettingsFeedback, SettingsFeedbackBanner } from "./settings/SettingsFeedbackBanner";
import { SecurityTab } from "./settings/SecurityTab";
import { WindowStartupTab } from "./settings/WindowStartupTab";
import { AppearanceTab } from "./settings/AppearanceTab";
import { DataBackupTab } from "./settings/DataBackupTab";

interface SettingsModalProps {
  isOpen: boolean;
  initialTab?: SettingsTab;
  onClose: () => void;
  lang: Language;
  appSettings: AppSettingsDto;
  onUpdateSettings: (next: AppSettingsDto) => Promise<AppSettingsDto>;
  onSyncSettings: (next: AppSettingsDto) => void;
  onReloadSettings?: () => Promise<void>;
  pinAvailable: boolean;
  pinEnabled: boolean;
  onVaultStatusChanged: () => void;
  onVaultReset?: (backupPath: string | null) => void;
  onAccountsChanged?: () => void;
  onRefreshAccounts?: () => void;
}

export const SettingsModal: React.FC<SettingsModalProps> = ({
  isOpen,
  initialTab = "security",
  onClose,
  lang,
  appSettings,
  onUpdateSettings,
  onSyncSettings,
  onReloadSettings,
  pinAvailable,
  pinEnabled,
  onVaultStatusChanged,
  onVaultReset,
  onAccountsChanged,
  onRefreshAccounts,
}) => {
  const t = getTranslation(lang);
  const [activeTab, setActiveTab] = useState<SettingsTab>(initialTab);
  const [vaultStatus, setVaultStatus] = useState<VaultStatusDto | null>(null);
  const [loadFeedback, setLoadFeedback] = useState<SettingsFeedback | null>(null);

  const notifyAccountsChanged = useCallback(() => {
    if (onAccountsChanged) {
      onAccountsChanged();
    } else if (onRefreshAccounts) {
      onRefreshAccounts();
    }
  }, [onAccountsChanged, onRefreshAccounts]);

  const loadStatus = useCallback(async () => {
    try {
      const status = await invoke<VaultStatusDto>("get_vault_status");
      setVaultStatus(status);
      setLoadFeedback(null);
    } catch (err) {
      setLoadFeedback({ message: String(err), type: "error" });
    }
  }, []);

  useEffect(() => {
    if (!isOpen) {
      invoke("set_suppress_auto_hide", { suppressed: false }).catch(() => {});
      return;
    }

    setActiveTab(initialTab);
    setLoadFeedback(null);
    invoke("set_suppress_auto_hide", { suppressed: true }).catch(() => {});
    void loadStatus();
    if (onReloadSettings) {
      void onReloadSettings();
    }

    return () => {
      invoke("set_suppress_auto_hide", { suppressed: false }).catch(() => {});
    };
  }, [isOpen, initialTab, loadStatus, onReloadSettings]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return (
    <div className="settings-modal-backdrop" onClick={onClose}>
      <div className="settings-modal-dialog" onClick={(e) => e.stopPropagation()}>
        <DragBar />

        <div className="settings-header">
          <div className="brand-mark" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <BrandLogo size={22} />
            <span>{t.settingsTitle}</span>
          </div>
          <button
            type="button"
            className="theme-toggle"
            onClick={onClose}
            title={t.closeButton}
            aria-label={t.closeButton}
          >
            <IconClose size={16} />
          </button>
        </div>

        <div className="settings-tabs-bar">
          <button
            type="button"
            className={`settings-tab-btn ${activeTab === "security" ? "active" : ""}`}
            onClick={() => setActiveTab("security")}
          >
            <IconLock size={13} />
            <span>{t.tabSecurity}</span>
          </button>
          <button
            type="button"
            className={`settings-tab-btn ${activeTab === "window" ? "active" : ""}`}
            onClick={() => setActiveTab("window")}
          >
            <IconLayout size={13} />
            <span>{t.tabWindow}</span>
          </button>
          <button
            type="button"
            className={`settings-tab-btn ${activeTab === "appearance" ? "active" : ""}`}
            onClick={() => setActiveTab("appearance")}
          >
            <IconPalette size={13} />
            <span>{t.tabAppearance}</span>
          </button>
          <button
            type="button"
            className={`settings-tab-btn ${activeTab === "data" ? "active" : ""}`}
            onClick={() => setActiveTab("data")}
          >
            <IconDatabase size={13} />
            <span>{t.tabData}</span>
          </button>
        </div>

        <div className="settings-body">
          <SettingsFeedbackBanner
            feedback={loadFeedback}
            onDismiss={() => setLoadFeedback(null)}
            dismissLabel={t.dismissButton}
          />

          {activeTab === "security" && (
            <SecurityTab
              lang={lang}
              appSettings={appSettings}
              onUpdateSettings={onUpdateSettings}
              vaultStatus={vaultStatus}
              pinAvailable={pinAvailable}
              pinEnabled={pinEnabled}
              onVaultStatusChanged={onVaultStatusChanged}
              onReloadStatus={loadStatus}
            />
          )}

          {activeTab === "window" && (
            <WindowStartupTab
              lang={lang}
              appSettings={appSettings}
              onUpdateSettings={onUpdateSettings}
              onSyncSettings={onSyncSettings}
            />
          )}

          {activeTab === "appearance" && (
            <AppearanceTab
              lang={lang}
              appSettings={appSettings}
              onUpdateSettings={onUpdateSettings}
            />
          )}

          {activeTab === "data" && (
            <DataBackupTab
              lang={lang}
              vaultStatus={vaultStatus}
              pinEnabled={pinEnabled}
              onVaultStatusChanged={onVaultStatusChanged}
              onReloadStatus={loadStatus}
              onAccountsChanged={notifyAccountsChanged}
              onCloseAfterReset={(backupPath) => {
                if (onVaultReset) {
                  onVaultReset(backupPath);
                }
                onVaultStatusChanged();
                onClose();
              }}
            />
          )}
        </div>
      </div>
    </div>
  );
};
