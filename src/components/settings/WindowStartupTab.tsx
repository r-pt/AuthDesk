// [ENC-B64::cnB0|Z2Ft|cm9k]
import React, { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getTranslation, Language } from "../../i18n";
import {
  AppSettingsDto,
  AutostartStatusDto,
  ShortcutStatusDto,
  WindowMode,
  PopupSizePreset,
  normalizeWindowMode,
  normalizePopupSize,
  normalizeAppSettings,
} from "../../types";
import { IconCheck, IconCopy } from "../Icons";
import { SettingsFeedback, SettingsFeedbackBanner } from "./SettingsFeedbackBanner";

interface WindowStartupTabProps {
  lang: Language;
  appSettings: AppSettingsDto;
  onUpdateSettings: (next: AppSettingsDto) => Promise<AppSettingsDto>;
  onSyncSettings: (next: AppSettingsDto) => void;
}

export const WindowStartupTab: React.FC<WindowStartupTabProps> = ({
  lang,
  appSettings,
  onUpdateSettings,
  onSyncSettings,
}) => {
  const t = getTranslation(lang);
  const [autostartStatus, setAutostartStatus] = useState<AutostartStatusDto | null>(null);
  const [shortcutStatus, setShortcutStatus] = useState<ShortcutStatusDto | null>(null);
  const [isUpdatingAutostart, setIsUpdatingAutostart] = useState(false);
  const [isUpdatingShortcut, setIsUpdatingShortcut] = useState(false);
  const [isResettingSize, setIsResettingSize] = useState(false);
  const [copiedCommand, setCopiedCommand] = useState(false);
  const [feedback, setFeedback] = useState<SettingsFeedback | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    let mounted = true;

    invoke<AppSettingsDto>("get_app_settings")
      .then((fresh) => {
        if (mounted) onSyncSettings(normalizeAppSettings(fresh));
      })
      .catch(() => {});

    invoke<AutostartStatusDto>("get_autostart_status")
      .then((status) => {
        if (mounted) setAutostartStatus(status);
      })
      .catch((err) => {
        if (mounted) setFeedback({ message: String(err), type: "error" });
      });

    invoke<ShortcutStatusDto>("get_shortcut_status")
      .then((status) => {
        if (mounted) setShortcutStatus(status);
      })
      .catch((err) => {
        if (mounted) setFeedback({ message: String(err), type: "error" });
      });

    return () => {
      mounted = false;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [onSyncSettings]);

  const currentWindowMode = normalizeWindowMode(appSettings.window.mode);
  const currentPopupSize = normalizePopupSize(appSettings.window.popup_size);
  const isNormalWindow = currentWindowMode === "normal";

  const autostartEnabled = autostartStatus
    ? autostartStatus.enabled
    : appSettings.startup.autostart_enabled;
  const startHidden = autostartStatus
    ? autostartStatus.start_hidden
    : appSettings.startup.start_hidden;

  const shortcutEnabled = shortcutStatus
    ? shortcutStatus.enabled
    : appSettings.shortcut.enabled;
  const isWayland = shortcutStatus?.is_wayland ?? false;

  const updateWindowField = async (patch: Partial<AppSettingsDto["window"]>) => {
    setFeedback(null);
    try {
      let baseSettings = appSettings;
      try {
        baseSettings = normalizeAppSettings(await invoke<AppSettingsDto>("get_app_settings"));
      } catch {}
      await onUpdateSettings({
        ...baseSettings,
        window: {
          ...baseSettings.window,
          ...patch,
        },
      });
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    }
  };

  const handleResetNormalSize = async () => {
    setIsResettingSize(true);
    setFeedback(null);
    try {
      const updated = await invoke<AppSettingsDto>("reset_normal_window_size");
      onSyncSettings(normalizeAppSettings(updated));
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsResettingSize(false);
    }
  };

  const applyAutostart = async (enabled: boolean, nextStartHidden: boolean) => {
    setIsUpdatingAutostart(true);
    setFeedback(null);
    try {
      const status = await invoke<AutostartStatusDto>("set_autostart", {
        enabled,
        startHidden: nextStartHidden,
      });
      setAutostartStatus(status);
      onSyncSettings({
        ...appSettings,
        startup: {
          autostart_enabled: status.enabled,
          start_hidden: status.start_hidden,
        },
      });
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsUpdatingAutostart(false);
    }
  };

  const handleToggleShortcut = async () => {
    const next = !shortcutEnabled;
    setIsUpdatingShortcut(true);
    setFeedback(null);
    try {
      const status = await invoke<ShortcutStatusDto>("toggle_global_shortcut", {
        enabled: next,
      });
      setShortcutStatus(status);
      onSyncSettings({
        ...appSettings,
        shortcut: {
          enabled: status.enabled,
        },
      });
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsUpdatingShortcut(false);
    }
  };

  const handleCopyCommand = async () => {
    if (!shortcutStatus?.toggle_command) return;
    setFeedback(null);
    try {
      try {
        const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
        await writeText(shortcutStatus.toggle_command);
      } catch {
        if (typeof navigator !== "undefined" && navigator.clipboard) {
          await navigator.clipboard.writeText(shortcutStatus.toggle_command);
        } else {
          throw new Error("Clipboard unavailable");
        }
      }
      setCopiedCommand(true);
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => setCopiedCommand(false), 2000);
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    }
  };

  return (
    <div className="settings-section">
      <SettingsFeedbackBanner
        feedback={feedback}
        onDismiss={() => setFeedback(null)}
        dismissLabel={t.dismissButton}
      />

      <div className="settings-card">
        <div className="card-header-row">
          <div className="card-title">{t.startupSectionTitle}</div>
          {autostartStatus && (
            <span className="status-badge badge-neutral">
              {autostartStatus.backend === "flatpak-portal"
                ? t.autostartBackendPortal
                : t.autostartBackendXdg}
            </span>
          )}
        </div>

        <div className="setting-row">
          <div>
            <div className="card-title">{t.autostartTitle}</div>
          </div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              checked={autostartEnabled}
              disabled={isUpdatingAutostart}
              onChange={() => applyAutostart(!autostartEnabled, startHidden)}
            />
            <span className="toggle-slider" />
          </label>
        </div>

        <div
          className={`setting-block ${!autostartEnabled ? "setting-block-inactive" : ""}`}
          style={{ marginTop: "6px" }}
        >
          <div className="card-desc">{t.startupBehaviorTitle}</div>
          <div className="segmented-control">
            <button
              type="button"
              disabled={!autostartEnabled || isUpdatingAutostart}
              className={`segment-btn ${!startHidden ? "active" : ""}`}
              onClick={() => applyAutostart(autostartEnabled, false)}
            >
              {t.startupShowWindow}
            </button>
            <button
              type="button"
              disabled={!autostartEnabled || isUpdatingAutostart}
              className={`segment-btn ${startHidden ? "active" : ""}`}
              onClick={() => applyAutostart(autostartEnabled, true)}
            >
              {t.startupHiddenTray}
            </button>
          </div>
        </div>

        {autostartStatus?.note && (
          <div className="wayland-info-note">{autostartStatus.note}</div>
        )}
      </div>

      <div className="settings-card">
        <div className="setting-block">
          <div className="card-title">{t.windowModeTitle}</div>
          <div className="segmented-control">
            <button
              type="button"
              className={`segment-btn ${currentWindowMode === "popup" ? "active" : ""}`}
              onClick={() => updateWindowField({ mode: "popup" as WindowMode })}
            >
              {t.windowModePopup}
            </button>
            <button
              type="button"
              className={`segment-btn ${currentWindowMode === "normal" ? "active" : ""}`}
              onClick={() => updateWindowField({ mode: "normal" as WindowMode })}
            >
              {t.windowModeNormal}
            </button>
          </div>
        </div>

        <div
          className={`setting-block ${isNormalWindow ? "setting-block-inactive" : ""}`}
          style={{ marginTop: "6px" }}
        >
          <div className="card-title">{t.popupSizeTitle}</div>
          <div className="segmented-control">
            {(
              [
                { key: "compact", label: t.popupSizeCompact },
                { key: "medium", label: t.popupSizeMedium },
                { key: "large", label: t.popupSizeLarge },
              ] as { key: PopupSizePreset; label: string }[]
            ).map((opt) => (
              <button
                key={opt.key}
                type="button"
                disabled={isNormalWindow}
                className={`segment-btn ${currentPopupSize === opt.key ? "active" : ""}`}
                onClick={() => updateWindowField({ popup_size: opt.key })}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div
          className={`setting-block ${isNormalWindow ? "setting-block-inactive" : ""}`}
          style={{ marginTop: "6px" }}
        >
          <div className="card-title">{t.popupPositionTitle}</div>
          <div className="segmented-control">
            <button
              type="button"
              disabled={isNormalWindow}
              className={`segment-btn ${
                appSettings.window.popup_position === "top-right" ? "active" : ""
              }`}
              onClick={() => updateWindowField({ popup_position: "top-right" })}
            >
              {t.posTopRight}
            </button>
            <button
              type="button"
              disabled={isNormalWindow}
              className={`segment-btn ${
                appSettings.window.popup_position === "bottom-right" ? "active" : ""
              }`}
              onClick={() => updateWindowField({ popup_position: "bottom-right" })}
            >
              {t.posBottomRight}
            </button>
            <button
              type="button"
              disabled={isNormalWindow}
              className={`segment-btn ${
                appSettings.window.popup_position === "center" ? "active" : ""
              }`}
              onClick={() => updateWindowField({ popup_position: "center" })}
            >
              {t.posCenter}
            </button>
          </div>
          {isNormalWindow && (
            <div className="form-hint" style={{ color: "var(--text-secondary)" }}>
              {t.popupPositionInactiveHint}
            </div>
          )}
        </div>

        {isWayland && <div className="wayland-info-note">{t.windowWaylandNote}</div>}

        <div className={`setting-row ${isNormalWindow ? "setting-row-inactive" : ""}`} style={{ marginTop: "6px" }}>
          <div className="card-title">{t.showInTaskbarPopupTitle}</div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              disabled={isNormalWindow}
              checked={Boolean(appSettings.window.show_in_taskbar_in_popup)}
              onChange={(e) =>
                updateWindowField({ show_in_taskbar_in_popup: e.target.checked })
              }
            />
            <span className="toggle-slider" />
          </label>
        </div>

        <div className={`setting-row ${!isNormalWindow ? "setting-row-inactive" : ""}`}>
          <div className="card-title">{t.normalDecorationsTitle}</div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              disabled={!isNormalWindow}
              checked={Boolean(appSettings.window.normal_decorations)}
              onChange={(e) => updateWindowField({ normal_decorations: e.target.checked })}
            />
            <span className="toggle-slider" />
          </label>
        </div>

        <div className="setting-row">
          <div className="card-title">{t.alwaysOnTopTitle}</div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              checked={appSettings.window.always_on_top}
              onChange={(e) => updateWindowField({ always_on_top: e.target.checked })}
            />
            <span className="toggle-slider" />
          </label>
        </div>

        <div className="setting-row">
          <div className="card-title">{t.hideOnCopyTitle}</div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              checked={appSettings.window.hide_on_copy}
              onChange={(e) => updateWindowField({ hide_on_copy: e.target.checked })}
            />
            <span className="toggle-slider" />
          </label>
        </div>

        <div className="setting-row">
          <div className="card-title">{t.hideOnBlurTitle}</div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              checked={appSettings.window.auto_hide_on_blur}
              onChange={(e) => updateWindowField({ auto_hide_on_blur: e.target.checked })}
            />
            <span className="toggle-slider" />
          </label>
        </div>

        <div className={`setting-row ${!isNormalWindow ? "setting-row-inactive" : ""}`}>
          <div className="card-title">{t.windowResizableTitle}</div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              disabled={!isNormalWindow}
              checked={isNormalWindow && Boolean(appSettings.window.resizable)}
              onChange={(e) => updateWindowField({ resizable: e.target.checked })}
            />
            <span className="toggle-slider" />
          </label>
        </div>

        <div className="normal-size-row">
          <div className="card-desc" style={{ marginTop: 0 }}>
            {t.normalSizeSavedLabel}{" "}
            <strong style={{ color: "var(--text-primary)", fontFamily: "var(--font-mono)" }}>
              {appSettings.window.normal_width} × {appSettings.window.normal_height}
            </strong>
          </div>
          <button
            type="button"
            className="header-pill-btn"
            style={{ padding: "5px 10px" }}
            disabled={isResettingSize}
            onClick={handleResetNormalSize}
          >
            {t.resetNormalSizeButton}
          </button>
        </div>
      </div>

      <div className="settings-card">
        <div className="setting-row">
          <div>
            <div className="card-title">{t.shortcutSettingsTitle}</div>
            <div className="card-desc">
              {isWayland
                ? t.shortcutWaylandTitle
                : shortcutEnabled
                ? t.shortcutEnabledDesc
                : t.shortcutDisabledDesc}
            </div>
          </div>
          {(!shortcutStatus || shortcutStatus.supported) && (
            <label className="toggle-switch">
              <input
                type="checkbox"
                checked={shortcutEnabled}
                disabled={isUpdatingShortcut}
                onChange={handleToggleShortcut}
              />
              <span className="toggle-slider" />
            </label>
          )}
        </div>

        {isWayland && shortcutStatus && (
          <div className="wayland-shortcut-box">
            <div className="card-desc">{t.shortcutWaylandNote}</div>
            <div className="command-snippet-row">
              <code className="command-snippet-code">{shortcutStatus.toggle_command}</code>
              <button
                type="button"
                className="header-pill-btn command-copy-btn"
                onClick={handleCopyCommand}
              >
                {copiedCommand ? <IconCheck size={12} /> : <IconCopy size={12} />}
                <span>{copiedCommand ? t.copiedCommandButton : t.copyCommandButton}</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
