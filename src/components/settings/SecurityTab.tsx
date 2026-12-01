// [ENC-B64::cnB0|Z2Ft|cm9k]
import React, { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getTranslation, Language } from "../../i18n";
import { AppSettingsDto, VaultStatusDto } from "../../types";
import { IconKey, IconShield } from "../Icons";
import { SettingsFeedback, SettingsFeedbackBanner } from "./SettingsFeedbackBanner";

interface SecurityTabProps {
  lang: Language;
  appSettings: AppSettingsDto;
  onUpdateSettings: (next: AppSettingsDto) => Promise<AppSettingsDto>;
  vaultStatus: VaultStatusDto | null;
  pinAvailable: boolean;
  pinEnabled: boolean;
  onVaultStatusChanged: () => void;
  onReloadStatus: () => Promise<void>;
}

export const SecurityTab: React.FC<SecurityTabProps> = ({
  lang,
  appSettings,
  onUpdateSettings,
  vaultStatus,
  pinAvailable,
  pinEnabled,
  onVaultStatusChanged,
  onReloadStatus,
}) => {
  const t = getTranslation(lang);
  const isPasswordless = vaultStatus ? vaultStatus.passwordless : false;
  const effectivePinEnabled = vaultStatus ? vaultStatus.pin_enabled : pinEnabled;
  const effectivePinAvailable = vaultStatus ? vaultStatus.pin_available : pinAvailable;
  const requiresPinCredential = !isPasswordless || effectivePinEnabled;

  const [securityAction, setSecurityAction] = useState<
    "none" | "set_pw" | "change_pw" | "remove_pw" | "pin" | "disable_pin"
  >("none");
  const [currentPasswordInput, setCurrentPasswordInput] = useState("");
  const [newPasswordInput, setNewPasswordInput] = useState("");
  const [confirmPasswordInput, setConfirmPasswordInput] = useState("");
  const [pinCurrentCredential, setPinCurrentCredential] = useState("");
  const [newPinInput, setNewPinInput] = useState("");
  const [confirmPinInput, setConfirmPinInput] = useState("");
  const [feedback, setFeedback] = useState<SettingsFeedback | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const resetForms = () => {
    setSecurityAction("none");
    setCurrentPasswordInput("");
    setNewPasswordInput("");
    setConfirmPasswordInput("");
    setPinCurrentCredential("");
    setNewPinInput("");
    setConfirmPinInput("");
  };

  const handleSetMasterPassword = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (newPasswordInput.length < 8) {
      setFeedback({ message: t.passwordMinLength, type: "error" });
      return;
    }
    if (newPasswordInput !== confirmPasswordInput) {
      setFeedback({ message: t.passwordMismatch, type: "error" });
      return;
    }

    setIsSubmitting(true);
    setFeedback(null);
    try {
      await invoke("set_master_password", {
        currentPassword: null,
        newPassword: newPasswordInput,
      });
      setFeedback({ message: t.passwordSetSuccess, type: "success" });
      resetForms();
      await onReloadStatus();
      onVaultStatusChanged();
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleChangeMasterPassword = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (!currentPasswordInput) {
      setFeedback({ message: t.currentPasswordRequired, type: "error" });
      return;
    }
    if (newPasswordInput.length < 8) {
      setFeedback({ message: t.passwordMinLength, type: "error" });
      return;
    }
    if (newPasswordInput !== confirmPasswordInput) {
      setFeedback({ message: t.passwordMismatch, type: "error" });
      return;
    }

    setIsSubmitting(true);
    setFeedback(null);
    try {
      await invoke("change_master_password", {
        currentPassword: currentPasswordInput,
        newPassword: newPasswordInput,
      });
      setFeedback({ message: t.passwordChangedSuccess, type: "success" });
      resetForms();
      await onReloadStatus();
      onVaultStatusChanged();
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRemoveMasterPassword = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (!currentPasswordInput) {
      setFeedback({ message: t.currentPasswordRequired, type: "error" });
      return;
    }

    setIsSubmitting(true);
    setFeedback(null);
    try {
      await invoke("remove_master_password", {
        currentPassword: currentPasswordInput,
      });
      setFeedback({ message: t.passwordRemovedSuccess, type: "success" });
      resetForms();
      await onReloadStatus();
      onVaultStatusChanged();
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsSubmitting(false);
    }
  };

  const validatePinCredential = (): boolean => {
    if (!requiresPinCredential) return true;
    if (!isPasswordless && !pinCurrentCredential) {
      setFeedback({ message: t.currentPasswordRequired, type: "error" });
      return false;
    }
    if (isPasswordless && effectivePinEnabled && !/^\d{6}$/.test(pinCurrentCredential)) {
      setFeedback({ message: t.currentPinRequired, type: "error" });
      return false;
    }
    return true;
  };

  const handleSavePin = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (!validatePinCredential()) return;
    if (newPinInput.length !== 6 || !/^\d{6}$/.test(newPinInput)) {
      setFeedback({ message: t.pinMustBe6Digits, type: "error" });
      return;
    }
    if (newPinInput !== confirmPinInput) {
      setFeedback({ message: t.pinMismatch, type: "error" });
      return;
    }

    setIsSubmitting(true);
    setFeedback(null);
    try {
      await invoke("set_pin", {
        pin: newPinInput,
        currentCredential: requiresPinCredential ? pinCurrentCredential : null,
      });
      setFeedback({ message: t.pinSavedSuccess, type: "success" });
      resetForms();
      await onReloadStatus();
      onVaultStatusChanged();
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDisablePin = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (!validatePinCredential()) return;

    setIsSubmitting(true);
    setFeedback(null);
    try {
      await invoke("disable_pin", {
        currentCredential: requiresPinCredential ? pinCurrentCredential : null,
      });
      setFeedback({ message: t.pinDisabledSuccess, type: "success" });
      resetForms();
      await onReloadStatus();
      onVaultStatusChanged();
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    } finally {
      setIsSubmitting(false);
    }
  };

  const updateSecurityField = async (patch: Partial<AppSettingsDto["security"]>) => {
    setFeedback(null);
    try {
      await onUpdateSettings({
        ...appSettings,
        security: {
          ...appSettings.security,
          ...patch,
        },
      });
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
          <div>
            <div className="card-title">{t.vaultModeTitle}</div>
            <div className="card-desc">
              {isPasswordless ? t.vaultModePasswordless : t.vaultModePassword}
            </div>
          </div>
          <div className={`status-badge ${isPasswordless ? "badge-info" : "badge-success"}`}>
            {isPasswordless ? (
              <>
                <IconShield size={12} />
                <span>Keyring</span>
              </>
            ) : (
              <>
                <IconKey size={12} />
                <span>Password</span>
              </>
            )}
          </div>
        </div>

        <div className="card-actions-row">
          {isPasswordless ? (
            <button
              type="button"
              className="primary-action-btn"
              style={{ width: "auto", padding: "7px 14px", fontSize: "var(--font-size-sm)" }}
              onClick={() => {
                resetForms();
                setSecurityAction("set_pw");
                setFeedback(null);
              }}
            >
              {t.setPasswordButton}
            </button>
          ) : (
            <>
              <button
                type="button"
                className="header-pill-btn"
                onClick={() => {
                  resetForms();
                  setSecurityAction("change_pw");
                  setFeedback(null);
                }}
              >
                {t.changePasswordButton}
              </button>
              <button
                type="button"
                className="header-pill-btn"
                style={{ color: "#ef4444" }}
                onClick={() => {
                  resetForms();
                  setSecurityAction("remove_pw");
                  setFeedback(null);
                }}
              >
                {t.removePasswordButton}
              </button>
            </>
          )}
        </div>

        {securityAction === "set_pw" && (
          <form onSubmit={handleSetMasterPassword} className="sub-flow-form">
            <input
              type="password"
              className="form-input"
              placeholder={t.newPassword}
              value={newPasswordInput}
              onChange={(e) => setNewPasswordInput(e.target.value)}
              disabled={isSubmitting}
              autoFocus
            />
            <input
              type="password"
              className="form-input"
              placeholder={t.confirmNewPassword}
              value={confirmPasswordInput}
              onChange={(e) => setConfirmPasswordInput(e.target.value)}
              disabled={isSubmitting}
            />
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="submit"
                className="primary-action-btn"
                style={{ width: "auto", padding: "8px 14px", fontSize: "var(--font-size-sm)" }}
                disabled={isSubmitting || !newPasswordInput}
              >
                {isSubmitting ? "..." : t.savePasswordButton}
              </button>
              <button
                type="button"
                className="header-pill-btn"
                onClick={resetForms}
                disabled={isSubmitting}
              >
                {t.cancelButton}
              </button>
            </div>
          </form>
        )}

        {securityAction === "change_pw" && (
          <form onSubmit={handleChangeMasterPassword} className="sub-flow-form">
            <input
              type="password"
              className="form-input"
              placeholder={t.currentPassword}
              value={currentPasswordInput}
              onChange={(e) => setCurrentPasswordInput(e.target.value)}
              disabled={isSubmitting}
              autoFocus
            />
            <input
              type="password"
              className="form-input"
              placeholder={t.newPassword}
              value={newPasswordInput}
              onChange={(e) => setNewPasswordInput(e.target.value)}
              disabled={isSubmitting}
            />
            <input
              type="password"
              className="form-input"
              placeholder={t.confirmNewPassword}
              value={confirmPasswordInput}
              onChange={(e) => setConfirmPasswordInput(e.target.value)}
              disabled={isSubmitting}
            />
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="submit"
                className="primary-action-btn"
                style={{ width: "auto", padding: "8px 14px", fontSize: "var(--font-size-sm)" }}
                disabled={isSubmitting || !currentPasswordInput || !newPasswordInput}
              >
                {isSubmitting ? "..." : t.savePasswordButton}
              </button>
              <button
                type="button"
                className="header-pill-btn"
                onClick={resetForms}
                disabled={isSubmitting}
              >
                {t.cancelButton}
              </button>
            </div>
          </form>
        )}

        {securityAction === "remove_pw" && (
          <form onSubmit={handleRemoveMasterPassword} className="sub-flow-form">
            <input
              type="password"
              className="form-input"
              placeholder={t.currentPassword}
              value={currentPasswordInput}
              onChange={(e) => setCurrentPasswordInput(e.target.value)}
              disabled={isSubmitting}
              autoFocus
            />
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="submit"
                className="danger-action-btn"
                style={{ width: "auto", padding: "8px 14px", fontSize: "var(--font-size-sm)" }}
                disabled={isSubmitting || !currentPasswordInput}
              >
                {isSubmitting ? "..." : t.removePasswordButton}
              </button>
              <button
                type="button"
                className="header-pill-btn"
                onClick={resetForms}
                disabled={isSubmitting}
              >
                {t.cancelButton}
              </button>
            </div>
          </form>
        )}
      </div>

      <div className="settings-card">
        <div className="card-header-row">
          <div>
            <div className="card-title">{t.pinSettingsTitle}</div>
            <div className="card-desc">
              {!effectivePinAvailable
                ? t.pinNotAvailable
                : effectivePinEnabled
                ? t.pinEnabledDesc
                : t.pinDisabledDesc}
            </div>
          </div>
          {effectivePinAvailable && (
            <div className={`status-badge ${effectivePinEnabled ? "badge-success" : "badge-neutral"}`}>
              {effectivePinEnabled ? "PIN ON" : "PIN OFF"}
            </div>
          )}
        </div>

        {effectivePinAvailable && (
          <div className="card-actions-row">
            {effectivePinEnabled ? (
              <>
                <button
                  type="button"
                  className="header-pill-btn"
                  onClick={() => {
                    resetForms();
                    setSecurityAction("pin");
                    setFeedback(null);
                  }}
                >
                  {t.changePinButton}
                </button>
                <button
                  type="button"
                  className="header-pill-btn"
                  style={{ color: "#ef4444" }}
                  onClick={() => {
                    resetForms();
                    setSecurityAction("disable_pin");
                    setFeedback(null);
                  }}
                  disabled={isSubmitting}
                >
                  {t.disablePinButton}
                </button>
              </>
            ) : (
              <button
                type="button"
                className="primary-action-btn"
                style={{ width: "auto", padding: "7px 14px", fontSize: "var(--font-size-sm)" }}
                onClick={() => {
                  resetForms();
                  setSecurityAction("pin");
                  setFeedback(null);
                }}
              >
                {t.setupPinButton}
              </button>
            )}
          </div>
        )}

        {securityAction === "pin" && (
          <form onSubmit={handleSavePin} className="sub-flow-form">
            {requiresPinCredential && (
              isPasswordless ? (
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={6}
                  className="form-input"
                  placeholder={t.currentPinPlaceholder}
                  value={pinCurrentCredential}
                  onChange={(e) =>
                    setPinCurrentCredential(e.target.value.replace(/\D/g, "").slice(0, 6))
                  }
                  disabled={isSubmitting}
                  autoFocus
                />
              ) : (
                <input
                  type="password"
                  className="form-input"
                  placeholder={t.currentPassword}
                  value={pinCurrentCredential}
                  onChange={(e) => setPinCurrentCredential(e.target.value)}
                  disabled={isSubmitting}
                  autoFocus
                />
              )
            )}
            <input
              type="password"
              inputMode="numeric"
              maxLength={6}
              className="form-input"
              placeholder={t.newPinPlaceholder}
              value={newPinInput}
              onChange={(e) => setNewPinInput(e.target.value.replace(/\D/g, "").slice(0, 6))}
              disabled={isSubmitting}
              autoFocus={!requiresPinCredential}
            />
            <input
              type="password"
              inputMode="numeric"
              maxLength={6}
              className="form-input"
              placeholder={t.confirmPinPlaceholder}
              value={confirmPinInput}
              onChange={(e) => setConfirmPinInput(e.target.value.replace(/\D/g, "").slice(0, 6))}
              disabled={isSubmitting}
            />
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="submit"
                className="primary-action-btn"
                style={{ width: "auto", padding: "8px 14px", fontSize: "var(--font-size-sm)" }}
                disabled={
                  isSubmitting ||
                  newPinInput.length !== 6 ||
                  confirmPinInput.length !== 6 ||
                  (requiresPinCredential &&
                    (isPasswordless
                      ? pinCurrentCredential.length !== 6
                      : !pinCurrentCredential))
                }
              >
                {isSubmitting ? "..." : t.savePinButton}
              </button>
              <button
                type="button"
                className="header-pill-btn"
                onClick={resetForms}
                disabled={isSubmitting}
              >
                {t.cancelButton}
              </button>
            </div>
          </form>
        )}

        {securityAction === "disable_pin" && (
          <form onSubmit={handleDisablePin} className="sub-flow-form">
            <div className="card-desc">{t.confirmDisablePinDesc}</div>
            {requiresPinCredential && (
              isPasswordless ? (
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={6}
                  className="form-input"
                  placeholder={t.currentPinPlaceholder}
                  value={pinCurrentCredential}
                  onChange={(e) =>
                    setPinCurrentCredential(e.target.value.replace(/\D/g, "").slice(0, 6))
                  }
                  disabled={isSubmitting}
                  autoFocus
                />
              ) : (
                <input
                  type="password"
                  className="form-input"
                  placeholder={t.currentPassword}
                  value={pinCurrentCredential}
                  onChange={(e) => setPinCurrentCredential(e.target.value)}
                  disabled={isSubmitting}
                  autoFocus
                />
              )
            )}
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="submit"
                className="danger-action-btn"
                style={{ width: "auto", padding: "8px 14px", fontSize: "var(--font-size-sm)" }}
                disabled={
                  isSubmitting ||
                  (requiresPinCredential &&
                    (isPasswordless
                      ? pinCurrentCredential.length !== 6
                      : !pinCurrentCredential))
                }
              >
                {isSubmitting ? "..." : t.confirmDisablePinButton}
              </button>
              <button
                type="button"
                className="header-pill-btn"
                onClick={resetForms}
                disabled={isSubmitting}
              >
                {t.cancelButton}
              </button>
            </div>
          </form>
        )}
      </div>

      <div className="settings-card">
        <div className="setting-block">
          <div className="card-title">{t.autoLockTitle}</div>
          <div className="segmented-control">
            {[
              { ms: 0, label: t.timerNever },
              { ms: 60_000, label: t.timer1m },
              { ms: 300_000, label: t.timer5m },
              { ms: 900_000, label: t.timer15m },
              { ms: 1_800_000, label: t.timer30m },
            ].map((item) => (
              <button
                key={item.ms}
                type="button"
                className={`segment-btn ${
                  appSettings.security.auto_lock_ms === item.ms ? "active" : ""
                }`}
                onClick={() => updateSecurityField({ auto_lock_ms: item.ms })}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <div className="setting-row" style={{ marginTop: "6px" }}>
          <div>
            <div className="card-title">{t.lockOnScreenLockTitle}</div>
            <div className="card-desc">{t.lockOnScreenLockDesc}</div>
          </div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              checked={appSettings.security.lock_on_screen_lock}
              onChange={(e) =>
                updateSecurityField({ lock_on_screen_lock: e.target.checked })
              }
            />
            <span className="toggle-slider" />
          </label>
        </div>
      </div>

      <div className="settings-card">
        <div className="setting-block">
          <div className="card-title">{t.clipboardClearTitle}</div>
          <div className="segmented-control">
            {[
              { ms: 10_000, label: t.timer10s },
              { ms: 30_000, label: t.timer30s },
              { ms: 60_000, label: t.timer60s },
              { ms: 0, label: t.timerNever },
            ].map((item) => (
              <button
                key={item.ms}
                type="button"
                className={`segment-btn ${
                  appSettings.security.clipboard_clear_ms === item.ms ? "active" : ""
                }`}
                onClick={() => updateSecurityField({ clipboard_clear_ms: item.ms })}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
