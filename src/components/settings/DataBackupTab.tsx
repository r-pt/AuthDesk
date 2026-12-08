// [ENC-B64::cnB0|Z2Ft|cm9k]
import React, { useState, useRef, useEffect, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getTranslation, Language } from "../../i18n";
import {
  VaultStatusDto,
  ImportFileInputDto,
  ImportPreviewResultDto,
  ImportConfirmResultDto,
  ExportQrBatchDto,
  ExportQrResultDto,
  EncryptedBackupSaveResultDto,
  ResetVaultResultDto,
} from "../../types";
import {
  IconAlertTriangle,
  IconCheck,
  IconChevronLeft,
  IconChevronRight,
  IconClipboardPaste,
  IconDownload,
  IconUpload,
} from "../Icons";
import { SettingsFeedback, SettingsFeedbackBanner } from "./SettingsFeedbackBanner";

interface DataBackupTabProps {
  lang: Language;
  vaultStatus: VaultStatusDto | null;
  pinEnabled: boolean;
  onVaultStatusChanged: () => void;
  onReloadStatus: () => Promise<void>;
  onAccountsChanged: () => void;
  onCloseAfterReset: (backupPath: string | null) => void;
}

const MAX_IMPORT_FILES = 32;
const MAX_IMPORT_FILE_BYTES = 10 * 1024 * 1024;
const MAX_ENC_BACKUP_BYTES = 16 * 1024 * 1024;

export const DataBackupTab: React.FC<DataBackupTabProps> = ({
  lang,
  vaultStatus,
  pinEnabled,
  onVaultStatusChanged,
  onReloadStatus,
  onAccountsChanged,
  onCloseAfterReset,
}) => {
  const t = getTranslation(lang);

  const isPasswordless = vaultStatus ? vaultStatus.passwordless : false;
  const effectivePinEnabled = vaultStatus ? vaultStatus.pin_enabled : pinEnabled;
  const requiresPasswordForExport = !isPasswordless;
  const requiresPinForExport = isPasswordless && effectivePinEnabled;
  const requiresCredentialForExport = requiresPasswordForExport || requiresPinForExport;

  const [backupFeedback, setBackupFeedback] = useState<SettingsFeedback | null>(null);
  const [exportBackupCredential, setExportBackupCredential] = useState("");
  const [exportBackupPassword, setExportBackupPassword] = useState("");
  const [exportBackupConfirmPassword, setExportBackupConfirmPassword] = useState("");
  const [isExportingEnc, setIsExportingEnc] = useState(false);

  const encFileInputRef = useRef<HTMLInputElement>(null);
  const [selectedEncFile, setSelectedEncFile] = useState<{
    name: string;
    bytes: number[];
  } | null>(null);
  const [importBackupPassword, setImportBackupPassword] = useState("");
  const [replaceExistingOnImport, setReplaceExistingOnImport] = useState(false);
  const [isImportingEnc, setIsImportingEnc] = useState(false);

  const [urisText, setUrisText] = useState("");
  const [importPreview, setImportPreview] = useState<ImportPreviewResultDto | null>(null);
  const [selectedImportIndices, setSelectedImportIndices] = useState<number[]>([]);
  const [isStagingImport, setIsStagingImport] = useState(false);
  const [isConfirmingImport, setIsConfirmingImport] = useState(false);
  const [isDragActive, setIsDragActive] = useState(false);
  const [importFeedback, setImportFeedback] = useState<SettingsFeedback | null>(null);

  const [exportWarningAccepted, setExportWarningAccepted] = useState(false);
  const [exportCredential, setExportCredential] = useState("");
  const [exportBatches, setExportBatches] = useState<ExportQrBatchDto[]>([]);
  const [exportTotalAccounts, setExportTotalAccounts] = useState(0);
  const [exportBatchIndex, setExportBatchIndex] = useState(0);
  const [isExportingQr, setIsExportingQr] = useState(false);
  const [exportQrFeedback, setExportQrFeedback] = useState<SettingsFeedback | null>(null);

  const [resetExpanded, setResetExpanded] = useState(false);
  const [resetConfirmText, setResetConfirmText] = useState("");
  const [resetKeepBackup, setResetKeepBackup] = useState(true);
  const [isResetting, setIsResetting] = useState(false);
  const [resetFeedback, setResetFeedback] = useState<SettingsFeedback | null>(null);

  const [demoFeedback, setDemoFeedback] = useState<SettingsFeedback | null>(null);
  const [isDemoBusy, setIsDemoBusy] = useState(false);

  const importFileInputRef = useRef<HTMLInputElement>(null);
  const hasStagedImportRef = useRef(false);

  const clearImportStagingState = useCallback(async (cancelRemote: boolean) => {
    const shouldCancel = cancelRemote && hasStagedImportRef.current;
    hasStagedImportRef.current = false;
    setImportPreview(null);
    setSelectedImportIndices([]);
    if (shouldCancel) {
      try {
        await invoke("cancel_staged_import");
      } catch {}
    }
  }, []);

  useEffect(() => {
    return () => {
      if (hasStagedImportRef.current) {
        hasStagedImportRef.current = false;
        invoke("cancel_staged_import").catch(() => {});
      }
    };
  }, []);

  useEffect(() => {
    if (vaultStatus?.locked) {
      setExportBatches([]);
      setExportTotalAccounts(0);
      setExportBatchIndex(0);
      setExportCredential("");
      setExportWarningAccepted(false);
      void clearImportStagingState(true);
    }
  }, [vaultStatus?.locked, clearImportStagingState]);

  const applyImportPreview = useCallback((preview: ImportPreviewResultDto) => {
    hasStagedImportRef.current = true;
    setImportPreview(preview);
    setSelectedImportIndices(
      preview.items.filter((item) => !item.is_duplicate).map((item) => item.index)
    );
  }, []);

  const stageImportFileList = useCallback(
    async (files: File[]) => {
      if (files.length === 0) return;
      if (files.length > MAX_IMPORT_FILES) {
        setImportFeedback({ message: t.importTooManyFiles, type: "error" });
        return;
      }
      if (files.some((file) => file.size > MAX_IMPORT_FILE_BYTES)) {
        setImportFeedback({ message: t.importFileTooLarge, type: "error" });
        return;
      }
      setIsStagingImport(true);
      setImportFeedback(null);
      try {
        const payload: ImportFileInputDto[] = await Promise.all(
          files.map(async (file, index) => {
            const buffer = await file.arrayBuffer();
            const fallbackExt = file.type.includes("png")
              ? "png"
              : file.type.includes("jpeg")
              ? "jpg"
              : file.type.includes("webp")
              ? "webp"
              : "bin";
            return {
              name: file.name || `clipboard-${index + 1}.${fallbackExt}`,
              bytes: Array.from(new Uint8Array(buffer)),
            };
          })
        );
        const preview = await invoke<ImportPreviewResultDto>("stage_import_files", {
          files: payload,
        });
        applyImportPreview(preview);
      } catch (err) {
        setImportFeedback({
          message: typeof err === "string" ? err : t.importReadFileError,
          type: "error",
        });
      } finally {
        setIsStagingImport(false);
      }
    },
    [applyImportPreview, t.importFileTooLarge, t.importReadFileError, t.importTooManyFiles]
  );

  useEffect(() => {
    const handlePaste = (e: ClipboardEvent) => {
      if (isStagingImport || isConfirmingImport) return;
      const items = Array.from(e.clipboardData?.items ?? []);
      const imageFiles: File[] = [];
      for (const item of items) {
        if (item.kind === "file" && item.type.startsWith("image/")) {
          const file = item.getAsFile();
          if (file) {
            imageFiles.push(file);
          }
        }
      }
      if (imageFiles.length > 0) {
        e.preventDefault();
        void stageImportFileList(imageFiles);
      }
    };

    window.addEventListener("paste", handlePaste);
    return () => window.removeEventListener("paste", handlePaste);
  }, [isStagingImport, isConfirmingImport, stageImportFileList]);

  const handleExportEncryptedBackup = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    setBackupFeedback(null);

    if (requiresPasswordForExport && !exportBackupCredential) {
      setBackupFeedback({ message: t.exportCredentialRequired, type: "error" });
      return;
    }
    if (requiresPinForExport && !/^\d{6}$/.test(exportBackupCredential)) {
      setBackupFeedback({ message: t.pinMustBe6Digits, type: "error" });
      return;
    }
    if (exportBackupPassword.trim().length < 8) {
      setBackupFeedback({ message: t.passwordMinLength, type: "error" });
      return;
    }
    if (exportBackupPassword !== exportBackupConfirmPassword) {
      setBackupFeedback({ message: t.passwordMismatch, type: "error" });
      return;
    }

    setIsExportingEnc(true);
    try {
      const result = await invoke<EncryptedBackupSaveResultDto>("export_encrypted_backup_to_file", {
        currentCredential: requiresCredentialForExport ? exportBackupCredential : null,
        backupPassword: exportBackupPassword,
      });

      setExportBackupCredential("");
      setExportBackupPassword("");
      setExportBackupConfirmPassword("");
      if (!result.saved) {
        setBackupFeedback({
          message: t.backupExportCanceled,
          type: "info",
        });
        return;
      }

      setBackupFeedback({
        message: t.backupExportSuccess
          .replace("{count}", String(result.account_count))
          .replace("{filename}", result.path ?? result.filename),
        type: "success",
      });
    } catch (err) {
      setBackupFeedback({ message: String(err), type: "error" });
    } finally {
      setIsExportingEnc(false);
    }
  };

  const handleEncFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    setBackupFeedback(null);
    if (file.size > MAX_ENC_BACKUP_BYTES) {
      setBackupFeedback({ message: t.backupFileTooLarge, type: "error" });
      return;
    }
    try {
      const buffer = await file.arrayBuffer();
      setSelectedEncFile({
        name: file.name,
        bytes: Array.from(new Uint8Array(buffer)),
      });
    } catch {
      setBackupFeedback({ message: t.backupReadError, type: "error" });
    }
  };

  const handleImportEncryptedBackup = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (!selectedEncFile || !importBackupPassword) return;

    setIsImportingEnc(true);
    setBackupFeedback(null);
    try {
      const result = await invoke<ImportConfirmResultDto>("import_encrypted_backup", {
        backupBytes: selectedEncFile.bytes,
        backupPassword: importBackupPassword,
        replaceExisting: replaceExistingOnImport,
      });
      setSelectedEncFile(null);
      setImportBackupPassword("");
      setReplaceExistingOnImport(false);
      setBackupFeedback({
        message: t.backupImportSuccess
          .replace("{imported}", String(result.imported_count))
          .replace("{skipped}", String(result.skipped_duplicates)),
        type: "success",
      });
      onAccountsChanged();
      onVaultStatusChanged();
      await onReloadStatus();
    } catch (err) {
      setBackupFeedback({ message: String(err), type: "error" });
    } finally {
      setIsImportingEnc(false);
    }
  };

  const handleImportFilesChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    e.target.value = "";
    await stageImportFileList(files);
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragActive(false);
    if (isStagingImport || isConfirmingImport) return;
    const files = Array.from(e.dataTransfer.files ?? []);
    await stageImportFileList(files);
  };

  const handleStageUris = async () => {
    if (!urisText.trim()) {
      setImportFeedback({ message: t.importNoInputError, type: "error" });
      return;
    }
    setIsStagingImport(true);
    setImportFeedback(null);
    try {
      const preview = await invoke<ImportPreviewResultDto>("stage_import_uris", {
        urisText,
      });
      applyImportPreview(preview);
    } catch (err) {
      setImportFeedback({ message: String(err), type: "error" });
    } finally {
      setIsStagingImport(false);
    }
  };

  const handleToggleImportIndex = (index: number) => {
    setSelectedImportIndices((prev) =>
      prev.includes(index) ? prev.filter((item) => item !== index) : [...prev, index]
    );
  };

  const nonDuplicatePreviewIndices = importPreview
    ? importPreview.items.filter((item) => !item.is_duplicate).map((item) => item.index)
    : [];
  const allNonDuplicatesSelected =
    nonDuplicatePreviewIndices.length > 0 &&
    nonDuplicatePreviewIndices.every((idx) => selectedImportIndices.includes(idx));

  const handleToggleAllImport = () => {
    if (allNonDuplicatesSelected) {
      setSelectedImportIndices([]);
    } else {
      setSelectedImportIndices(nonDuplicatePreviewIndices);
    }
  };

  const handleConfirmImport = async () => {
    if (selectedImportIndices.length === 0) return;
    setIsConfirmingImport(true);
    setImportFeedback(null);
    try {
      const result = await invoke<ImportConfirmResultDto>("confirm_staged_import", {
        selectedIndices: selectedImportIndices,
      });
      hasStagedImportRef.current = false;
      setImportPreview(null);
      setSelectedImportIndices([]);
      setUrisText("");
      setImportFeedback({
        message: t.importSuccessBanner
          .replace("{imported}", String(result.imported_count))
          .replace("{skipped}", String(result.skipped_duplicates)),
        type: "success",
      });
      onAccountsChanged();
      onVaultStatusChanged();
      await onReloadStatus();
    } catch (err) {
      setImportFeedback({ message: String(err), type: "error" });
    } finally {
      setIsConfirmingImport(false);
    }
  };

  const handleCancelImport = async () => {
    setImportFeedback(null);
    await clearImportStagingState(true);
  };

  const handleExportQrBatches = async (e: React.FormEvent) => {
    e.preventDefault();
    setExportQrFeedback(null);
    if (!exportWarningAccepted) return;

    if (requiresPasswordForExport && !exportCredential) {
      setExportQrFeedback({ message: t.exportCredentialRequired, type: "error" });
      return;
    }
    if (requiresPinForExport && !/^\d{6}$/.test(exportCredential)) {
      setExportQrFeedback({ message: t.pinMustBe6Digits, type: "error" });
      return;
    }

    setIsExportingQr(true);
    try {
      const result = await invoke<ExportQrResultDto>("export_vault_qr_batches", {
        credential: requiresCredentialForExport ? exportCredential : null,
        confirmedWarning: exportWarningAccepted,
      });
      setExportCredential("");
      setExportBatches(result.batches);
      setExportTotalAccounts(result.total_accounts);
      setExportBatchIndex(0);
    } catch (err) {
      setExportBatches([]);
      setExportTotalAccounts(0);
      setExportBatchIndex(0);
      setExportQrFeedback({ message: String(err), type: "error" });
    } finally {
      setIsExportingQr(false);
    }
  };

  const handleResetVault = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (resetConfirmText.trim() !== "RESET") return;

    setIsResetting(true);
    setResetFeedback(null);
    try {
      const result = await invoke<ResetVaultResultDto>("reset_vault", {
        confirmation: "RESET",
        keepBackup: resetKeepBackup,
      });
      onCloseAfterReset(result.backup_path);
    } catch (err) {
      setResetFeedback({ message: String(err), type: "error" });
      setIsResetting(false);
    }
  };

  const handleLoadDemo = async () => {
    setIsDemoBusy(true);
    setDemoFeedback(null);
    try {
      const count = await invoke<number>("load_demo_accounts");
      setDemoFeedback({
        message: `${t.demoLoadedSuccess} (${count})`,
        type: "success",
      });
      onAccountsChanged();
      onVaultStatusChanged();
    } catch (err) {
      setDemoFeedback({ message: String(err), type: "error" });
    } finally {
      setIsDemoBusy(false);
    }
  };

  const handleRemoveDemo = async () => {
    setIsDemoBusy(true);
    setDemoFeedback(null);
    try {
      const count = await invoke<number>("remove_demo_accounts");
      setDemoFeedback({
        message: `${t.demoRemovedSuccess} (${count})`,
        type: "success",
      });
      onAccountsChanged();
      onVaultStatusChanged();
    } catch (err) {
      setDemoFeedback({ message: String(err), type: "error" });
    } finally {
      setIsDemoBusy(false);
    }
  };

  const currentExportBatch = exportBatches[exportBatchIndex] ?? null;

  return (
    <div className="settings-section">
      <div className="settings-card">
        <div className="card-header-row">
          <div>
            <div className="card-title">{t.universalImportTitle}</div>
            <div className="card-desc">{t.universalImportDesc}</div>
          </div>
        </div>

        <div className="import-formats-row">
          {t.universalImportFormats.map((fmt) => (
            <span key={fmt} className="import-format-pill">
              {fmt}
            </span>
          ))}
        </div>

        <input
          ref={importFileInputRef}
          type="file"
          accept=".png,.jpg,.jpeg,.webp,.json,.2fas,.csv,.txt,image/png,image/jpeg,image/webp"
          multiple
          style={{ display: "none" }}
          onChange={handleImportFilesChange}
        />

        <div
          className={`import-dropzone ${isDragActive ? "drag-active" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setIsDragActive(true);
          }}
          onDragLeave={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setIsDragActive(false);
          }}
          onDrop={handleDrop}
        >
          <div className="import-dropzone-hint">
            <IconClipboardPaste size={16} />
            <span>{t.universalImportDropHint}</span>
          </div>
          <button
            type="button"
            className="secondary-action-btn"
            onClick={() => importFileInputRef.current?.click()}
            disabled={isStagingImport || isConfirmingImport}
          >
            <IconUpload size={15} />
            <span>
              {isStagingImport ? t.importProcessing : t.universalImportSelectFilesButton}
            </span>
          </button>
        </div>

        <div className="form-field-row">
          <label className="form-label">{t.importOrPasteUris}</label>
          <textarea
            className="form-input import-uris-textarea"
            rows={3}
            value={urisText}
            onChange={(e) => setUrisText(e.target.value)}
            placeholder={t.importUrisPlaceholder}
            disabled={isStagingImport || isConfirmingImport}
          />
          <div className="card-actions-row" style={{ marginTop: "4px" }}>
            <button
              type="button"
              className="header-pill-btn"
              style={{ padding: "6px 12px" }}
              onClick={handleStageUris}
              disabled={isStagingImport || isConfirmingImport || !urisText.trim()}
            >
              {isStagingImport ? t.importProcessing : t.importAnalyzeUrisButton}
            </button>
          </div>
        </div>

        <SettingsFeedbackBanner
          feedback={importFeedback}
          onDismiss={() => setImportFeedback(null)}
          dismissLabel={t.dismissButton}
        />

        {importPreview?.format_notice && (
          <div className="import-format-notice-box">
            <IconAlertTriangle size={15} />
            <div style={{ flex: 1, minWidth: 0 }}>{importPreview.format_notice}</div>
          </div>
        )}

        {importPreview && (
          <div className="sub-flow-form" style={{ marginTop: "6px" }}>
            <div className="import-preview-header">
              <div>
                <div className="card-title">{t.importPreviewTitle}</div>
                <div className="card-desc">
                  {t.importFoundSummary
                    .replace("{ready}", String(importPreview.ready_count))
                    .replace("{dup}", String(importPreview.duplicate_count))
                    .replace("{skipped}", String(importPreview.skipped_count))}
                </div>
              </div>
              {nonDuplicatePreviewIndices.length > 0 && (
                <button
                  type="button"
                  className="header-pill-btn"
                  onClick={handleToggleAllImport}
                  disabled={isConfirmingImport}
                >
                  {allNonDuplicatesSelected ? t.importDeselectAll : t.importSelectAll}
                </button>
              )}
            </div>

            {importPreview.items.length === 0 ? (
              <div className="card-desc">{t.importNoValidItems}</div>
            ) : (
              <div className="import-preview-list">
                {importPreview.items.map((item) => {
                  const isChecked =
                    !item.is_duplicate && selectedImportIndices.includes(item.index);
                  return (
                    <label
                      key={item.index}
                      className={`import-preview-item ${
                        item.is_duplicate ? "is-duplicate" : ""
                      }`}
                    >
                      <input
                        type="checkbox"
                        className="import-preview-checkbox"
                        checked={isChecked}
                        disabled={item.is_duplicate || isConfirmingImport}
                        onChange={() => handleToggleImportIndex(item.index)}
                      />
                      <div className="import-preview-meta">
                        <div className="import-preview-title-row">
                          <span className="import-preview-issuer">
                            {item.issuer || item.account}
                          </span>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: "4px", flexShrink: 0 }}>
                            {item.category && (
                              <span className="account-category-pill">{item.category}</span>
                            )}
                            {item.is_duplicate && (
                              <span className="status-badge badge-neutral">
                                {t.importDuplicateBadge}
                              </span>
                            )}
                          </div>
                        </div>
                        <span className="import-preview-account">{item.account}</span>
                        <span className="import-preview-specs">
                          {item.algorithm} · {item.digits} · {item.period}s
                        </span>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}

            {importPreview.skipped.length > 0 && (
              <div className="import-skipped-box">
                <div className="import-skipped-header">
                  <IconAlertTriangle size={14} />
                  <span>
                    {t.importSkippedTitle.replace(
                      "{count}",
                      String(importPreview.skipped.length)
                    )}
                  </span>
                </div>
                <div className="import-skipped-list">
                  {importPreview.skipped.map((sk, idx) => (
                    <div key={idx} className="import-skipped-item">
                      <strong>{sk.source}:</strong> {sk.reason}
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="card-actions-row" style={{ marginTop: "4px" }}>
              {importPreview.items.length > 0 && (
                <button
                  type="button"
                  className="primary-action-btn"
                  style={{
                    width: "auto",
                    padding: "7px 14px",
                    fontSize: "var(--font-size-sm)",
                    marginTop: 0,
                  }}
                  onClick={handleConfirmImport}
                  disabled={isConfirmingImport || selectedImportIndices.length === 0}
                >
                  {isConfirmingImport
                    ? t.importConfirming
                    : t.importConfirmButton.replace(
                        "{count}",
                        String(selectedImportIndices.length)
                      )}
                </button>
              )}
              <button
                type="button"
                className="header-pill-btn"
                style={{ padding: "7px 12px" }}
                onClick={handleCancelImport}
                disabled={isConfirmingImport}
              >
                {t.cancelButton}
              </button>
            </div>
          </div>
        )}

        <details className="microsoft-guide-details">
          <summary className="microsoft-guide-summary">
            {t.microsoftGuideTitle}
          </summary>
          <div className="microsoft-guide-body">
            <p>{t.microsoftGuideBody1}</p>
            <p>{t.microsoftGuideBody2}</p>
          </div>
        </details>
      </div>

      <div className="settings-card">
        <div className="card-header-row">
          <div>
            <div className="card-title">{t.encryptedBackupTitle}</div>
            <div className="card-desc">{t.encryptedBackupDesc}</div>
          </div>
        </div>

        <SettingsFeedbackBanner
          feedback={backupFeedback}
          onDismiss={() => setBackupFeedback(null)}
          dismissLabel={t.dismissButton}
        />

        <form onSubmit={handleExportEncryptedBackup} className="sub-flow-form">
          <div className="card-title" style={{ fontSize: "var(--font-size-sm)" }}>
            {t.backupExportTitle}
          </div>

          {requiresPasswordForExport && (
            <input
              type="password"
              className="form-input"
              placeholder={t.exportCredentialPasswordPlaceholder}
              value={exportBackupCredential}
              onChange={(e) => setExportBackupCredential(e.target.value)}
              disabled={isExportingEnc}
            />
          )}

          {requiresPinForExport && (
            <input
              type="password"
              inputMode="numeric"
              maxLength={6}
              className="form-input"
              placeholder={t.exportCredentialPinPlaceholder}
              value={exportBackupCredential}
              onChange={(e) =>
                setExportBackupCredential(e.target.value.replace(/\D/g, "").slice(0, 6))
              }
              disabled={isExportingEnc}
            />
          )}

          <input
            type="password"
            className="form-input"
            placeholder={t.backupPasswordPlaceholder}
            value={exportBackupPassword}
            onChange={(e) => setExportBackupPassword(e.target.value)}
            disabled={isExportingEnc}
          />
          <input
            type="password"
            className="form-input"
            placeholder={t.backupPasswordConfirmPlaceholder}
            value={exportBackupConfirmPassword}
            onChange={(e) => setExportBackupConfirmPassword(e.target.value)}
            disabled={isExportingEnc}
          />

          <div className="card-actions-row" style={{ marginTop: "2px" }}>
            <button
              type="submit"
              className="primary-action-btn"
              style={{
                width: "auto",
                padding: "7px 14px",
                fontSize: "var(--font-size-sm)",
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                marginTop: 0,
              }}
              disabled={
                isExportingEnc ||
                exportBackupPassword.trim().length < 8 ||
                exportBackupPassword !== exportBackupConfirmPassword ||
                (requiresPasswordForExport && !exportBackupCredential) ||
                (requiresPinForExport && exportBackupCredential.length !== 6)
              }
            >
              <IconDownload size={14} />
              <span>{isExportingEnc ? t.backupExporting : t.backupExportButton}</span>
            </button>
          </div>
        </form>

        <form onSubmit={handleImportEncryptedBackup} className="sub-flow-form">
          <div className="card-title" style={{ fontSize: "var(--font-size-sm)" }}>
            {t.backupImportTitle}
          </div>

          <input
            ref={encFileInputRef}
            type="file"
            accept=".enc,.json"
            style={{ display: "none" }}
            onChange={handleEncFileChange}
          />

          <button
            type="button"
            className="secondary-action-btn"
            onClick={() => encFileInputRef.current?.click()}
            disabled={isImportingEnc}
          >
            <IconUpload size={15} />
            <span>
              {selectedEncFile
                ? t.backupSelectedFile.replace("{name}", selectedEncFile.name)
                : t.backupSelectFileButton}
            </span>
          </button>

          {selectedEncFile && (
            <>
              <input
                type="password"
                className="form-input"
                placeholder={t.backupImportPasswordPlaceholder}
                value={importBackupPassword}
                onChange={(e) => setImportBackupPassword(e.target.value)}
                disabled={isImportingEnc}
              />

              <label className="export-ack-label">
                <input
                  type="checkbox"
                  checked={replaceExistingOnImport}
                  onChange={(e) => setReplaceExistingOnImport(e.target.checked)}
                  disabled={isImportingEnc}
                />
                <span>{t.backupReplaceExistingLabel}</span>
              </label>

              <div className="card-actions-row" style={{ marginTop: "2px" }}>
                <button
                  type="submit"
                  className="primary-action-btn"
                  style={{
                    width: "auto",
                    padding: "7px 14px",
                    fontSize: "var(--font-size-sm)",
                    marginTop: 0,
                  }}
                  disabled={isImportingEnc || !importBackupPassword}
                >
                  {isImportingEnc ? t.backupImporting : t.backupImportButton}
                </button>
                <button
                  type="button"
                  className="header-pill-btn"
                  onClick={() => {
                    setSelectedEncFile(null);
                    setImportBackupPassword("");
                    setReplaceExistingOnImport(false);
                  }}
                  disabled={isImportingEnc}
                >
                  {t.cancelButton}
                </button>
              </div>
            </>
          )}
        </form>
      </div>

      <div className="settings-card">
        <div className="card-header-row">
          <div>
            <div className="card-title">{t.exportTitle}</div>
            <div className="card-desc">{t.exportDesc}</div>
          </div>
        </div>

        <div className="export-warning-box">
          <IconAlertTriangle size={16} />
          <div style={{ display: "flex", flexDirection: "column", gap: "3px", minWidth: 0 }}>
            <div style={{ fontSize: "var(--font-size-xs-plus)", fontWeight: "var(--font-weight-bold)" }}>
              {t.exportWarningTitle}
            </div>
            <div style={{ fontSize: "var(--font-size-xs)", color: "var(--text-primary)", lineHeight: 1.35 }}>
              {t.exportWarningBody}
            </div>
          </div>
        </div>

        <form onSubmit={handleExportQrBatches} className="sub-flow-form" style={{ marginTop: "4px" }}>
          <label className="export-ack-label">
            <input
              type="checkbox"
              checked={exportWarningAccepted}
              onChange={(e) => setExportWarningAccepted(e.target.checked)}
              disabled={isExportingQr}
            />
            <span>{t.exportWarningAckLabel}</span>
          </label>

          {requiresPasswordForExport && (
            <div className="form-field-row">
              <label className="form-label">{t.exportCredentialPasswordLabel}</label>
              <input
                type="password"
                className="form-input"
                placeholder={t.exportCredentialPasswordPlaceholder}
                value={exportCredential}
                onChange={(e) => setExportCredential(e.target.value)}
                disabled={isExportingQr}
              />
            </div>
          )}

          {requiresPinForExport && (
            <div className="form-field-row">
              <label className="form-label">{t.exportCredentialPinLabel}</label>
              <input
                type="password"
                inputMode="numeric"
                maxLength={6}
                className="form-input"
                placeholder={t.exportCredentialPinPlaceholder}
                value={exportCredential}
                onChange={(e) =>
                  setExportCredential(e.target.value.replace(/\D/g, "").slice(0, 6))
                }
                disabled={isExportingQr}
              />
            </div>
          )}

          <SettingsFeedbackBanner
            feedback={exportQrFeedback}
            onDismiss={() => setExportQrFeedback(null)}
            dismissLabel={t.dismissButton}
          />

          <div className="card-actions-row" style={{ marginTop: "2px" }}>
            <button
              type="submit"
              className="primary-action-btn"
              style={{
                width: "auto",
                padding: "7px 14px",
                fontSize: "var(--font-size-sm)",
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                marginTop: 0,
              }}
              disabled={
                isExportingQr ||
                !exportWarningAccepted ||
                (requiresPasswordForExport && !exportCredential) ||
                (requiresPinForExport && exportCredential.length !== 6)
              }
            >
              <IconDownload size={14} />
              <span>{isExportingQr ? t.exportGenerating : t.exportGenerateButton}</span>
            </button>

            {exportBatches.length > 0 && (
              <button
                type="button"
                className="header-pill-btn"
                style={{ padding: "7px 12px" }}
                onClick={() => {
                  setExportBatches([]);
                  setExportTotalAccounts(0);
                  setExportBatchIndex(0);
                  setExportCredential("");
                  setExportWarningAccepted(false);
                  setExportQrFeedback(null);
                }}
              >
                {t.exportClearButton}
              </button>
            )}
          </div>
        </form>

        {currentExportBatch && (
          <div className="qr-viewer-card">
            <div className="qr-viewer-frame">
              <img
                src={`data:image/svg+xml;utf8,${encodeURIComponent(currentExportBatch.svg)}`}
                alt={t.exportQrAlt.replace("{current}", String(exportBatchIndex + 1))}
                className="qr-viewer-img"
              />
            </div>

            <div className="card-desc" style={{ textAlign: "center" }}>
              {t.exportBatchAccountsCount
                .replace("{count}", String(currentExportBatch.account_count))
                .replace("{total}", String(exportTotalAccounts))}
            </div>

            <div className="qr-pagination-row">
              <button
                type="button"
                className="header-pill-btn qr-nav-btn"
                disabled={exportBatchIndex <= 0}
                onClick={() => setExportBatchIndex((idx) => Math.max(0, idx - 1))}
              >
                <IconChevronLeft size={14} />
                <span>{t.exportPrevBatch}</span>
              </button>

              <span className="qr-pagination-label">
                {t.exportBatchIndicator
                  .replace("{current}", String(exportBatchIndex + 1))
                  .replace("{total}", String(exportBatches.length))}
              </span>

              <button
                type="button"
                className="header-pill-btn qr-nav-btn"
                disabled={exportBatchIndex >= exportBatches.length - 1}
                onClick={() =>
                  setExportBatchIndex((idx) => Math.min(exportBatches.length - 1, idx + 1))
                }
              >
                <span>{t.exportNextBatch}</span>
                <IconChevronRight size={14} />
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="settings-card danger-zone-card">
        <div className="card-header-row">
          <div>
            <div className="card-title danger-zone-title">
              <IconAlertTriangle size={14} />
              <span>{t.dangerZoneTitle}</span>
            </div>
            <div className="card-desc">{t.resetVaultDesc}</div>
          </div>
        </div>

        {!resetExpanded ? (
          <div className="card-actions-row">
            <button
              type="button"
              className="header-pill-btn danger-outline-btn"
              onClick={() => {
                setResetExpanded(true);
                setResetFeedback(null);
              }}
            >
              {t.resetVaultTriggerButton}
            </button>
          </div>
        ) : (
          <form onSubmit={handleResetVault} className="sub-flow-form">
            <SettingsFeedbackBanner
              feedback={resetFeedback}
              onDismiss={() => setResetFeedback(null)}
              dismissLabel={t.dismissButton}
            />

            <label className="export-ack-label">
              <input
                type="checkbox"
                checked={resetKeepBackup}
                onChange={(e) => setResetKeepBackup(e.target.checked)}
                disabled={isResetting}
              />
              <span>{t.resetVaultKeepBackupLabel}</span>
            </label>

            <div className="form-field-row">
              <label className="form-label">{t.resetVaultConfirmPrompt}</label>
              <input
                type="text"
                className="form-input"
                placeholder={t.resetVaultConfirmPlaceholder}
                value={resetConfirmText}
                onChange={(e) => setResetConfirmText(e.target.value)}
                disabled={isResetting}
              />
            </div>

            <div className="card-actions-row" style={{ marginTop: "2px" }}>
              <button
                type="submit"
                className="danger-action-btn"
                style={{ width: "auto", padding: "8px 14px", fontSize: "var(--font-size-sm)" }}
                disabled={isResetting || resetConfirmText.trim() !== "RESET"}
              >
                {isResetting ? t.resetVaultResetting : t.resetVaultConfirmButton}
              </button>
              <button
                type="button"
                className="header-pill-btn"
                onClick={() => {
                  setResetExpanded(false);
                  setResetConfirmText("");
                  setResetFeedback(null);
                }}
                disabled={isResetting}
              >
                {t.cancelButton}
              </button>
            </div>
          </form>
        )}
      </div>

      <details className="settings-card advanced-details">
        <summary className="advanced-details-summary">
          {t.advancedSectionTitle} — {t.demoTitle}
        </summary>
        <div className="advanced-details-body">
          <div className="card-desc">{t.demoDesc}</div>

          <SettingsFeedbackBanner
            feedback={demoFeedback}
            onDismiss={() => setDemoFeedback(null)}
            dismissLabel={t.dismissButton}
          />

          <div className="card-actions-row">
            <button
              type="button"
              className="primary-action-btn"
              style={{
                width: "auto",
                padding: "7px 14px",
                fontSize: "var(--font-size-sm)",
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                marginTop: 0,
              }}
              onClick={handleLoadDemo}
              disabled={isDemoBusy}
            >
              <IconCheck size={14} />
              <span>{isDemoBusy ? "..." : t.loadDemoButton}</span>
            </button>
            <button
              type="button"
              className="header-pill-btn"
              style={{ color: "#ef4444", padding: "7px 14px" }}
              onClick={handleRemoveDemo}
              disabled={isDemoBusy}
            >
              {isDemoBusy ? "..." : t.removeDemoButton}
            </button>
          </div>
        </div>
      </details>
    </div>
  );
};
