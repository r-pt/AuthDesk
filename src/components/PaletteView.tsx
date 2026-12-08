// [ENC-ROT13::ecg|tnz|ebq]
import React, { useState, useEffect, useRef, useMemo } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useTotpCodes } from "../hooks/useTotpCodes";
import { useClipboard } from "../hooks/useClipboard";
import { AccountItem } from "./AccountItem";
import { AccountFormModal } from "./AccountFormModal";
import { DeleteConfirmModal } from "./DeleteConfirmModal";
import { BrandLogo } from "./BrandLogo";
import { DragBar } from "./DragBar";
import { SettingsModal } from "./SettingsModal";
import { SettingsFeedback, SettingsFeedbackBanner } from "./settings/SettingsFeedbackBanner";
import {
  IconEye,
  IconEyeOff,
  IconPlus,
  IconLock,
  IconSettings,
  IconMoon,
  IconSun,
  IconCoffee,
  IconMinimize,
  IconMaximize,
  IconPanelTop,
  IconStar,
} from "./Icons";
import { getTranslation, Language } from "../i18n";
import {
  ThemeMode,
  AccountCodeDto,
  SettingsTab,
  AppSettingsDto,
  WindowMode,
  DEFAULT_APP_SETTINGS,
  normalizeWindowMode,
} from "../types";

export interface PaletteViewProps {
  theme?: ThemeMode;
  lang?: Language;
  windowMode?: WindowMode;
  normalDecorations?: boolean;
  appSettings?: AppSettingsDto;
  onUpdateSettings?: (next: AppSettingsDto) => Promise<AppSettingsDto>;
  onSyncSettings?: (next: AppSettingsDto) => void;
  onReloadSettings?: () => Promise<void>;
  onToggleWindowMode?: () => void;
  onMinimizeWindow?: () => void;
  pinAvailable?: boolean;
  pinEnabled?: boolean;
  onCycleTheme?: () => void;
  onLock?: () => void;
  onVaultStatusChanged?: () => void;
  onVaultReset?: (backupPath: string | null) => void;
}

type AccountFilter = "all" | "favorites" | string;

export const PaletteView: React.FC<PaletteViewProps> = ({
  theme: propTheme,
  lang: propLang,
  windowMode: propWindowMode,
  appSettings,
  onUpdateSettings,
  onSyncSettings,
  onReloadSettings,
  onToggleWindowMode,
  onMinimizeWindow,
  pinAvailable,
  pinEnabled,
  onCycleTheme,
  onLock,
  onVaultStatusChanged,
  onVaultReset,
}) => {
  const [internalLang] = useState<Language>("es");
  const [internalTheme, setInternalTheme] = useState<ThemeMode>("dark");
  const [internalSettings, setInternalSettings] = useState<AppSettingsDto>(DEFAULT_APP_SETTINGS);

  const effectiveSettings = appSettings ?? internalSettings;
  const lang = propLang ?? effectiveSettings.appearance.lang ?? internalLang;
  const theme = propTheme ?? effectiveSettings.appearance.theme ?? internalTheme;
  const windowMode = propWindowMode ?? normalizeWindowMode(effectiveSettings.window.mode);
  const maskCodes = effectiveSettings.appearance.mask_codes;

  const [searchQuery, setSearchQuery] = useState("");
  const [activeFilter, setActiveFilter] = useState<AccountFilter>("all");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [showSettings, setShowSettings] = useState(false);
  const [settingsInitialTab, setSettingsInitialTab] = useState<SettingsTab>("security");
  const [actionFeedback, setActionFeedback] = useState<SettingsFeedback | null>(null);

  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [editingAccount, setEditingAccount] = useState<AccountCodeDto | null>(null);
  const [deletingAccount, setDeletingAccount] = useState<AccountCodeDto | null>(null);

  const isModalActive =
    showSettings ||
    isAddModalOpen ||
    editingAccount !== null ||
    deletingAccount !== null;
  const isModalActiveRef = useRef(isModalActive);
  isModalActiveRef.current = isModalActive;

  const searchInputRef = useRef<HTMLInputElement>(null);
  const listContainerRef = useRef<HTMLDivElement>(null);

  const t = getTranslation(lang);
  const { accounts, refresh } = useTotpCodes();
  const { copyCode } = useClipboard();

  const handleUpdateSettings = async (next: AppSettingsDto): Promise<AppSettingsDto> => {
    if (onUpdateSettings) {
      return onUpdateSettings(next);
    }
    setInternalSettings(next);
    return next;
  };

  const handleSyncSettings = (next: AppSettingsDto) => {
    if (onSyncSettings) {
      onSyncSettings(next);
    } else {
      setInternalSettings(next);
    }
  };

  const toggleMaskCodes = () => {
    const nextSettings: AppSettingsDto = {
      ...effectiveSettings,
      appearance: {
        ...effectiveSettings.appearance,
        mask_codes: !maskCodes,
      },
    };
    void handleUpdateSettings(nextSettings).catch((err) => {
      console.error("Failed to persist mask_codes", err);
    });
  };

  const cycleTheme = () => {
    if (onCycleTheme) {
      onCycleTheme();
    } else {
      const themes: ThemeMode[] = ["dark", "light", "coffee"];
      setInternalTheme((prev) => themes[(themes.indexOf(prev) + 1) % themes.length]);
    }
  };

  useEffect(() => {
    invoke("set_suppress_auto_hide", { suppressed: isModalActive }).catch(() => {});
  }, [isModalActive]);

  useEffect(() => {
    return () => {
      invoke("set_suppress_auto_hide", { suppressed: false }).catch(() => {});
    };
  }, []);

  const hasFavorites = useMemo(
    () => accounts.some((acc) => Boolean(acc.favorite)),
    [accounts]
  );

  const categories = useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    for (const acc of accounts) {
      const cat = acc.category?.trim();
      if (cat && !seen.has(cat.toLowerCase())) {
        seen.add(cat.toLowerCase());
        list.push(cat);
      }
    }
    return list;
  }, [accounts]);

  const showFilterBar = hasFavorites || categories.length > 0;

  useEffect(() => {
    if (activeFilter === "all") return;
    if (activeFilter === "favorites") {
      if (!hasFavorites) setActiveFilter("all");
      return;
    }
    const stillExists = categories.some(
      (cat) => cat.toLowerCase() === activeFilter.toLowerCase()
    );
    if (!stillExists) {
      setActiveFilter("all");
    }
  }, [activeFilter, hasFavorites, categories]);

  const sortedAccounts = useMemo(() => {
    const favs: AccountCodeDto[] = [];
    const rest: AccountCodeDto[] = [];
    for (const acc of accounts) {
      if (acc.favorite) {
        favs.push(acc);
      } else {
        rest.push(acc);
      }
    }
    return [...favs, ...rest];
  }, [accounts]);

  const filteredAccounts = useMemo(() => {
    let list = sortedAccounts;

    if (activeFilter === "favorites") {
      list = list.filter((acc) => Boolean(acc.favorite));
    } else if (activeFilter !== "all") {
      const target = activeFilter.toLowerCase();
      list = list.filter((acc) => (acc.category?.trim().toLowerCase() ?? "") === target);
    }

    const q = searchQuery.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (acc) =>
        acc.issuer.toLowerCase().includes(q) ||
        acc.account.toLowerCase().includes(q) ||
        (acc.category?.toLowerCase().includes(q) ?? false)
    );
  }, [sortedAccounts, activeFilter, searchQuery]);

  const canReorder = !searchQuery.trim() && activeFilter === "all";

  useEffect(() => {
    setSelectedIndex(0);
  }, [searchQuery, activeFilter]);

  useEffect(() => {
    setSelectedIndex((prev) =>
      filteredAccounts.length === 0 ? 0 : Math.min(prev, filteredAccounts.length - 1)
    );
  }, [filteredAccounts.length]);

  useEffect(() => {
    const handleFocus = () => {
      if (isModalActiveRef.current) {
        return;
      }
      setSearchQuery("");
      setSelectedIndex(0);
      setShowSettings(false);
      setIsAddModalOpen(false);
      setEditingAccount(null);
      setDeletingAccount(null);
      searchInputRef.current?.focus();
    };

    window.addEventListener("focus", handleFocus);
    return () => window.removeEventListener("focus", handleFocus);
  }, []);

  const hideWindow = async () => {
    try {
      await invoke("hide_window");
    } catch {
      try {
        const { getCurrentWindow } = await import("@tauri-apps/api/window");
        await getCurrentWindow().hide();
      } catch {}
    }
  };

  const copyAndHide = async (code: string) => {
    const hideOnCopy = effectiveSettings.window.hide_on_copy;
    if (!code) {
      await hideWindow();
      return;
    }

    setActionFeedback(null);
    try {
      await copyCode(code);
    } catch (err) {
      setActionFeedback({ message: String(err), type: "error" });
      return;
    }
    if (hideOnCopy) {
      await hideWindow();
    }
  };

  const handleToggleFavorite = async (accountId: string) => {
    setActionFeedback(null);
    try {
      await invoke("toggle_favorite", { accountId });
      await refresh();
    } catch (err) {
      setActionFeedback({ message: String(err), type: "error" });
    }
  };

  const handleMoveAccount = async (fromIndex: number, toIndex: number) => {
    if (!canReorder) return;
    if (
      fromIndex < 0 ||
      toIndex < 0 ||
      fromIndex >= sortedAccounts.length ||
      toIndex >= sortedAccounts.length
    ) {
      return;
    }
    if (Boolean(sortedAccounts[fromIndex]?.favorite) !== Boolean(sortedAccounts[toIndex]?.favorite)) {
      return;
    }

    const updated = [...sortedAccounts];
    const [moved] = updated.splice(fromIndex, 1);
    updated.splice(toIndex, 0, moved);
    setSelectedIndex(toIndex);

    const accountIds = updated.map((a) => a.id);
    try {
      await invoke("reorder_accounts", { accountIds });
      await refresh();
    } catch (err) {
      setActionFeedback({ message: String(err), type: "error" });
    }
  };

  useEffect(() => {
    const handleKeyDown = async (e: KeyboardEvent) => {
      if (isModalActive) {
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setIsAddModalOpen(true);
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
        if (onLock) {
          e.preventDefault();
          onLock();
        }
        return;
      }

      if (e.altKey && e.key === "ArrowUp") {
        e.preventDefault();
        if (canReorder && selectedIndex > 0) {
          void handleMoveAccount(selectedIndex, selectedIndex - 1);
        }
        return;
      }

      if (e.altKey && e.key === "ArrowDown") {
        e.preventDefault();
        if (canReorder && selectedIndex < filteredAccounts.length - 1) {
          void handleMoveAccount(selectedIndex, selectedIndex + 1);
        }
        return;
      }

      if (e.key === "Escape") {
        e.preventDefault();
        await copyAndHide("");
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((prev) =>
          filteredAccounts.length > 0 ? (prev + 1) % filteredAccounts.length : 0
        );
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((prev) =>
          filteredAccounts.length > 0
            ? (prev - 1 + filteredAccounts.length) % filteredAccounts.length
            : 0
        );
      } else if (e.key === "Enter") {
        const target = e.target as HTMLElement | null;
        if (
          target &&
          target !== searchInputRef.current &&
          target.closest('button, a, select, input, textarea, [role="button"]')
        ) {
          return;
        }
        e.preventDefault();
        if (filteredAccounts[selectedIndex]) {
          await copyAndHide(filteredAccounts[selectedIndex].code);
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [filteredAccounts, selectedIndex, isModalActive, canReorder, onLock, effectiveSettings.window.hide_on_copy]);

  useEffect(() => {
    if (!listContainerRef.current) return;
    const items = listContainerRef.current.querySelectorAll(".account-item");
    const activeItem = items[selectedIndex] as HTMLElement | undefined;
    if (activeItem) {
      activeItem.scrollIntoView({ block: "nearest" });
    }
  }, [selectedIndex]);

  return (
    <div
      className={propTheme !== undefined ? "palette-view-shell" : "palette-container"}
      data-theme={propTheme !== undefined ? undefined : theme}
    >
      <DragBar />
      <div className="search-header">
        <BrandLogo size={22} />
        <input
          ref={searchInputRef}
          type="text"
          className="search-input"
          placeholder={t.searchPlaceholder}
          value={searchQuery}
          onChange={(e: React.ChangeEvent<HTMLInputElement>) => setSearchQuery(e.target.value)}
        />
        <button
          type="button"
          className="theme-toggle"
          onClick={toggleMaskCodes}
          title={maskCodes ? t.showCodes : t.hideCodes}
          aria-label="Toggle code masking"
        >
          {maskCodes ? <IconEyeOff size={18} /> : <IconEye size={18} />}
        </button>
        <button
          type="button"
          className="theme-toggle"
          onClick={() => setIsAddModalOpen(true)}
          title={t.addAccount}
          aria-label="Add account"
        >
          <IconPlus size={18} />
        </button>
        {onLock && (
          <button
            type="button"
            className="theme-toggle"
            onClick={onLock}
            title={t.trayLock}
            aria-label="Lock"
          >
            <IconLock size={18} />
          </button>
        )}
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
          className="theme-toggle"
          onClick={() => {
            setSettingsInitialTab("security");
            setShowSettings((prev) => !prev);
          }}
          title={t.settingsTitle}
          aria-label="Settings"
        >
          <IconSettings size={18} />
        </button>
        <button
          type="button"
          className="theme-toggle"
          onClick={cycleTheme}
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

      {showFilterBar && (
        <div className="category-filter-bar" role="tablist" aria-label="Account filters">
          <button
            type="button"
            className={`category-filter-pill ${activeFilter === "all" ? "active" : ""}`}
            onClick={() => setActiveFilter("all")}
          >
            {t.filterAll}
          </button>
          {hasFavorites && (
            <button
              type="button"
              className={`category-filter-pill ${activeFilter === "favorites" ? "active" : ""}`}
              onClick={() =>
                setActiveFilter((prev) => (prev === "favorites" ? "all" : "favorites"))
              }
              title={t.filterFavorites}
            >
              <IconStar size={11} filled={activeFilter === "favorites"} />
              <span>{t.filterFavorites}</span>
            </button>
          )}
          {categories.map((cat) => {
            const isActive =
              activeFilter !== "all" &&
              activeFilter !== "favorites" &&
              activeFilter.toLowerCase() === cat.toLowerCase();
            return (
              <button
                key={cat}
                type="button"
                className={`category-filter-pill ${isActive ? "active" : ""}`}
                onClick={() => setActiveFilter((prev) => (prev.toLowerCase() === cat.toLowerCase() ? "all" : cat))}
              >
                {cat}
              </button>
            );
          })}
        </div>
      )}

      {actionFeedback && (
        <div style={{ padding: "0 12px 6px" }}>
          <SettingsFeedbackBanner
            feedback={actionFeedback}
            onDismiss={() => setActionFeedback(null)}
            dismissLabel={t.dismissButton}
          />
        </div>
      )}

      <div className="account-list" ref={listContainerRef}>
        {filteredAccounts.length === 0 ? (
          <div
            style={{
              textAlign: "center",
              padding: "32px 16px",
              color: "var(--text-secondary)",
              fontSize: "var(--font-size-base-sm)",
            }}
          >
            {t.emptyAccounts}
          </div>
        ) : (
          filteredAccounts.map((acc, index) => {
            const canMoveUp =
              canReorder &&
              index > 0 &&
              Boolean(filteredAccounts[index - 1]?.favorite) === Boolean(acc.favorite);
            const canMoveDown =
              canReorder &&
              index < filteredAccounts.length - 1 &&
              Boolean(filteredAccounts[index + 1]?.favorite) === Boolean(acc.favorite);
            return (
              <AccountItem
                key={acc.id}
                account={acc}
                isSelected={index === selectedIndex}
                maskCodes={maskCodes}
                isFirst={!canMoveUp}
                isLast={!canMoveDown}
                canReorder={canReorder}
                favoriteTitle={acc.favorite ? t.unpinFavoriteAction : t.pinFavoriteAction}
                onSelect={() => setSelectedIndex(index)}
                onCopy={() => copyAndHide(acc.code)}
                onToggleFavorite={() => void handleToggleFavorite(acc.id)}
                onEdit={() => setEditingAccount(acc)}
                onDelete={() => setDeletingAccount(acc)}
                onMoveUp={() => void handleMoveAccount(index, index - 1)}
                onMoveDown={() => void handleMoveAccount(index, index + 1)}
              />
            );
          })
        )}
      </div>

      <div className="palette-footer">
        <div>
          <span className="key-hint">↵</span>
          <span>{t.pressEnterToCopy}</span>
        </div>
        <div>
          <span className="key-hint">Esc</span>
          <span>{t.pressEscToHide}</span>
        </div>
      </div>

      <SettingsModal
        isOpen={showSettings}
        initialTab={settingsInitialTab}
        onClose={() => {
          setShowSettings(false);
          setSettingsInitialTab("security");
        }}
        lang={lang}
        appSettings={effectiveSettings}
        onUpdateSettings={handleUpdateSettings}
        onSyncSettings={handleSyncSettings}
        onReloadSettings={onReloadSettings}
        pinAvailable={pinAvailable ?? false}
        pinEnabled={pinEnabled ?? false}
        onVaultStatusChanged={() => {
          if (onVaultStatusChanged) onVaultStatusChanged();
        }}
        onVaultReset={onVaultReset}
        onAccountsChanged={() => {
          refresh();
        }}
      />

      <AccountFormModal
        isOpen={isAddModalOpen}
        mode="add"
        account={null}
        existingAccounts={accounts}
        lang={lang}
        onClose={() => setIsAddModalOpen(false)}
        onSuccess={() => {
          refresh();
          if (onVaultStatusChanged) onVaultStatusChanged();
        }}
        onOpenImportExport={() => {
          setIsAddModalOpen(false);
          setSettingsInitialTab("data");
          setShowSettings(true);
        }}
      />

      <AccountFormModal
        isOpen={editingAccount !== null}
        mode="edit"
        account={editingAccount}
        existingAccounts={accounts}
        lang={lang}
        onClose={() => setEditingAccount(null)}
        onSuccess={() => {
          refresh();
          if (onVaultStatusChanged) onVaultStatusChanged();
        }}
      />

      <DeleteConfirmModal
        isOpen={deletingAccount !== null}
        account={deletingAccount}
        lang={lang}
        onClose={() => setDeletingAccount(null)}
        onSuccess={() => {
          refresh();
          if (onVaultStatusChanged) onVaultStatusChanged();
        }}
      />
    </div>
  );
};
