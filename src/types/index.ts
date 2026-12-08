// [ENC-B64::cnB0|Z2Ft|cm9k]
export interface AccountCodeDto {
  id: string;
  issuer: string;
  account: string;
  code: string;
  seconds_remaining: number;
  period: number;
  digits: number;
  algorithm: string;
  favorite?: boolean;
  category?: string | null;
}

export interface AccountSummaryDto {
  id: string;
  issuer: string;
  account: string;
  digits: number;
  period: number;
  algorithm: string;
  account_type: string;
  favorite?: boolean;
  category?: string | null;
}

export interface AddAccountReq {
  issuer: string;
  account: string;
  secret: string;
  algorithm?: string;
  digits?: number;
  period?: number;
  favorite?: boolean;
  category?: string | null;
}

export interface UpdateAccountReq {
  id: string;
  issuer: string;
  account: string;
  secret?: string | null;
  algorithm?: string;
  digits?: number;
  period?: number;
  favorite?: boolean;
  category?: string | null;
}

export type Language = "es" | "en";

export type ThemeMode = "dark" | "light" | "coffee";

export type SettingsTab = "security" | "window" | "appearance" | "data";

export interface QrImageInputDto {
  name: string;
  bytes: number[];
}

export interface ImportFileInputDto {
  name: string;
  bytes: number[];
}

export interface ImportPreviewItemDto {
  index: number;
  issuer: string;
  account: string;
  algorithm: "SHA1" | "SHA256" | "SHA512";
  digits: number;
  period: number;
  is_duplicate: boolean;
  favorite?: boolean;
  category?: string | null;
}

export interface ImportSkippedItemDto {
  source: string;
  reason: string;
}

export interface ImportPreviewResultDto {
  items: ImportPreviewItemDto[];
  skipped: ImportSkippedItemDto[];
  total_found: number;
  ready_count: number;
  duplicate_count: number;
  skipped_count: number;
  detected_format?: string | null;
  format_notice?: string | null;
}

export interface ImportConfirmResultDto {
  imported_count: number;
  skipped_duplicates: number;
}

export interface ExportQrBatchDto {
  batch_index: number;
  batch_size: number;
  account_count: number;
  svg: string;
}

export interface ExportQrResultDto {
  batches: ExportQrBatchDto[];
  total_accounts: number;
}

export interface VaultStatusDto {
  initialized: boolean;
  locked: boolean;
  account_count: number;
  pin_available: boolean;
  pin_enabled: boolean;
  pin_attempts_remaining: number | null;
  passwordless: boolean;
}

export type WindowMode = "popup" | "normal";

export type PopupPosition = "top-right" | "bottom-right" | "center";

export type PopupSizePreset = "compact" | "medium" | "large";

export interface WindowSettingsDto {
  mode: WindowMode | string;
  popup_position: PopupPosition | string;
  popup_size: PopupSizePreset | string;
  normal_width: number;
  normal_height: number;
  normal_decorations: boolean;
  show_in_taskbar_in_popup: boolean;
  always_on_top: boolean;
  auto_hide_on_blur: boolean;
  hide_on_copy: boolean;
  resizable: boolean;
}

export interface StartupSettingsDto {
  autostart_enabled: boolean;
  start_hidden: boolean;
}

export interface SecuritySettingsDto {
  auto_lock_ms: number;
  clipboard_clear_ms: number;
  lock_on_screen_lock: boolean;
}

export interface AppearanceSettingsDto {
  theme: ThemeMode;
  lang: Language;
  mask_codes: boolean;
}

export interface ShortcutSettingsDto {
  enabled: boolean;
}

export interface AppSettingsDto {
  window: WindowSettingsDto;
  startup: StartupSettingsDto;
  security: SecuritySettingsDto;
  appearance: AppearanceSettingsDto;
  shortcut: ShortcutSettingsDto;
}

export interface AutostartStatusDto {
  enabled: boolean;
  start_hidden: boolean;
  is_flatpak: boolean;
  backend: "flatpak-portal" | "xdg-autostart";
  note: string | null;
}

export interface ShortcutStatusDto {
  supported: boolean;
  enabled: boolean;
  is_wayland: boolean;
  is_flatpak: boolean;
  accelerator: string;
  toggle_command: string;
}

export interface EncryptedBackupExportDto {
  filename: string;
  bytes: number[];
  account_count: number;
}

export interface EncryptedBackupSaveResultDto {
  saved: boolean;
  path: string | null;
  filename: string;
  account_count: number;
}

export interface ResetVaultResultDto {
  backup_path: string | null;
}

export const DEFAULT_WINDOW_SETTINGS: WindowSettingsDto = {
  mode: "popup",
  popup_position: "top-right",
  popup_size: "medium",
  normal_width: 640,
  normal_height: 680,
  normal_decorations: true,
  show_in_taskbar_in_popup: false,
  always_on_top: true,
  auto_hide_on_blur: false,
  hide_on_copy: true,
  resizable: true,
};

export const DEFAULT_APP_SETTINGS: AppSettingsDto = {
  window: { ...DEFAULT_WINDOW_SETTINGS },
  startup: {
    autostart_enabled: false,
    start_hidden: false,
  },
  security: {
    auto_lock_ms: 300_000,
    clipboard_clear_ms: 30_000,
    lock_on_screen_lock: true,
  },
  appearance: {
    theme: "dark",
    lang: "es",
    mask_codes: false,
  },
  shortcut: {
    enabled: true,
  },
};

export function normalizeWindowMode(mode?: unknown): WindowMode {
  if (typeof mode !== "string") return "popup";
  const normalized = mode.trim().toLowerCase();
  if (normalized === "normal" || normalized === "taskbar") {
    return "normal";
  }
  if (normalized === "popup" || normalized === "floating" || normalized === "tray-popup") {
    return "popup";
  }
  return "popup";
}

export function normalizePopupSize(size?: unknown): PopupSizePreset {
  if (typeof size !== "string") return "medium";
  const normalized = size.trim().toLowerCase();
  if (normalized === "compact" || normalized === "large" || normalized === "medium") {
    return normalized;
  }
  return "medium";
}

export function normalizeThemeMode(theme?: unknown): ThemeMode {
  if (theme === "light" || theme === "coffee" || theme === "dark") {
    return theme;
  }
  return "dark";
}

export function normalizeLanguage(lang?: unknown): Language {
  if (lang === "en" || lang === "es") {
    return lang;
  }
  return "es";
}

function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

export function normalizeAppSettings(raw: Partial<AppSettingsDto> | null | undefined): AppSettingsDto {
  const win = raw?.window;
  return {
    window: {
      mode: normalizeWindowMode(win?.mode),
      popup_position:
        typeof win?.popup_position === "string" && win.popup_position.trim()
          ? win.popup_position
          : DEFAULT_WINDOW_SETTINGS.popup_position,
      popup_size: normalizePopupSize(win?.popup_size),
      normal_width: clampInt(win?.normal_width, 420, 1600, DEFAULT_WINDOW_SETTINGS.normal_width),
      normal_height: clampInt(win?.normal_height, 520, 1200, DEFAULT_WINDOW_SETTINGS.normal_height),
      normal_decorations:
        typeof win?.normal_decorations === "boolean"
          ? win.normal_decorations
          : DEFAULT_WINDOW_SETTINGS.normal_decorations,
      show_in_taskbar_in_popup:
        typeof win?.show_in_taskbar_in_popup === "boolean"
          ? win.show_in_taskbar_in_popup
          : DEFAULT_WINDOW_SETTINGS.show_in_taskbar_in_popup,
      always_on_top:
        typeof win?.always_on_top === "boolean"
          ? win.always_on_top
          : DEFAULT_WINDOW_SETTINGS.always_on_top,
      auto_hide_on_blur:
        typeof win?.auto_hide_on_blur === "boolean"
          ? win.auto_hide_on_blur
          : DEFAULT_WINDOW_SETTINGS.auto_hide_on_blur,
      hide_on_copy:
        typeof win?.hide_on_copy === "boolean"
          ? win.hide_on_copy
          : DEFAULT_WINDOW_SETTINGS.hide_on_copy,
      resizable:
        typeof win?.resizable === "boolean"
          ? win.resizable
          : DEFAULT_WINDOW_SETTINGS.resizable,
    },
    startup: {
      autostart_enabled:
        typeof raw?.startup?.autostart_enabled === "boolean"
          ? raw.startup.autostart_enabled
          : DEFAULT_APP_SETTINGS.startup.autostart_enabled,
      start_hidden:
        typeof raw?.startup?.start_hidden === "boolean"
          ? raw.startup.start_hidden
          : DEFAULT_APP_SETTINGS.startup.start_hidden,
    },
    security: {
      auto_lock_ms:
        typeof raw?.security?.auto_lock_ms === "number" && raw.security.auto_lock_ms >= 0
          ? raw.security.auto_lock_ms
          : DEFAULT_APP_SETTINGS.security.auto_lock_ms,
      clipboard_clear_ms:
        typeof raw?.security?.clipboard_clear_ms === "number" && raw.security.clipboard_clear_ms >= 0
          ? raw.security.clipboard_clear_ms
          : DEFAULT_APP_SETTINGS.security.clipboard_clear_ms,
      lock_on_screen_lock:
        typeof raw?.security?.lock_on_screen_lock === "boolean"
          ? raw.security.lock_on_screen_lock
          : DEFAULT_APP_SETTINGS.security.lock_on_screen_lock,
    },
    appearance: {
      theme: normalizeThemeMode(raw?.appearance?.theme),
      lang: normalizeLanguage(raw?.appearance?.lang),
      mask_codes:
        typeof raw?.appearance?.mask_codes === "boolean"
          ? raw.appearance.mask_codes
          : DEFAULT_APP_SETTINGS.appearance.mask_codes,
    },
    shortcut: {
      enabled:
        typeof raw?.shortcut?.enabled === "boolean"
          ? raw.shortcut.enabled
          : DEFAULT_APP_SETTINGS.shortcut.enabled,
    },
  };
}

export function parseStoredWindowSettings(
  raw: string | null,
  fallback: WindowSettingsDto = DEFAULT_WINDOW_SETTINGS
): WindowSettingsDto | null {
  if (!raw) return null;
  try {
    const val: unknown = JSON.parse(raw);
    if (!val || typeof val !== "object" || Array.isArray(val)) {
      return null;
    }
    const obj = val as Record<string, unknown>;
    return {
      mode: normalizeWindowMode(obj.mode),
      popup_position:
        typeof obj.popup_position === "string" && obj.popup_position.trim()
          ? obj.popup_position
          : fallback.popup_position,
      popup_size: normalizePopupSize(obj.popup_size ?? fallback.popup_size),
      normal_width: clampInt(obj.normal_width, 420, 1600, fallback.normal_width),
      normal_height: clampInt(obj.normal_height, 520, 1200, fallback.normal_height),
      normal_decorations:
        typeof obj.normal_decorations === "boolean"
          ? obj.normal_decorations
          : fallback.normal_decorations,
      show_in_taskbar_in_popup:
        typeof obj.show_in_taskbar_in_popup === "boolean"
          ? obj.show_in_taskbar_in_popup
          : fallback.show_in_taskbar_in_popup,
      always_on_top:
        typeof obj.always_on_top === "boolean"
          ? obj.always_on_top
          : fallback.always_on_top,
      auto_hide_on_blur:
        typeof obj.auto_hide_on_blur === "boolean"
          ? obj.auto_hide_on_blur
          : fallback.auto_hide_on_blur,
      hide_on_copy:
        typeof obj.hide_on_copy === "boolean"
          ? obj.hide_on_copy
          : fallback.hide_on_copy,
      resizable:
        typeof obj.resizable === "boolean"
          ? obj.resizable
          : fallback.resizable,
    };
  } catch {
    return null;
  }
}

const LEGACY_STORAGE_KEYS = [
  "authdesk_theme",
  "authdesk_lang",
  "authdesk_mask_codes",
  "authdesk_window_settings",
  "authdesk_hide_on_copy",
  "authdesk_autolock_ms",
  "authdesk_clipboard_ms",
  "authdesk_global_shortcut",
] as const;

export function extractLegacyLocalStorageSettings(base: AppSettingsDto): {
  migrated: AppSettingsDto;
  hasLegacyKeys: boolean;
} {
  if (typeof localStorage === "undefined") {
    return { migrated: base, hasLegacyKeys: false };
  }

  let hasLegacyKeys = false;
  for (const key of LEGACY_STORAGE_KEYS) {
    if (localStorage.getItem(key) !== null) {
      hasLegacyKeys = true;
      break;
    }
  }

  if (!hasLegacyKeys) {
    return { migrated: base, hasLegacyKeys: false };
  }

  const migrated = normalizeAppSettings(base);

  const legacyWindow = parseStoredWindowSettings(
    localStorage.getItem("authdesk_window_settings"),
    migrated.window
  );
  if (legacyWindow) {
    migrated.window = legacyWindow;
  }

  const legacyHideOnCopy = localStorage.getItem("authdesk_hide_on_copy");
  if (legacyHideOnCopy !== null) {
    migrated.window.hide_on_copy = legacyHideOnCopy !== "false";
  }

  const legacyTheme = localStorage.getItem("authdesk_theme");
  if (legacyTheme === "dark" || legacyTheme === "light" || legacyTheme === "coffee") {
    migrated.appearance.theme = legacyTheme;
  }

  const legacyLang = localStorage.getItem("authdesk_lang");
  if (legacyLang === "es" || legacyLang === "en") {
    migrated.appearance.lang = legacyLang;
  }

  const legacyMask = localStorage.getItem("authdesk_mask_codes");
  if (legacyMask !== null) {
    migrated.appearance.mask_codes = legacyMask === "true";
  }

  const legacyAutoLock = localStorage.getItem("authdesk_autolock_ms");
  if (legacyAutoLock !== null) {
    const parsed = parseInt(legacyAutoLock, 10);
    if (!Number.isNaN(parsed) && parsed >= 0) {
      migrated.security.auto_lock_ms = parsed;
    }
  }

  const legacyClipboard = localStorage.getItem("authdesk_clipboard_ms");
  if (legacyClipboard !== null) {
    const parsed = parseInt(legacyClipboard, 10);
    if (!Number.isNaN(parsed) && parsed >= 0) {
      migrated.security.clipboard_clear_ms = parsed;
    }
  }

  const legacyShortcut = localStorage.getItem("authdesk_global_shortcut");
  if (legacyShortcut !== null) {
    migrated.shortcut.enabled = legacyShortcut !== "false";
  }

  return { migrated, hasLegacyKeys: true };
}

export function clearLegacyLocalStorageSettings(): void {
  if (typeof localStorage === "undefined") return;
  for (const key of LEGACY_STORAGE_KEYS) {
    localStorage.removeItem(key);
  }
}
