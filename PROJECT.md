# AuthDesk Technical Specification (`v0.3.0`)

## 1. System Overview & Trust Boundaries

AuthDesk (`com.rod.authdesk`) is an offline Linux desktop TOTP authenticator built with Tauri v2, React 18 + TypeScript (Vite 6), and a Rust backend (`authdesk_lib`).

- **Zero-Network Enforcement**:
  - WebView CSP (`src-tauri/tauri.conf.json`):
    `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none';`
  - `src-tauri/Cargo.toml` contains no HTTP, TCP, or networking crates.
- **IPC Secret Boundary**:
  - Plaintext credentials (`password`, `pin`, `current_credential`, `backup_password`) and Base32 `secret` / import payloads cross IPC only on write/unlock/import/export inputs from the React frontend to Rust (`init_vault`, `unlock_vault`, `set_pin`, `unlock_with_pin`, `disable_pin`, `add_account`, `update_account`, `set_master_password`, `remove_master_password`, `change_master_password`, `stage_import_uris`, `stage_import_qr_images`, `stage_import_files`, `export_vault_qr_batches`, `export_encrypted_backup`, `export_encrypted_backup_to_file`, `import_encrypted_backup`).
  - The Rust backend **never returns** plaintext `secret` fields, Master Keys (`MasterKey`), Key Encryption Keys (`DerivedKek`), or `DeviceKey` values on vault/account/preview DTOs (`AccountCodeDto`, `AccountSummaryDto`, `ImportPreviewItemDto`, `ImportSkippedItemDto`, `ImportPreviewResultDto`, `ImportConfirmResultDto`). Staged import `Account` entries remain strictly inside `AppState.staged_import: RwLock<Vec<Account>>` until `confirm_staged_import`, `cancel_staged_import`, or `lock_vault` zeroizes and clears them.
  - Sensitive structs (`MasterKey`, `DerivedKek`, `DeviceKey`, `Account`, `AddAccountDto`, `UpdateAccountDto`, `QrImageInputDto`, `ImportFileInputDto`, `ExportQrBatchDto`, `EncryptedBackupExportDto`, `MigrationOtpParameters`) implement custom `Debug` formatters redacting secrets/bytes/SVGs (`[REDACTED]` or `bytes_len`), and `Account`, `AddAccountDto`, `UpdateAccountDto`, `QrImageInputDto`, `ImportFileInputDto`, and `ExportQrBatchDto` implement `Drop` to zeroize buffers via `zeroize::Zeroize`.
  - Incoming `password`, `pin`, `uris_text`, `credential`, `current_credential`, `backup_password`, and clipboard `code` `String` arguments in Tauri command handlers and `unlock_*`/`set_*` paths are wiped via `zeroize::Zeroize`.
  - `export_vault_qr_batches` returns plaintext Google Authenticator `otpauth-migration://` QR SVGs (`<= 10` accounts/batch) only when the vault is unlocked, `confirmed_warning == true`, and caller re-authentication succeeds (Master Password when `!passwordless`, 6-digit PIN when `passwordless && pin_enabled` under the 5-attempt lockout, or warning-only when `passwordless && !pin_enabled`), rejecting empty vaults cleanly. The frontend renders SVGs via `<img src="data:image/svg+xml;utf8,..." />` (without `dangerouslySetInnerHTML`) and clears exported batches and credentials on close, `Escape`, tab switch, vault lock, or unmount.
- **State Persistence Split**:
  - **Backend (`AppState` + `vault.enc` + `settings.json` + Secret Service)**: Owns encrypted accounts (`vault.enc`), persistent application settings (`$XDG_CONFIG_HOME/authdesk/settings.json`, `0600`/`0700` atomic writes via `get_app_settings` / `update_app_settings`), cryptographic unlock state (`RwLock<Option<MasterKey>>`), ephemeral import staging (`staged_import: RwLock<Vec<Account>>`), PIN failed attempt counter (`AtomicU32`), and runtime window state (`RwLock<WindowSettingsDto>`).
  - **Frontend (`src/`)**: Performs one-time migration of legacy `localStorage` preference keys into Rust `settings.json` and syncs UI state with backend DTOs.

---

## 2. Cryptography, Storage & Keyring Specification

### Vault Envelope & KDF (`VaultEnvelope` v1)

Defined in [`src-tauri/src/storage/vault_file.rs`](file:///home/rod/Desktop/Proyects/AuthDesk/src-tauri/src/storage/vault_file.rs):

- **Header**: `magic = "AUTHDESK_VAULT"`, `version = 1`, `created_at` (`i64`), `updated_at` (`i64`), `passwordless` (`bool`, `#[serde(default)]`).
- **KDF (`KdfConfig`)**:
  - `algorithm = "Argon2id"` (`Version::V0x13`)
  - `m_cost_kib = 65536` (`64 MiB`, validated `>= 65536`)
  - `t_cost = 3` (validated `>= 3`)
  - `p_cost = 1` (validated `== 1` in `kdf.rs` and `vault_file.rs`)
  - `salt_b64`: Base64-encoded random salt (`RECOMMENDED_SALT_LEN = 32` bytes, minimum `16` bytes)
- **Cipher (`src-tauri/src/crypto/aead.rs`)**:
  - **XChaCha20-Poly1305** with 24-byte `OsRng` nonces and 16-byte Poly1305 authentication tags.
  - `wrapped_master_key`: Encrypts the 32-byte `MasterKey` under the derived `DerivedKek` (`48`-byte ciphertext).
  - `payload`: Encrypts JSON-serialized `VaultPayload { version: 1, accounts: Vec<Account> }` under the 32-byte `MasterKey`.
- **Domain-Separated AADs**:
  - **Wrapped Master Key AAD**: `b"AUTHDESK_MK_V1:" || version.to_be_bytes() || m_cost.to_be_bytes() || t_cost.to_be_bytes() || p_cost.to_be_bytes() || salt`
  - **Payload AAD**: `b"AUTHDESK_PAYLOAD_V1:" || version.to_be_bytes() || updated_at.to_be_bytes()`
  - **PIN Wrapped Master Key AAD**: `b"AUTHDESK_PIN_MK_V1"` (`PIN_AAD`)

### Authentication Modes & Keyring (`src-tauri/src/crypto/keyring.rs`)

OS Keyring integration uses `keyring` v3 (`sync-secret-service`, `crypto-rust`) under `KEYRING_SERVICE = "authdesk"`:

| Keyring Entry Key | Value | Purpose |
| :--- | :--- | :--- |
| `"device-key"` | Base64 32-byte `DeviceKey` (`OsRng`) | Keyed secret passed to `Argon2::new_with_secret` in `derive_pin_kek` |
| `"pin-blob"` | JSON `PinBlob` (`version`, Argon2id costs, `salt_b64`, `nonce_b64`, `ciphertext_b64`) | `MasterKey` wrapped under `pin_kek` with `PIN_AAD` |
| `"passwordless-mk"` | Base64 32-byte `MasterKey` | Cached `MasterKey` required for passwordless vault creation and auto-unlock |
| `"probe"` | Probed via `get_secret()` | Secret Service availability check in `is_available()` |

- **Master Password Mode**: Standard Argon2id KDF wraps/unwraps `MasterKey`. `set_master_password`, `change_master_password`, and `remove_master_password` decrypt/verify `VaultPayload`, rotate `MasterKey` via `generate_master_key()` (whenever no PIN is active during password setup/change, and unconditionally on `remove_master_password`), re-encrypt `VaultPayload` with a fresh timestamp AAD, and execute `atomic_write_file` twice so `vault.enc.bak` is overwritten with the new envelope and old passwords/keys are invalidated in `.bak`.
- **6-Digit PIN Mode**: Requires Secret Service availability (`pin_available == true`) and an unlocked vault to enable (with credential verification via `set_pin_with_credential` / `disable_pin_with_credential`). Wrong PIN attempts increment `pin_failed_attempts: AtomicU32` (max `5`). In Master Password + PIN mode, reaching `5` failed attempts calls `delete_pin_blob()` and falls back to Master Password unlock. In Passwordless + PIN mode, reaching `5` failed attempts keeps `pin-blob` intact, disables numeric input in `PinKeypadView.tsx`, and blocks `auto_unlock_if_passwordless()` (and `get_vault_status()` auto-unlock) for the active session (`pin_failed_attempts > 0`).
- **Passwordless Mode**: Requires an available OS Secret Service keyring (`passwordless-mk`) with no static fallback key; fails cleanly if the keyring or `passwordless-mk` entry is unavailable. When a PIN is enabled (`is_pin_enabled()`), `auto_unlock_if_passwordless()` returns `Ok(false)` and `get_vault_status()` skips auto-unlock.
- **Lock Capability Invariant (`can_lock_vault`)**:
  - `can_lock_vault() == vault_path.exists() && (!is_passwordless() || is_pin_enabled())`
  - System tray `"Bloquear"`, `PaletteView` lock icon button, `Ctrl+L`, and inactivity auto-lock are enabled only when `can_lock_vault()` is `true`.

### Atomic Filesystem Storage (`src-tauri/src/storage/atomic.rs`, `settings_file.rs`)

- **Vault Directory (`default_vault_dir`)**: `$XDG_DATA_HOME/authdesk` -> `$HOME/.local/share/authdesk` -> `/tmp/authdesk` (`vault.enc`, `vault.enc.bak`).
- **Settings Directory (`default_settings_dir`)**: `$XDG_CONFIG_HOME/authdesk` -> `$HOME/.config/authdesk` -> `/tmp/authdesk` (`settings.json`).
- **POSIX Permissions**: Directories hardened to `0700`; temporary files (`*.tmp.*`), `vault.enc`, `vault.enc.bak`, and `settings.json` hardened to `0600`.
- **Write Sequence**: Write temp file (`O_CREAT | O_EXCL`, `0600`) -> `flush()` + `sync_all()` -> rotate existing `vault.enc` to `vault.enc.bak` (for vault writes) -> `rename(tmp, target)` -> `sync_all()` on parent directory -> harden `0600`.
- **Corruption Recovery (`safe_read_file`)**: Automatically copies `vault.enc.bak` over `vault.enc` if `vault.enc` fails JSON deserialization or `VaultEnvelope::validate()`.

### Known Architectural & Security Caveats (Current Behavior)

- **Secret Service Session Isolation**: `device-key`, `pin-blob`, and `passwordless-mk` reside in the user's unlocked desktop Secret Service session (software-backed, not hardware/TPM-bound).
- **Plaintext Migration QR Export**: `export_vault_qr_batches` intentionally emits unencrypted `otpauth-migration://` QR SVGs for Google Authenticator compatibility; exposure is mitigated via explicit warning acknowledgment, Master Password/PIN re-authentication (when configured), and immediate state clearing in `SettingsModal.tsx`.
- **Wayland Shortcut & Screen-Lock Monitors**:
  - On Wayland, `shortcut.rs` skips global shortcut registration (`supported: false`) and returns the compositor command (`flatpak run com.rod.authdesk --toggle` or `authdesk --toggle`), while on X11 `toggle_global_shortcut` propagates registration errors via `Result<ShortcutStatusDto, String>`.
  - `lib.rs` enforces inactivity auto-lock and conditional clipboard clearing (`copy_code_secure`) in Rust threads and monitors `org.freedesktop.ScreenSaver`, `org.kde.screensaver`, and `org.freedesktop.login1` via `gdbus monitor` when `lock_on_screen_lock` is enabled.

---

## 3. Window Management, Desktop Integration & Flatpak (`v0.3.0`)

- **Dual Window Modes (`WindowSettingsDto`)**:
  - `"popup"` (default; normalizes legacy `"floating"` and `"tray-popup"`): Undecorated (`decorations: false`), configurable taskbar visibility (`show_in_taskbar_in_popup`, default `false`), and fixed logical size presets via `popup_size` (`"compact"` `380x500`, `"medium"` `440x580` default, `"large"` `520x660`).
  - `"normal"` (normalizes `"taskbar"`): Shown in taskbar (`skipTaskbar: false`), configurable native decorations (`normal_decorations`, default `true`), resizable (`resizable: true` default), and persisted logical dimensions (`normal_width` default `640`, clamped `420..=1600`; `normal_height` default `680`, clamped `520..=1200`) with `reset_normal_window_size`.
- **Active-Monitor Positioning & Wayland Fallback**:
  - On X11, `position_popup_window` selects the monitor containing the click/cursor coordinates and places the window within `monitor.work_area()` (`top-right`, `bottom-right`, `center`, or anchored near tray click coordinates).
  - Wayland detection (`is_wayland` / `detect_wayland` via `WAYLAND_DISPLAY` and `XDG_SESSION_TYPE`) falls back to `win.center()`.
- **Startup, Single Instance, System Tray & Flatpak Sandbox**:
  - Launching `authdesk` shows the palette window immediately unless `--hidden` is passed (`start_hidden` via `org.freedesktop.portal.Desktop` `RequestBackground` in Flatpak or XDG autostart on host).
  - `tauri_plugin_single_instance` handles secondary launches (`--toggle` calls `toggle_palette_window`; normal launch shows and focuses).
  - `enableGTKAppId: true` in `src-tauri/tauri.conf.json` paired with `StartupWMClass=com.rod.authdesk` in `packaging/flatpak/com.rod.authdesk.desktop` ensures KDE Wayland taskbar icons resolve to `com.rod.authdesk` (PNG `32`/`128`/`256`/`512` + scalable SVG).
  - Inside Flatpak, `resolve_tray_temp_dir` sets `TrayIconBuilder::temp_dir_path` under `$XDG_RUNTIME_DIR/app/<flatpak_id>/tray` (`0700`) so SNI tray icons remain visible across the sandbox boundary.
  - Hardened Flatpak permissions (`packaging/flatpak/build-flatpak.sh`, `packaging/flatpak/com.rod.authdesk.yml`): zero network (`--share=network` omitted) and zero host/home filesystem access (`--filesystem=home`/`host` omitted), granting only `--share=ipc`, `--socket=wayland`, `--socket=fallback-x11`, `--device=dri`, session bus `--talk-name` (`org.freedesktop.secrets`, `org.kde.StatusNotifierWatcher`, `org.freedesktop.ScreenSaver`, `org.kde.screensaver`), system bus `--system-talk-name=org.freedesktop.login1`, and `--env=LD_LIBRARY_PATH=/app/lib` for bundled `libayatana-appindicator3.so.1`, `libdbusmenu-glib.so.4`, and `libdbusmenu-gtk3.so.4`.

---

## 4. Interface Contracts (All 53 Tauri IPC Commands & DTOs)

Registered in `tauri::generate_handler!` ([`src-tauri/src/lib.rs`](file:///home/rod/Desktop/Proyects/AuthDesk/src-tauri/src/lib.rs)):

### Vault & Authentication Commands (12)
1. `get_vault_status() -> VaultStatusDto`
2. `init_vault(password: String) -> Result<(), String>`
3. `unlock_vault(password: String) -> Result<(), String>`
4. `lock_vault() -> Result<(), String>`
5. `create_vault_passwordless() -> Result<(), String>`
6. `auto_unlock_if_passwordless() -> Result<bool, String>`
7. `set_master_password(current_password: Option<String>, new_password: String) -> Result<(), String>`
8. `remove_master_password(current_password: String) -> Result<(), String>`
9. `change_master_password(current_password: String, new_password: String) -> Result<(), String>`
10. `set_pin(pin: String, current_credential: Option<String>) -> Result<(), String>`
11. `unlock_with_pin(pin: String) -> Result<(), String>`
12. `disable_pin(current_credential: Option<String>) -> Result<(), String>`

### Account, TOTP, Import & Backup Commands (20)
13. `current_codes() -> Result<Vec<AccountCodeDto>, String>`
14. `list_accounts() -> Result<Vec<AccountSummaryDto>, String>`
15. `add_account(req: AddAccountDto) -> Result<AccountSummaryDto, String>`
16. `update_account(req: UpdateAccountDto) -> Result<AccountSummaryDto, String>`
17. `delete_account(account_id: String) -> Result<bool, String>`
18. `reorder_accounts(account_ids: Vec<String>) -> Result<(), String>`
19. `toggle_favorite(account_id: String) -> Result<AccountSummaryDto, String>`
20. `set_account_category(account_id: String, category: Option<String>) -> Result<AccountSummaryDto, String>`
21. `load_demo_accounts() -> Result<usize, String>`
22. `remove_demo_accounts() -> Result<usize, String>`
23. `stage_import_uris(uris_text: String) -> Result<ImportPreviewResultDto, String>`
24. `stage_import_qr_images(images: Vec<QrImageInputDto>) -> Result<ImportPreviewResultDto, String>`
25. `stage_import_files(files: Vec<ImportFileInputDto>) -> Result<ImportPreviewResultDto, String>`
26. `confirm_staged_import(selected_indices: Vec<usize>) -> Result<ImportConfirmResultDto, String>`
27. `cancel_staged_import() -> Result<(), String>`
28. `export_vault_qr_batches(credential: Option<String>, confirmed_warning: bool) -> Result<ExportQrResultDto, String>`
29. `export_encrypted_backup(current_credential: Option<String>, backup_password: String) -> Result<EncryptedBackupExportDto, String>`
30. `export_encrypted_backup_to_file(current_credential: Option<String>, backup_password: String) -> Result<EncryptedBackupSaveResultDto, String>`
31. `import_encrypted_backup(backup_bytes: Vec<u8>, backup_password: String, replace_existing: bool) -> Result<ImportConfirmResultDto, String>`
32. `reset_vault(confirmation: String, keep_backup: bool) -> Result<ResetVaultResultDto, String>`

### Settings, Window, Clipboard & Desktop Commands (21)
33. `get_app_settings() -> AppSettingsDto`
34. `update_app_settings(settings: AppSettingsDto) -> Result<AppSettingsDto, String>`
35. `set_suppress_auto_hide(suppressed: bool) -> Result<(), String>`
36. `report_activity() -> Result<(), String>`
37. `copy_code_secure(code: String) -> Result<(), String>`
38. `get_autostart_status() -> AutostartStatusDto`
39. `set_autostart(enabled: bool, start_hidden: bool) -> Result<AutostartStatusDto, String>`
40. `get_shortcut_status() -> ShortcutStatusDto`
41. `toggle_global_shortcut(enabled: bool) -> Result<ShortcutStatusDto, String>`
42. `get_window_settings() -> WindowSettingsDto`
43. `set_window_mode(mode: String) -> Result<(), String>`
44. `toggle_window_mode() -> Result<AppSettingsDto, String>`
45. `minimize_window() -> Result<(), String>`
46. `reset_normal_window_size() -> Result<AppSettingsDto, String>`
47. `set_window_resizable(resizable: bool) -> Result<(), String>`
48. `set_popup_position(pos: String) -> Result<(), String>`
49. `set_always_on_top(enabled: bool) -> Result<(), String>`
50. `set_auto_hide_on_blur(enabled: bool) -> Result<(), String>`
51. `is_wayland() -> bool`
52. `start_window_drag() -> Result<(), String>`
53. `hide_window() -> Result<(), String>`

*(Note: 12 + 20 + 21 = 53 total `#[tauri::command]` handlers registered in `tauri::generate_handler!`, matching `lib.rs`.)*

### Canonical DTO Schemas ([`src-tauri/src/models.rs`](file:///home/rod/Desktop/Proyects/AuthDesk/src-tauri/src/models.rs))

```rust
pub struct VaultStatusDto {
    pub initialized: bool,
    pub locked: bool,
    pub account_count: usize,
    pub pin_available: bool,
    pub pin_enabled: bool,
    pub pin_attempts_remaining: Option<u32>,
    pub passwordless: bool,
}

pub struct AccountCodeDto {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub code: String,
    pub seconds_remaining: u64,
    pub period: u64,
    pub digits: u32,
    pub algorithm: Algorithm, // "SHA1" | "SHA256" | "SHA512"
    pub favorite: bool,
    pub category: Option<String>,
}

pub struct AccountSummaryDto {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub digits: u32,
    pub period: u64,
    pub algorithm: Algorithm,
    pub account_type: AccountType, // "TOTP" | "HOTP"
    pub favorite: bool,
    pub category: Option<String>,
}

pub struct AddAccountDto {
    pub issuer: String,
    pub account: String,
    pub secret: String,
    pub algorithm: Option<Algorithm>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
    pub favorite: Option<bool>,
    pub category: Option<String>,
}

pub struct UpdateAccountDto {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub secret: Option<String>,
    pub algorithm: Option<Algorithm>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
    pub favorite: Option<bool>,
    pub category: Option<String>,
}

pub struct WindowSettingsDto {
    pub mode: String,                    // "popup" | "normal"
    pub popup_position: String,          // "top-right" | "bottom-right" | "center"
    pub popup_size: String,              // "compact" | "medium" | "large"
    pub normal_width: u32,               // 420..=1600 (default 640)
    pub normal_height: u32,              // 520..=1200 (default 680)
    pub normal_decorations: bool,        // default true
    pub show_in_taskbar_in_popup: bool,  // default false
    pub always_on_top: bool,             // default true
    pub auto_hide_on_blur: bool,         // default false
    pub hide_on_copy: bool,              // default true
    pub resizable: bool,                 // default true
}

pub struct StartupSettingsDto {
    pub autostart_enabled: bool,
    pub start_hidden: bool,
}

pub struct SecuritySettingsDto {
    pub auto_lock_ms: u64,
    pub clipboard_clear_ms: u64,
    pub lock_on_screen_lock: bool,
}

pub struct AppearanceSettingsDto {
    pub theme: String,       // "dark" | "light" | "coffee"
    pub lang: String,        // "es" | "en"
    pub mask_codes: bool,
}

pub struct ShortcutSettingsDto {
    pub enabled: bool,
}

pub struct AppSettingsDto {
    pub window: WindowSettingsDto,
    pub startup: StartupSettingsDto,
    pub security: SecuritySettingsDto,
    pub appearance: AppearanceSettingsDto,
    pub shortcut: ShortcutSettingsDto,
}

pub struct AutostartStatusDto {
    pub enabled: bool,
    pub start_hidden: bool,
    pub is_flatpak: bool,
    pub backend: String,
    pub note: Option<String>,
}

pub struct ShortcutStatusDto {
    pub supported: bool,
    pub enabled: bool,
    pub is_wayland: bool,
    pub is_flatpak: bool,
    pub accelerator: String,
    pub toggle_command: String,
}

pub struct ImportPreviewItemDto {
    pub index: usize,
    pub issuer: String,
    pub account: String,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub is_duplicate: bool,
    pub favorite: bool,
    pub category: Option<String>,
}

pub struct ImportSkippedItemDto {
    pub source: String,
    pub reason: String,
}

pub struct ImportPreviewResultDto {
    pub items: Vec<ImportPreviewItemDto>,
    pub skipped: Vec<ImportSkippedItemDto>,
    pub total_found: usize,
    pub ready_count: usize,
    pub duplicate_count: usize,
    pub skipped_count: usize,
    pub detected_format: Option<String>,
    pub format_notice: Option<String>,
}

pub struct ImportConfirmResultDto {
    pub imported_count: usize,
    pub skipped_duplicates: usize,
}

pub struct QrImageInputDto {
    pub name: String,
    pub bytes: Vec<u8>,
}

pub struct ImportFileInputDto {
    pub name: String,
    pub bytes: Vec<u8>,
}

pub struct ExportQrBatchDto {
    pub batch_index: usize,
    pub batch_size: usize,
    pub account_count: usize,
    pub svg: String,
}

pub struct ExportQrResultDto {
    pub batches: Vec<ExportQrBatchDto>,
    pub total_accounts: usize,
}

pub struct EncryptedBackupExportDto {
    pub filename: String,
    pub bytes: Vec<u8>,
    pub account_count: usize,
}

pub struct EncryptedBackupSaveResultDto {
    pub saved: bool,
    pub path: Option<String>,
    pub filename: String,
    pub account_count: usize,
}

pub struct ResetVaultResultDto {
    pub backup_path: Option<String>,
}
```

---

## 5. Code Layout

- **`src/` (React 18 + TypeScript + Vite 6 Frontend)**:
  - `src/App.tsx` — Root shell, themes (`dark`/`light`/`coffee`), language (`es`/`en`), vault polling, startup settings hydration (`get_app_settings`) & legacy `localStorage` migration, window mode toggle (`toggle_window_mode`)
  - `src/main.tsx` — React DOM entry point
  - `src/assets/fonts/` — Offline bundled `.woff2` files (`Inter-{Regular,Medium,SemiBold,Bold}.woff2`, `JetBrainsMono-{Regular,Medium,SemiBold,Bold}.woff2`)
  - `src/assets/brand/authdesk-icon-color.svg` & `src/assets/logo.svg` — Vector brand assets
  - `src/components/PaletteView.tsx` — Search bar, favorite-first sorting, category/favorite filter chips, keyboard navigation (`↑`/`↓`, `Alt+↑`/`Alt+↓` when unfiltered, `Ctrl+N`, `Ctrl+L`, `Enter`, `Escape`), top-bar mode/minimize/lock actions, and `set_suppress_auto_hide` modal guard
  - `src/components/AccountItem.tsx` — Account card with continuous single-line TOTP code (`tabular-nums`), copy button, circular countdown, category pill, favorite star toggle, and hover actions
  - `src/components/AccountFormModal.tsx` — Add/Edit account modal with Base32 validation, `parseOtpAuthUri` (`otpauth://totp/` URI paste auto-fill), optional category & favorite fields, duplicate check, and batch import trigger
  - `src/components/DeleteConfirmModal.tsx` — Delete confirmation dialog
  - `src/components/SettingsModal.tsx` — 4-tab settings modal (`security`, `window`, `appearance`, `data`) coordinating `set_suppress_auto_hide`, `Escape` closing, and unified error/success feedback
  - `src/components/settings/` — `SecurityTab.tsx`, `WindowStartupTab.tsx`, `AppearanceTab.tsx`, `DataBackupTab.tsx` (Universal Importer with drag-and-drop, file picker, `Ctrl+V` QR image paste, Microsoft Authenticator migration guide, QR batch export, `.enc` encrypted backup/restore, Danger Zone vault reset, and collapsible Advanced demo accounts), `SettingsFeedbackBanner.tsx`
  - `src/components/LockScreen.tsx`, `SetupVaultView.tsx`, `UnlockVaultView.tsx`, `PinKeypadView.tsx` — Vault initialization, master password unlock, passwordless setup (gated on OS keyring availability), and 6-digit PIN keypad views
  - `src/components/DragBar.tsx`, `BrandLogo.tsx`, `ServiceIcon.tsx`, `CountdownRing.tsx`, `Icons.tsx` — Top window drag handle, brand emblem, service SVG icons, TOTP SVG ring, and `lucide-react` (`strokeWidth=1.75`) icon wrappers
  - `src/hooks/` — `useTotpCodes.ts`, `useClipboard.ts` (`copy_code_secure`), `useAutoLock.ts` (throttled `report_activity` to Rust)
  - `src/i18n/` — `es.ts` (default), `en.ts`, `index.ts`
  - `src/styles/global.css` — `@font-face` rules, typography tokens, 3 themes, responsive popup/normal layout, settings tabs, importer dropzone, and pill styles
  - `src/types/index.ts` — Shared TypeScript DTO interfaces and `AppSettingsDto` normalization helpers
  - `src/utils/` — `base32.ts` (`validateBase32`, `parseOtpAuthUri`), `window.ts` (`hideWindow`)
- **`src-tauri/` (Rust Backend)**:
  - `src-tauri/Cargo.toml` & `Cargo.lock` — Rust crate dependencies (`tauri`, `tauri-plugin-{single-instance,global-shortcut,clipboard-manager,dialog}`, `argon2`, `chacha20poly1305`, `zeroize`, `keyring`, `hmac`, `sha1`, `sha2`, `data-encoding`, `rand`, `serde`, `serde_json`, `thiserror`, `log`, `qrcode`, `rqrr`, `image`, `protobuf`, `url`)
  - `src-tauri/tauri.conf.json` & `capabilities/default.json` — Tauri v2 window defaults (`enableGTKAppId: true`), CSP, Linux packaging, and least-privilege window ACL capabilities
  - `src-tauri/src/main.rs` — Binary entry point calling `authdesk_lib::run()`
  - `src-tauri/src/lib.rs` — Tauri builder, 53 IPC commands, X11/Wayland window placement & flags, Flatpak tray temp-dir & icon handling, background auto-lock & D-Bus screen-lock monitor, and single-instance setup
  - `src-tauri/src/state.rs` — `AppState` orchestrating vault initialization, unlock, PIN lockout, passwordless transitions, account CRUD/reorder/favorites/categories, demo accounts, zero-secret-leak import staging, QR batch export, encrypted `.enc` backup/restore, and vault reset
  - `src-tauri/src/models.rs` — Domain models (`Algorithm`, `AccountType`, `Account`), DTO structs (including redacted/zeroizing migration & backup DTOs), `AppSettingsDto`, `WindowSettingsDto`, and normalizers
  - `src-tauri/src/autostart.rs` — XDG autostart `.desktop` writer and Flatpak `org.freedesktop.portal.Desktop` (`RequestBackground`) integration
  - `src-tauri/src/error.rs` — `AuthDeskError` enum serialized cleanly across IPC
  - `src-tauri/src/shortcut.rs` — `Ctrl+Alt+A` global shortcut setup, Wayland detection (`toggle_command`), and `Result<(), String>` X11 error propagation
  - `src-tauri/src/tray.rs` — Tray menu labels (`Mostrar AuthDesk`, `Bloquear`, `Salir`)
  - `src-tauri/src/crypto/` — `kdf.rs` (Argon2id + PIN KEK), `aead.rs` (`MasterKey`, XChaCha20-Poly1305, AAD builders), `keyring.rs` (Linux Secret Service wrapper & mock test store)
  - `src-tauri/src/otp/` — `base32.rs`, `totp.rs`, `migration.rs` (Google Authenticator protobuf v1, `otpauth://totp/`, `rqrr`+`image` QR decode, `qrcode` SVG export), `importers.rs` (Aegis, 2FAS, Bitwarden JSON/CSV, AndOTP/Proton/Raivo/generic JSON, Ente Auth TXT, generic RFC-4180 CSV, Microsoft Authenticator password-only CSV detection), `mod.rs`
  - `src-tauri/src/storage/` — `vault_file.rs`, `atomic.rs`, `settings_file.rs`, `mod.rs`
  - `src-tauri/tests/` — Local Rust adversarial integration test suites (`adversarial_{account,empirical_challenge_m3,passwordless,pin,pin_bitflip,totp,vault}_challenge.rs`, `probe_keyring.rs`)
- **`packaging/flatpak/` (Offline Hardened Flatpak Packaging)**:
  - `packaging/flatpak/com.rod.authdesk.desktop` — Desktop entry (`StartupWMClass=com.rod.authdesk`, `[Desktop Action Toggle]`)
  - `packaging/flatpak/com.rod.authdesk.metainfo.xml` — AppStream metadata (`0.2.0` & `0.3.0` releases, EN/ES)
  - `packaging/flatpak/com.rod.authdesk.yml` — Flatpak Builder source-build template (`org.gnome.Platform//51`, hardened offline permissions)
  - `packaging/flatpak/build-flatpak.sh` — Cross-distro dynamic tray library resolver (`libayatana-appindicator3.so.1`, `libdbusmenu-glib.so.4`, `libdbusmenu-gtk3.so.4`) + precompiled binary bundler producing `dist-flatpak/AuthDesk-<version>-<arch>.flatpak`

---

## 6. Roadmap Status

See [README.md — Roadmap](README.md#2-roadmap) for the milestone checklist (`M0`–`M8b`).
