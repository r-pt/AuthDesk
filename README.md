<div align="center">
  <img src="public/sinfondo.png" alt="AuthDesk Logo" width="96" height="96" />
  <h1>AuthDesk</h1>
  <p><strong>Offline Desktop TOTP Authenticator for Linux</strong></p>
  <p>
    <img src="https://img.shields.io/badge/version-0.3.0-FFC82C?style=flat-square&labelColor=2C2E33" alt="Version 0.3.0" />
    <img src="https://img.shields.io/badge/platform-Linux-FFC82C?style=flat-square&labelColor=2C2E33" alt="Platform Linux" />
    <img src="https://img.shields.io/badge/stack-Tauri_v2_%2B_Rust_%2B_React_%2B_TS-FFC82C?style=flat-square&labelColor=2C2E33" alt="Stack Tauri v2 + Rust + React + TS" />
    <img src="https://img.shields.io/badge/license-MIT-FFC82C?style=flat-square&labelColor=2C2E33" alt="License MIT" />
  </p>
</div>

---

**AuthDesk** is a command-palette style TOTP (RFC 6238) desktop authenticator built for Linux with **Tauri v2**, **Rust**, and **React + TypeScript**. It operates strictly offline via WebView CSP (`connect-src 'none'`) with zero networking crates in `Cargo.toml`, keeps cryptographic keys and Base32 secrets inside the Rust backend, and provides keyboard-driven access from the desktop.

## 1. Key Features

- **Offline & Zero-Network Architecture**: Enforced via WebView Content Security Policy (`connect-src 'none'`) and zero networking crates in `Cargo.toml`. TOTP secrets, Master Keys, and PIN keys are never returned from the Rust backend to the frontend over IPC and are wiped from memory on lock or drop via `zeroize`.
- **Authenticated Local Vault Encryption**: Vault encrypted at rest using **Argon2id** (`64 MiB` / `65536 KiB`, `3` iterations, `1` lane, 32-byte random salt) and **XChaCha20-Poly1305** (24-byte random nonce with domain-separated AAD), written atomically with POSIX `0600` (file) / `0700` (directory) permissions (`.tmp` + `fsync` + `.bak` rotation) and automatic `.bak` fallback if the primary vault envelope is unreadable or invalid.
- **Three Authentication Modes**:
  1. **Master Password**: Full Argon2id KDF protection (`init_vault` / `unlock_vault`), with support for adding, changing, or removing the master password in Settings.
  2. **OS-Keyring-Backed 6-Digit PIN**: Combines a 256-bit random `DeviceKey` stored in the Linux Secret Service (`libsecret` / GNOME Keyring / KDE Wallet) with Argon2id (`derive_pin_kek`) and an in-memory 5-attempt lockout (which deletes `pin-blob` when backed by a Master Password, or locks out PIN entry for the active session in Passwordless + PIN mode). *(Threat-model note: Secret Service access relies on your unlocked desktop login session rather than hardware/TPM isolation.)*
  3. **Passwordless Mode**: Convenience mode for single-user desktop sessions requiring the OS Secret Service keyring (`passwordless-mk`) with no static fallback key. Vault locking is enabled only when a Master Password or 6-digit PIN is configured; in Passwordless + PIN mode, 5 failed PIN attempts lock out PIN entry for the active session without auto-unlocking the vault.
- **RFC 6238 TOTP Engine & Account Organization**: Supports `SHA-1`, `SHA-256`, and `SHA-512`, `6` or `8` digits, configurable periods (`5s`–`300s` in `5s` steps via UI, default `30s`), single-line continuous tabular code display (`123456` / `12345678`), code masking toggle, live circular countdown rings, full account CRUD with `otpauth://totp/` URI paste auto-fill, favorite pinning (`★`), category chips/filtering, duplicate detection, and manual/keyboard reordering.
- **Universal Importer, Google Authenticator Migration & Encrypted Backups**: Supports drag-and-drop, file picker, and `Ctrl+V` QR image paste across **Google Authenticator** (`otpauth-migration://` QR/URI), **Aegis**, **2FAS**, **Bitwarden** (JSON/CSV), **Ente Auth**, and generic JSON/CSV exports, plus a built-in **Microsoft Authenticator** migration guide, secret-free staging preview (`AppState.staged_import`), multi-batch SVG QR export (`<= 10` accounts per batch), and password-encrypted `.enc` vault backup/restore.
- **Dual Window Modes & Local Typography**:
  - **Popup Mode** (default, three presets: Compact `380x500`, Medium `440x580`, Large `520x660`, configurable taskbar visibility, positioned on the active cursor monitor via `work_area()` on X11 or centered on Wayland) and **Normal Window Mode** (persisted size defaulting to `640x680`, optional native titlebar/borders, quick top-bar mode switch and minimize).
  - Bundled offline `.woff2` fonts (`Inter` for UI, `JetBrains Mono` for TOTP codes), `lucide-react` (`strokeWidth=1.75`) iconography, bilingual localization (`ES` default / `EN`), and three solid surface themes (`Dark`, `Light`, `Coffee`) inside a responsive window shell.
- **Timers & Desktop Integration**: Configurable inactivity auto-lock (default `5m`; options `Never`, `1m`, `5m`, `15m`, `30m`), configurable conditional clipboard auto-clear (default `30s`; options `10s`, `30s`, `60s`, `Never`), `hide_on_copy` defaulting to `true`, single-instance `--toggle` / `--hidden` CLI flags, system tray integration (`Mostrar AuthDesk`, `Bloquear`, `Salir`), global `Ctrl+Alt+A` toggle with Wayland/X11 diagnostics, and local packaging for `.deb`, `.rpm`, `.AppImage`, standalone binary, and hardened Flatpak bundles.

---

## 2. Roadmap

- [x] **Milestone 0 — Native Shell & Platform Foundations**: Window management (`popup` and `normal` modes), system tray menu, single-instance `--toggle` / `--hidden` handling, and `Ctrl+Alt+A` shortcut hook.
- [x] **Milestone 1 — RFC 6238 TOTP Engine**: `SHA-1` / `SHA-256` / `SHA-512`, `6` / `8` digits, configurable time steps, Base32 validation/normalization, RFC test vectors, and live circular countdown rings.
- [x] **Milestone 2 — Authenticated Encrypted Vault**: Argon2id KDF (`p=1`) + XChaCha20-Poly1305 AEAD, domain-separated AAD, atomic POSIX `0600`/`0700` persistence, `.bak` fallback on envelope corruption, and master password lifecycle.
- [x] **Milestone 3 — OS-Keyring 6-Digit PIN & Passwordless Modes**: Linux Secret Service (`libsecret` / GNOME Keyring / KWallet) integration with 256-bit `DeviceKey`, 5-attempt lockout, passwordless mode, and inactivity auto-lock.
- [x] **Milestone 4 — Account Management & UI Polish**: Full CRUD, `otpauth://totp/` URI paste auto-fill in the account modal, account reordering, duplicate detection, draggable undecorated shell, three themes (`Dark`, `Light`, `Coffee`), bilingual UI (`ES` / `EN`), bundled local `.woff2` fonts, and `lucide-react` iconography.
- [x] **Milestone 5 — Google Authenticator Migration (Import & Export)**: `src-tauri/src/otp/migration.rs` (Google Authenticator protobuf v1 wire codec, `otpauth://totp/` parser, `rqrr` + `image` PNG/JPEG/WebP QR decoding, `qrcode` multi-batch SVG export <= 10 accounts/batch), zero-secret-leak `AppState` preview/confirm/cancel staging, and re-authenticated export / import UI in `SettingsModal.tsx` with a quick trigger in `AccountFormModal.tsx`.
- [x] **Milestone 6 — Desktop Integration & IPC Alignment**: System tray (`Mostrar AuthDesk`, `Bloquear`, `Salir`), `--hidden` autostart, `Ctrl+Alt+A` global shortcut, and synchronized 35-command Tauri IPC & DTO contract across `lib.rs`, `models.rs`, and the frontend (see [PROJECT.md](PROJECT.md)).
- [x] **Milestone 7 — Hardening & Release Packaging**: `WindowSettingsDto::default().hide_on_copy = true`, `env_logger` removed, dead legacy Unix-socket single-instance code/tests removed, global shortcut error propagation (`Result<(), String>`), and hardened Linux packaging.
- [x] **Milestone 8a — Flatpak Offline Hardened Package (`com.rod.authdesk`)**: Precompiled bundle script (`build-flatpak.sh`), AppStream metadata, desktop entry (`StartupWMClass=com.rod.authdesk`), scalable SVG + PNG icons, and `org.gnome.Platform//51` sandbox isolation.
- [ ] **Milestone 8b — Windows Multiplatform & Remaining Linux Packaging**:
  - Native Windows desktop support: WebView2 runtime integration, `.msi` / NSIS `.exe` installers, tray/autostart/global shortcut support, `%APPDATA%` vault path resolution, and Windows CI build matrix.
  - Remaining Linux packaging: Snap (`snapcraft.yaml`), Arch Linux AUR (`PKGBUILD` / `authdesk-bin`), and Nix Flake (`flake.nix`).

---

## 3. System Dependencies by Linux Distribution

Before building AuthDesk from source, install the required **WebKit2GTK 4.1**, **GTK 3 / System Tray**, **libsecret**, **Node.js**, and **Rust** packages for your distribution:

### Arch Linux / Manjaro / EndeavourOS (`pacman`)

```bash
sudo pacman -Syu --needed \
  webkit2gtk-4.1 \
  base-devel \
  curl \
  wget \
  file \
  openssl \
  appmenu-gtk-module \
  libappindicator-gtk3 \
  librsvg \
  libsecret \
  nodejs \
  npm \
  rust
```

### Ubuntu / Debian / Linux Mint / Pop!_OS (`apt`)

```bash
sudo apt update && sudo apt install -y \
  libwebkit2gtk-4.1-dev \
  build-essential \
  curl \
  wget \
  file \
  libxdo-dev \
  libssl-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev \
  libdbus-1-dev \
  libsecret-1-dev \
  patchelf \
  pkg-config \
  nodejs \
  npm \
  rustc \
  cargo
```

> When building `.rpm` or `.AppImage` release bundles on Ubuntu/Debian, also install `rpm`, `xdg-utils`, and `libfuse2t64` (or `libfuse2` on older releases).

### Fedora / RHEL / Ultramarine (`dnf`)

```bash
sudo dnf install -y \
  webkit2gtk4.1-devel \
  openssl-devel \
  curl \
  wget \
  file \
  libappindicator-gtk3-devel \
  librsvg2-devel \
  libsecret-devel \
  nodejs \
  npm \
  cargo \
  rust \
  @development-tools
```

### openSUSE Tumbleweed / Leap (`zypper`)

```bash
sudo zypper install -y \
  webkit2gtk3-devel \
  libopenssl-devel \
  curl \
  wget \
  file \
  libappindicator3-1 \
  librsvg-devel \
  libsecret-devel \
  nodejs20 \
  npm20 \
  cargo \
  rust
```

> **Note on Rust toolchain**: If your distribution ships an older Rust version (< `1.77`) or lacks current `rustc`/`cargo` packages, install the latest stable toolchain via [rustup](https://rustup.rs/):
> ```bash
> curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
> ```

---

## 4. Build, Run & Verification

```bash
# 1. Clone the repository
git clone https://github.com/r-pt/AuthDesk.git
cd AuthDesk

# 2. Install exact frontend dependencies
npm ci

# 3. Run in development mode
npm run tauri dev
```

### Build Release Binary & Native Packages (`.deb`, `.rpm`, `AppImage`)

- **Standalone Binary Only (recommended for Arch Linux / manual install)**:
  ```bash
  npm run tauri build -- --no-bundle
  ```
- **All Linux Bundles (`.deb`, `.rpm`, `AppImage` + binary)**:
  ```bash
  # In containerized or FUSE-less environments, export APPIMAGE_EXTRACT_AND_RUN=1
  npm run tauri build
  ```

Generated artifacts are written to `src-tauri/target/release/` and `src-tauri/target/release/bundle/`:
- **Debian / Ubuntu**: `src-tauri/target/release/bundle/deb/AuthDesk_0.3.0_amd64.deb`
- **Fedora / openSUSE**: `src-tauri/target/release/bundle/rpm/AuthDesk-0.3.0-1.x86_64.rpm`
- **Universal Linux**: `src-tauri/target/release/bundle/appimage/AuthDesk_0.3.0_amd64.AppImage`
- **Standalone Binary**: `src-tauri/target/release/authdesk`

### Installing the Built Package

> Build first with `npm run tauri build -- --no-bundle` (standalone binary) or `npm run tauri build` (`.deb` / `.rpm` / `.AppImage`).

- **Debian / Ubuntu**:
  ```bash
  sudo apt install ./src-tauri/target/release/bundle/deb/AuthDesk_*.deb
  ```
- **Fedora / openSUSE**:
  ```bash
  sudo dnf install ./src-tauri/target/release/bundle/rpm/AuthDesk-*.rpm
  ```
- **AppImage (Any Linux Distro)**:
  ```bash
  chmod +x ./src-tauri/target/release/bundle/appimage/AuthDesk_*.AppImage
  ./src-tauri/target/release/bundle/appimage/AuthDesk_*.AppImage
  ```
- **Arch Linux / Standalone Binary**:
  ```bash
  npm run tauri build -- --no-bundle
  sudo install -Dm755 src-tauri/target/release/authdesk /usr/local/bin/authdesk
  ```

### Flatpak Bundle (Offline Hardened Sandbox)

AuthDesk includes a hardened Flatpak configuration (`com.rod.authdesk`) targeting `org.gnome.Platform//51` in [`packaging/flatpak/`](packaging/flatpak/).

1. **Build the offline `.flatpak` bundle** (after building the release binary with `npm run tauri build -- --no-bundle`):
   ```bash
   ./packaging/flatpak/build-flatpak.sh
   ```
   This packages `src-tauri/target/release/authdesk`, PNG + scalable SVG icons, desktop metadata (`StartupWMClass=com.rod.authdesk`), and the host tray libraries (`libayatana-appindicator3.so.1`, `libdbusmenu-glib.so.4`, `libdbusmenu-gtk3.so.4`, resolved dynamically via `ldconfig` / `/usr/lib*`) into `dist-flatpak/AuthDesk-0.3.0-x86_64.flatpak`. (`packaging/flatpak/com.rod.authdesk.yml` is provided as a template for source-based `flatpak-builder` builds once upstream digests and offline Cargo/npm source manifests are generated.)

2. **Install and run**:
   ```bash
   flatpak install --user dist-flatpak/AuthDesk-0.3.0-x86_64.flatpak
   flatpak run com.rod.authdesk
   ```
   *(If `org.gnome.Platform//51` is not installed yet, run `flatpak install flathub org.gnome.Platform//51` first.)*

3. **Sandbox Permissions & Behavior**:
   - **Zero network & zero host filesystem access**: No `--share=network`, no `--filesystem=home`, and no `--filesystem=host` are granted. Vault and settings stay isolated under `~/.var/app/com.rod.authdesk/`.
   - **Required desktop integration buses**: `--share=ipc`, `--socket=wayland`, `--socket=fallback-x11`, `--device=dri`, session bus `--talk-name` for `org.freedesktop.secrets` (Keyring / KWallet), `org.kde.StatusNotifierWatcher` (system tray), `org.freedesktop.ScreenSaver` / `org.kde.screensaver`, and system bus `--system-talk-name=org.freedesktop.login1` (lock-on-screen-lock).
   - **Autostart**: Inside Flatpak, AuthDesk delegates login autostart to `org.freedesktop.portal.Desktop` (`RequestBackground`, permitted by default in Flatpak) rather than writing directly to `~/.config/autostart/`.
   - **Wayland Global Shortcut**: See [Section 5](#5-keyboard-shortcuts--wayland--x11-setup) for configuring `flatpak run com.rod.authdesk --toggle` in KDE/compositor shortcuts.

### Verification & Tests

```bash
# Frontend TypeScript check + Vite production bundle
npx tsc --noEmit
npm run build

# Backend Rust unit + integration test suites and release check
cargo test --manifest-path src-tauri/Cargo.toml
cargo check --release --manifest-path src-tauri/Cargo.toml
```

---

## 5. Keyboard Shortcuts & Wayland / X11 Setup

| Shortcut / Command | Action |
| :--- | :--- |
| `Ctrl+Alt+A` | Global toggle (show / hide AuthDesk window; can be enabled or disabled in Settings, with OS registration errors surfaced) |
| `Ctrl+N` | Open Add Account modal |
| `Ctrl+L` | Lock vault (when lockable via Master Password or PIN) |
| `↑` / `↓` | Navigate accounts in the list |
| `Alt+↑` / `Alt+↓` | Reorder selected account up or down (when no search query, Favorites filter, or category filter is active) |
| `Enter` | Copy selected TOTP code to clipboard (auto-clears after 30s by default; hides window when `Hide on copy` is enabled) |
| `Escape` | Close Settings/Add/Edit/Delete modals (clearing staged imports and exported QR batches), or hide the palette window |

> **Wayland Global Shortcut Tip (GNOME / KDE / Hyprland / Sway)**: Wayland compositors restrict background applications from grabbing global hotkeys directly. Because AuthDesk enforces a single instance and exposes `--toggle`, bind `Ctrl+Alt+A` natively in your compositor or desktop settings to `authdesk --toggle` (or `flatpak run com.rod.authdesk --toggle` when using the Flatpak package; for example in Hyprland `hyprland.conf`: `bind = CTRL ALT, A, exec, authdesk --toggle`).

---

## 6. Storage & Security Layout

- **Vault Path**: `$XDG_DATA_HOME/authdesk/vault.enc` or `~/.local/share/authdesk/vault.enc` (`0600` file permissions, `0700` directory permissions).
- **Backup Path**: `~/.local/share/authdesk/vault.enc.bak` (`0600` file permissions, rotated before every atomic write).
- **Settings Path**: `$XDG_CONFIG_HOME/authdesk/settings.json` or `~/.config/authdesk/settings.json` (`0600` file permissions, `0700` directory permissions).
- **Flatpak Sandbox Paths**: `~/.var/app/com.rod.authdesk/data/authdesk/vault.enc` (and `vault.enc.bak`) and `~/.var/app/com.rod.authdesk/config/authdesk/settings.json`.
- **OS Keyring Service**: `authdesk` (entries: `device-key`, `pin-blob`, `passwordless-mk`).

See [PROJECT.md](PROJECT.md) for the complete technical architecture, envelope schema, IPC contracts, and security boundaries.

---

## 7. License

Licensed under the [MIT License](LICENSE).
