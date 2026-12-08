// [ENC-B64::cnB0|Z2Ft|cm9k]
pub mod autostart;
pub mod crypto;
pub mod error;
pub mod models;
pub mod otp;
pub mod shortcut;
pub mod state;
pub mod storage;
pub mod tray;
pub mod vault;

extern crate data_encoding;
extern crate hmac;
extern crate log;
extern crate serde;
extern crate serde_json;
extern crate sha1;
extern crate sha2;
extern crate tauri;
extern crate thiserror;
extern crate zeroize;

pub use error::AuthDeskError;
pub use models::{
    Account, AccountCodeDto, AccountSummaryDto, AccountType, AddAccountDto, Algorithm,
    AppSettingsDto, AutostartStatusDto, EncryptedBackupExportDto, EncryptedBackupSaveResultDto,
    ExportQrBatchDto, ExportQrResultDto, ImportConfirmResultDto, ImportFileInputDto,
    ImportPreviewItemDto, ImportPreviewResultDto, ImportSkippedItemDto, QrImageInputDto,
    ResetVaultResultDto, ShortcutStatusDto, UpdateAccountDto, VaultStatusDto, WindowSettingsDto,
};
pub use state::AppState;

use models::{clamp_normal_size, popup_dimensions};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use storage::ensure_vault_dir;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_dialog::DialogExt;
use zeroize::{Zeroize, Zeroizing};

pub const APP_IDENTIFIER: &str = "com.rod.authdesk";
#[cfg(test)]
const POPUP_WIDTH: f64 = 440.0;
#[cfg(test)]
const POPUP_HEIGHT: f64 = 580.0;

pub fn resolve_tray_temp_dir_from(
    is_flatpak: bool,
    flatpak_id: Option<&str>,
    xdg_runtime_dir: Option<&str>,
    xdg_cache_home: Option<&str>,
) -> Option<PathBuf> {
    if !is_flatpak {
        return None;
    }
    let app_id = flatpak_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(APP_IDENTIFIER);
    if let Some(rt) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(rt).join("app").join(app_id).join("tray"));
    }
    if let Some(cache) = xdg_cache_home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(cache).join("tray"));
    }
    None
}

pub fn resolve_tray_temp_dir() -> Option<PathBuf> {
    let is_fp = autostart::is_flatpak();
    let flatpak_id = std::env::var("FLATPAK_ID").ok();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let xdg_cache = std::env::var("XDG_CACHE_HOME").ok();
    let dir = resolve_tray_temp_dir_from(
        is_fp,
        flatpak_id.as_deref(),
        xdg_runtime.as_deref(),
        xdg_cache.as_deref(),
    )?;
    if ensure_vault_dir(&dir).is_ok() {
        Some(dir)
    } else {
        None
    }
}

struct TrayLockMenuItem(MenuItem<tauri::Wry>);
struct MonitorChildren(Mutex<Vec<Arc<Mutex<Option<Child>>>>>);

fn kill_monitor_children(app: &tauri::AppHandle) {
    if let Some(children) = app.try_state::<MonitorChildren>() {
        if let Ok(mut guard) = children.0.lock() {
            for slot in guard.iter() {
                if let Ok(mut child_opt) = slot.lock() {
                    if let Some(mut child) = child_opt.take() {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                }
            }
            guard.clear();
        }
    }
}

pub fn should_lock_on_dbus_line(line: &str) -> bool {
    let is_lock_signal = line.contains("org.freedesktop.login1.Manager.PrepareForSleep")
        || line.contains("org.freedesktop.ScreenSaver.ActiveChanged")
        || line.contains("org.kde.screensaver.ActiveChanged");
    is_lock_signal && line.contains("(true")
}

fn spawn_dbus_lock_monitor(app: &tauri::AppHandle, args: &'static [&'static str]) {
    let mut child = match Command::new("gdbus")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            log::debug!("gdbus monitor {:?} unavailable: {}", args, e);
            return;
        }
    };

    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
    };

    let child_slot = Arc::new(Mutex::new(Some(child)));
    if let Some(children) = app.try_state::<MonitorChildren>() {
        if let Ok(mut guard) = children.0.lock() {
            guard.push(Arc::clone(&child_slot));
        }
    }

    let app_handle = app.clone();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line_res in reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => break,
            };
            if should_lock_on_dbus_line(&line) {
                let state = app_handle.state::<AppState>();
                if state.get_app_settings().security.lock_on_screen_lock
                    && state.can_lock_vault()
                    && !state.is_locked()
                {
                    if state.lock_vault().is_ok() {
                        sync_tray_lock_menu_item(&app_handle, &state);
                        let _ = app_handle.emit("vault-status-changed", ());
                    }
                }
            }
        }
        if let Ok(mut slot) = child_slot.lock() {
            if let Some(mut c) = slot.take() {
                let _ = c.wait();
            }
        }
    });
}

fn sync_tray_lock_menu_item(app: &tauri::AppHandle, state: &AppState) {
    if let Some(lock_item) = app.try_state::<TrayLockMenuItem>() {
        let _ = lock_item.0.set_enabled(state.can_lock_vault());
    }
}

pub fn is_wayland_env(wayland_display: Option<&str>, xdg_session_type: Option<&str>) -> bool {
    let has_wayland_display = wayland_display
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let is_wayland_session = xdg_session_type
        .map(|v| v.trim().eq_ignore_ascii_case("wayland"))
        .unwrap_or(false);
    has_wayland_display || is_wayland_session
}

pub fn detect_wayland() -> bool {
    let wayland_display = std::env::var("WAYLAND_DISPLAY").ok();
    let xdg_session_type = std::env::var("XDG_SESSION_TYPE").ok();
    is_wayland_env(wayland_display.as_deref(), xdg_session_type.as_deref())
}

#[tauri::command]
fn is_wayland() -> bool {
    detect_wayland()
}

#[tauri::command]
fn current_codes(state: tauri::State<'_, AppState>) -> Result<Vec<AccountCodeDto>, String> {
    state.get_current_codes().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_vault_status(state: tauri::State<'_, AppState>) -> VaultStatusDto {
    state.get_vault_status()
}

#[tauri::command]
fn init_vault(
    mut password: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let res = state.init_vault(&password).map_err(|e| e.to_string());
    password.zeroize();
    if res.is_ok() {
        sync_tray_lock_menu_item(&app, &state);
    }
    res
}

#[tauri::command]
fn unlock_vault(
    mut password: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let res = state.unlock_vault(&password).map_err(|e| e.to_string());
    password.zeroize();
    if res.is_ok() {
        sync_tray_lock_menu_item(&app, &state);
    }
    res
}

#[tauri::command]
fn set_pin(
    mut pin: String,
    mut current_credential: Option<String>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let cred = current_credential.take();
    let res = state
        .set_pin_with_credential(std::mem::take(&mut pin), cred)
        .map_err(|e| e.to_string());
    pin.zeroize();
    if let Some(ref mut c) = current_credential {
        c.zeroize();
    }
    sync_tray_lock_menu_item(&app, &state);
    res
}

#[tauri::command]
fn unlock_with_pin(
    mut pin: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let res = state.unlock_with_pin(pin.clone()).map_err(|e| e.to_string());
    pin.zeroize();
    sync_tray_lock_menu_item(&app, &state);
    res
}

#[tauri::command]
fn disable_pin(
    mut current_credential: Option<String>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let cred = current_credential.take();
    let res = state
        .disable_pin_with_credential(cred)
        .map_err(|e| e.to_string());
    if let Some(ref mut c) = current_credential {
        c.zeroize();
    }
    sync_tray_lock_menu_item(&app, &state);
    res
}

#[tauri::command]
fn lock_vault(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.lock_vault().map_err(|e| e.to_string())
}


#[tauri::command]
fn hide_window(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("palette") {
        let _ = win.hide();
    }
    Ok(())
}

#[tauri::command]
fn list_accounts(state: tauri::State<'_, AppState>) -> Result<Vec<AccountSummaryDto>, String> {
    state.list_account_summaries().map_err(|e| e.to_string())
}

#[tauri::command]
fn add_account(
    req: AddAccountDto,
    state: tauri::State<'_, AppState>,
) -> Result<AccountSummaryDto, String> {
    state.add_account_dto(req).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_account(
    account_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    state.delete_account(&account_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn update_account(
    req: UpdateAccountDto,
    state: tauri::State<'_, AppState>,
) -> Result<AccountSummaryDto, String> {
    state.update_account_dto(req).map_err(|e| e.to_string())
}

#[tauri::command]
fn reorder_accounts(
    account_ids: Vec<String>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state.reorder_accounts(account_ids).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_app_settings(state: tauri::State<'_, AppState>) -> AppSettingsDto {
    state.get_app_settings()
}

#[tauri::command]
fn update_app_settings(
    settings: AppSettingsDto,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<AppSettingsDto, String> {
    let prev = state.get_app_settings();
    let saved = state
        .update_app_settings(settings)
        .map_err(|e| e.to_string())?;

    if prev.shortcut.enabled != saved.shortcut.enabled {
        if let Err(err) = shortcut::set_global_shortcut_enabled(&app, saved.shortcut.enabled) {
            let _ = state.update_shortcut_enabled(prev.shortcut.enabled);
            return Err(err);
        }
    }

    if prev.window != saved.window {
        if let Some(win) = app.get_webview_window("palette") {
            state.mark_window_op();
            let apply_normal_size = (prev.window.mode != saved.window.mode
                && saved.window.mode == "normal")
                || (saved.window.mode == "normal"
                    && (prev.window.normal_width != saved.window.normal_width
                        || prev.window.normal_height != saved.window.normal_height));
            apply_window_mode_flags(&win, &saved.window, apply_normal_size);
            if saved.window.mode == "popup"
                && win.is_visible().unwrap_or(false)
                && (prev.window.mode != saved.window.mode
                    || prev.window.popup_position != saved.window.popup_position
                    || prev.window.popup_size != saved.window.popup_size)
            {
                let _ = position_popup_window(
                    &win,
                    None,
                    &saved.window.popup_position,
                    &saved.window.popup_size,
                );
            }
        }
    }

    Ok(saved)
}

#[tauri::command]
fn set_suppress_auto_hide(
    suppressed: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state.set_suppress_auto_hide(suppressed);
    Ok(())
}

#[tauri::command]
fn report_activity(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.record_activity();
    Ok(())
}

#[tauri::command]
fn copy_code_secure(
    mut code: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let sanitized_str: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    code.zeroize();
    let sanitized = Zeroizing::new(sanitized_str);
    if sanitized.is_empty() {
        return Err("Código vacío".to_string());
    }

    app.clipboard()
        .write_text(sanitized.as_str())
        .map_err(|e| e.to_string())?;

    let gen = state.clipboard_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let clear_ms = state.get_app_settings().security.clipboard_clear_ms;

    if clear_ms > 0 {
        let app_handle = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(clear_ms));
            let st = app_handle.state::<AppState>();
            if st.clipboard_gen.load(Ordering::SeqCst) == gen {
                let main_handle = app_handle.clone();
                let _ = app_handle.run_on_main_thread(move || {
                    let st = main_handle.state::<AppState>();
                    if st.clipboard_gen.load(Ordering::SeqCst) == gen {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let should_clear = match main_handle.clipboard().read_text() {
                                Ok(current) => current.trim() == sanitized.as_str(),
                                Err(_) => false,
                            };
                            if should_clear && main_handle.clipboard().clear().is_err() {
                                let _ = main_handle.clipboard().write_text("");
                            }
                        }));
                    }
                });
            }
        });
    }

    Ok(())
}

#[tauri::command]
fn get_autostart_status(state: tauri::State<'_, AppState>) -> AutostartStatusDto {
    let startup = state.get_app_settings().startup;
    let status = autostart::get_autostart_status(&startup);
    if !status.is_flatpak
        && (status.enabled != startup.autostart_enabled || status.start_hidden != startup.start_hidden)
    {
        let _ = state.update_startup_settings(status.enabled, status.start_hidden);
    }
    status
}

#[tauri::command]
fn set_autostart(
    enabled: bool,
    start_hidden: bool,
    state: tauri::State<'_, AppState>,
) -> Result<AutostartStatusDto, String> {
    let status = autostart::set_autostart(enabled, start_hidden)?;
    state
        .update_startup_settings(status.enabled, status.start_hidden)
        .map_err(|e| e.to_string())?;
    Ok(status)
}

#[tauri::command]
fn get_shortcut_status(state: tauri::State<'_, AppState>) -> ShortcutStatusDto {
    let enabled = state.get_app_settings().shortcut.enabled;
    shortcut::get_shortcut_status(enabled)
}

#[tauri::command]
fn toggle_global_shortcut(
    enabled: bool,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<ShortcutStatusDto, String> {
    shortcut::set_global_shortcut_enabled(&app, enabled)?;
    state
        .update_shortcut_enabled(enabled)
        .map_err(|e| e.to_string())?;
    Ok(shortcut::get_shortcut_status(enabled))
}

#[tauri::command]
fn start_window_drag(win: tauri::WebviewWindow) -> Result<(), String> {
    win.start_dragging().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_window_settings(state: tauri::State<'_, AppState>) -> WindowSettingsDto {
    state.get_window_settings()
}

#[cfg(test)]
fn compute_preserved_normal_logical_size(
    inner_size: Option<tauri::PhysicalSize<u32>>,
    scale_factor: f64,
) -> tauri::LogicalSize<f64> {
    let sf = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    match inner_size.filter(|s| s.width > 0 && s.height > 0) {
        Some(phys) => {
            let logical = phys.to_logical::<f64>(sf);
            tauri::LogicalSize::new(
                logical.width.round().max(POPUP_WIDTH),
                logical.height.round().max(POPUP_HEIGHT),
            )
        }
        None => tauri::LogicalSize::new(POPUP_WIDTH, POPUP_HEIGHT),
    }
}

fn apply_window_mode_flags(
    win: &tauri::WebviewWindow,
    cfg: &WindowSettingsDto,
    apply_normal_size: bool,
) {
    if cfg.mode == "normal" {
        let min_size = tauri::Size::Logical(tauri::LogicalSize::new(420.0, 520.0));
        let _ = win.set_skip_taskbar(false);
        let _ = win.set_decorations(cfg.normal_decorations);
        let _ = win.set_min_size(Some(min_size));
        let _ = win.set_max_size(None::<tauri::Size>);
        let _ = win.set_resizable(cfg.resizable);
        let _ = win.set_always_on_top(cfg.always_on_top);
        if apply_normal_size {
            let (nw, nh) = clamp_normal_size(cfg.normal_width, cfg.normal_height);
            let _ = win.set_size(tauri::Size::Logical(tauri::LogicalSize::new(
                nw as f64,
                nh as f64,
            )));
        }
    } else {
        let (pw, ph) = popup_dimensions(&cfg.popup_size);
        let fixed_size = tauri::Size::Logical(tauri::LogicalSize::new(pw, ph));
        let _ = win.set_decorations(false);
        let _ = win.set_skip_taskbar(!cfg.show_in_taskbar_in_popup);
        let _ = win.set_min_size(Some(fixed_size));
        let _ = win.set_max_size(Some(fixed_size));
        let _ = win.set_size(fixed_size);
        let _ = win.set_resizable(false);
        let _ = win.set_always_on_top(cfg.always_on_top);
    }
}

#[tauri::command]
fn set_window_mode(
    mode: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    state.mark_window_op();
    let prev = state.get_window_settings();
    state.set_window_mode(&mode).map_err(|e| e.to_string())?;
    let cfg = state.get_window_settings();
    if let Some(win) = app.get_webview_window("palette") {
        let is_vis = win.is_visible().unwrap_or(false);
        apply_window_mode_flags(&win, &cfg, prev.mode != cfg.mode && cfg.mode == "normal");
        if cfg.mode == "popup" {
            let _ = position_popup_window(&win, None, &cfg.popup_position, &cfg.popup_size);
        }
        if is_vis {
            let _ = win.show();
            let _ = win.set_focus();
        }
    }
    Ok(())
}

#[tauri::command]
fn toggle_window_mode(
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<AppSettingsDto, String> {
    state.mark_window_op();
    let mut next = state.get_app_settings();
    next.window.mode = if next.window.mode == "normal" {
        "popup".to_string()
    } else {
        "normal".to_string()
    };
    let saved = state
        .update_app_settings(next)
        .map_err(|e| e.to_string())?;
    if let Some(win) = app.get_webview_window("palette") {
        apply_window_mode_flags(&win, &saved.window, saved.window.mode == "normal");
        if saved.window.mode == "popup" {
            let _ = position_popup_window(
                &win,
                None,
                &saved.window.popup_position,
                &saved.window.popup_size,
            );
        } else {
            let _ = win.center();
        }
        let _ = win.show();
        let _ = win.set_focus();
    }
    Ok(saved)
}

#[tauri::command]
fn minimize_window(win: tauri::WebviewWindow) -> Result<(), String> {
    win.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn reset_normal_window_size(
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<AppSettingsDto, String> {
    state.mark_window_op();
    let saved = state
        .reset_normal_window_size()
        .map_err(|e| e.to_string())?;
    if saved.window.mode == "normal" {
        if let Some(win) = app.get_webview_window("palette") {
            apply_window_mode_flags(&win, &saved.window, true);
        }
    }
    Ok(saved)
}

#[tauri::command]
fn toggle_favorite(
    account_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<AccountSummaryDto, String> {
    state.toggle_favorite(&account_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_account_category(
    account_id: String,
    category: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<AccountSummaryDto, String> {
    state
        .set_account_category(&account_id, category)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_window_resizable(
    resizable: bool,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    state.mark_window_op();
    state.set_window_resizable(resizable).map_err(|e| e.to_string())?;
    let cfg = state.get_window_settings();
    if let Some(win) = app.get_webview_window("palette") {
        apply_window_mode_flags(&win, &cfg, false);
    }
    Ok(())
}

#[tauri::command]
fn set_popup_position(
    pos: String,
    state: tauri::State<'_, AppState>,
    _app: tauri::AppHandle,
) -> Result<(), String> {
    state.set_popup_position(&pos).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_always_on_top(
    enabled: bool,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    state.mark_window_op();
    state.set_always_on_top(enabled).map_err(|e| e.to_string())?;
    if let Some(win) = app.get_webview_window("palette") {
        let _ = win.set_always_on_top(enabled);
    }
    Ok(())
}

#[tauri::command]
fn set_auto_hide_on_blur(enabled: bool, state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.set_auto_hide_on_blur(enabled).map_err(|e| e.to_string())
}

#[tauri::command]
fn create_vault_passwordless(
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let res = state.init_vault_passwordless().map_err(|e| e.to_string());
    if res.is_ok() {
        sync_tray_lock_menu_item(&app, &state);
    }
    res
}

#[tauri::command]
fn auto_unlock_if_passwordless(
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    let res = state.auto_unlock_if_passwordless().map_err(|e| e.to_string());
    if res.is_ok() {
        sync_tray_lock_menu_item(&app, &state);
    }
    res
}

#[tauri::command]
fn set_master_password(
    mut current_password: Option<String>,
    mut new_password: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let res = state
        .set_master_password(current_password.as_deref(), &new_password)
        .map_err(|e| e.to_string());
    if let Some(ref mut cp) = current_password {
        cp.zeroize();
    }
    new_password.zeroize();
    if res.is_ok() {
        sync_tray_lock_menu_item(&app, &state);
    }
    res
}

#[tauri::command]
fn remove_master_password(
    mut current_password: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let res = state
        .remove_master_password(&current_password)
        .map_err(|e| e.to_string());
    current_password.zeroize();
    if res.is_ok() {
        sync_tray_lock_menu_item(&app, &state);
    }
    res
}

#[tauri::command]
fn change_master_password(
    mut current_password: String,
    mut new_password: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let res = state
        .change_master_password(&current_password, &new_password)
        .map_err(|e| e.to_string());
    current_password.zeroize();
    new_password.zeroize();
    res
}

#[tauri::command]
fn load_demo_accounts(state: tauri::State<'_, AppState>) -> Result<usize, String> {
    state.load_demo_accounts().map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_demo_accounts(state: tauri::State<'_, AppState>) -> Result<usize, String> {
    state.remove_demo_accounts().map_err(|e| e.to_string())
}

#[tauri::command]
fn stage_import_uris(
    mut uris_text: String,
    state: tauri::State<'_, AppState>,
) -> Result<ImportPreviewResultDto, String> {
    let res = state.stage_import_uris(&uris_text).map_err(|e| e.to_string());
    uris_text.zeroize();
    res
}

#[tauri::command]
fn stage_import_qr_images(
    images: Vec<QrImageInputDto>,
    state: tauri::State<'_, AppState>,
) -> Result<ImportPreviewResultDto, String> {
    state.stage_import_qr_images(images).map_err(|e| e.to_string())
}

#[tauri::command]
fn stage_import_files(
    files: Vec<ImportFileInputDto>,
    state: tauri::State<'_, AppState>,
) -> Result<ImportPreviewResultDto, String> {
    state.stage_import_files(files).map_err(|e| e.to_string())
}

#[tauri::command]
fn confirm_staged_import(
    selected_indices: Vec<usize>,
    state: tauri::State<'_, AppState>,
) -> Result<ImportConfirmResultDto, String> {
    state
        .confirm_staged_import(selected_indices)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_staged_import(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.cancel_staged_import().map_err(|e| e.to_string())
}

#[tauri::command]
fn export_vault_qr_batches(
    mut credential: Option<String>,
    confirmed_warning: bool,
    state: tauri::State<'_, AppState>,
) -> Result<ExportQrResultDto, String> {
    let res = state
        .export_vault_qr_batches(credential.take(), confirmed_warning)
        .map_err(|e| e.to_string());
    if let Some(ref mut c) = credential {
        c.zeroize();
    }
    res
}

#[tauri::command]
fn export_encrypted_backup(
    mut current_credential: Option<String>,
    mut backup_password: String,
    state: tauri::State<'_, AppState>,
) -> Result<EncryptedBackupExportDto, String> {
    let cred = current_credential.take();
    let res = state
        .export_encrypted_backup(cred, std::mem::take(&mut backup_password))
        .map_err(|e| e.to_string());
    if let Some(ref mut c) = current_credential {
        c.zeroize();
    }
    backup_password.zeroize();
    res
}

#[tauri::command]
async fn export_encrypted_backup_to_file(
    mut current_credential: Option<String>,
    mut backup_password: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<EncryptedBackupSaveResultDto, String> {
    let cred = current_credential.take();
    let export_res = state
        .export_encrypted_backup(cred, std::mem::take(&mut backup_password))
        .map_err(|e| e.to_string());
    if let Some(ref mut c) = current_credential {
        c.zeroize();
    }
    backup_password.zeroize();

    let mut export = export_res?;
    let suggested_name = export.filename.clone();
    let account_count = export.account_count;

    let prev_suppress = state.is_auto_hide_suppressed();
    state.set_suppress_auto_hide(true);
    let dialog_app = app.clone();
    let selected = tauri::async_runtime::spawn_blocking(move || {
        dialog_app
            .dialog()
            .file()
            .set_file_name(&suggested_name)
            .add_filter("AuthDesk Backup", &["enc"])
            .blocking_save_file()
    })
    .await
    .map_err(|e| e.to_string());
    state.set_suppress_auto_hide(prev_suppress);

    let file_path = match selected? {
        Some(fp) => fp,
        None => {
            export.bytes.zeroize();
            return Ok(EncryptedBackupSaveResultDto {
                saved: false,
                path: None,
                filename: export.filename,
                account_count,
            });
        }
    };

    let target_path = file_path.into_path().map_err(|e| e.to_string())?;
    let write_res = storage::atomic_write_file_no_backup(&target_path, &export.bytes)
        .map_err(|e| e.to_string());
    export.bytes.zeroize();
    write_res?;

    let saved_filename = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or(export.filename);

    Ok(EncryptedBackupSaveResultDto {
        saved: true,
        path: Some(target_path.to_string_lossy().to_string()),
        filename: saved_filename,
        account_count,
    })
}

#[tauri::command]
fn import_encrypted_backup(
    backup_bytes: Vec<u8>,
    mut backup_password: String,
    replace_existing: bool,
    state: tauri::State<'_, AppState>,
) -> Result<ImportConfirmResultDto, String> {
    let res = state
        .import_encrypted_backup(
            backup_bytes,
            std::mem::take(&mut backup_password),
            replace_existing,
        )
        .map_err(|e| e.to_string());
    backup_password.zeroize();
    res
}

#[tauri::command]
fn reset_vault(
    confirmation: String,
    keep_backup: bool,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<ResetVaultResultDto, String> {
    let res = state
        .reset_vault(&confirmation, keep_backup)
        .map_err(|e| e.to_string());
    if res.is_ok() {
        sync_tray_lock_menu_item(&app, &state);
        let _ = app.emit("vault-status-changed", ());
    }
    res
}

pub fn point_in_bounds(
    point: tauri::PhysicalPosition<f64>,
    pos: tauri::PhysicalPosition<i32>,
    size: tauri::PhysicalSize<u32>,
) -> bool {
    let px = point.x;
    let py = point.y;
    let x0 = pos.x as f64;
    let y0 = pos.y as f64;
    let x1 = x0 + size.width as f64;
    let y1 = y0 + size.height as f64;
    px >= x0 && px < x1 && py >= y0 && py < y1
}

pub fn select_monitor_index(
    monitors: &[(tauri::PhysicalPosition<i32>, tauri::PhysicalSize<u32>)],
    point: Option<tauri::PhysicalPosition<f64>>,
) -> Option<usize> {
    let pt = point?;
    monitors
        .iter()
        .position(|(pos, size)| point_in_bounds(pt, *pos, *size))
}

pub fn effective_work_area(
    mon_pos: tauri::PhysicalPosition<i32>,
    mon_size: tauri::PhysicalSize<u32>,
    work_pos: tauri::PhysicalPosition<i32>,
    work_size: tauri::PhysicalSize<u32>,
) -> (tauri::PhysicalPosition<i32>, tauri::PhysicalSize<u32>) {
    if work_size.width > 0 && work_size.height > 0 {
        (work_pos, work_size)
    } else {
        (mon_pos, mon_size)
    }
}

pub fn calculate_popup_coordinates(
    preferred_corner: &str,
    click_pos: Option<tauri::PhysicalPosition<f64>>,
    mon_pos: tauri::PhysicalPosition<i32>,
    mon_size: tauri::PhysicalSize<u32>,
    win_size: tauri::PhysicalSize<u32>,
) -> (i32, i32) {
    let margin = 16;

    let (mut x, mut y) = match preferred_corner {
        "bottom-right" => (
            mon_pos.x + (mon_size.width as i32) - (win_size.width as i32) - margin,
            mon_pos.y + (mon_size.height as i32) - (win_size.height as i32) - margin,
        ),
        "center" => (
            mon_pos.x + ((mon_size.width as i32) - (win_size.width as i32)) / 2,
            mon_pos.y + ((mon_size.height as i32) - (win_size.height as i32)) / 2,
        ),
        _ => (
            mon_pos.x + (mon_size.width as i32) - (win_size.width as i32) - margin,
            mon_pos.y + margin,
        ),
    };

    if let Some(pos) = click_pos {
        if pos.x != 0.0 || pos.y != 0.0 {
            let px = pos.x as i32;
            let py = pos.y as i32;
            if py < mon_pos.y + (mon_size.height as i32) / 2 {
                x = px - (win_size.width as i32) / 2;
                y = py + 12;
            } else {
                x = px - (win_size.width as i32) / 2;
                y = py - (win_size.height as i32) - 12;
            }
        }
    }

    let min_x = mon_pos.x + 8;
    let max_x = mon_pos.x + (mon_size.width as i32) - (win_size.width as i32) - 8;
    let min_y = mon_pos.y + 8;
    let max_y = mon_pos.y + (mon_size.height as i32) - (win_size.height as i32) - 8;

    let x = if min_x > max_x { min_x } else { x.clamp(min_x, max_x) };
    let y = if min_y > max_y { min_y } else { y.clamp(min_y, max_y) };

    (x, y)
}

pub fn position_popup_window(
    win: &tauri::WebviewWindow,
    click_pos: Option<tauri::PhysicalPosition<f64>>,
    preferred_corner: &str,
    popup_size: &str,
) -> Result<(), String> {
    if detect_wayland() {
        return win.center().map_err(|e| e.to_string());
    }

    let monitors = win.available_monitors().unwrap_or_default();
    let lookup_pos = click_pos
        .filter(|p| p.x != 0.0 || p.y != 0.0)
        .or_else(|| win.cursor_position().ok());
    let monitor_rects: Vec<(tauri::PhysicalPosition<i32>, tauri::PhysicalSize<u32>)> =
        monitors.iter().map(|m| (*m.position(), *m.size())).collect();
    let selected_idx = select_monitor_index(&monitor_rects, lookup_pos);
    let monitor = selected_idx
        .and_then(|idx| monitors.into_iter().nth(idx))
        .or_else(|| win.current_monitor().ok().flatten())
        .or_else(|| win.primary_monitor().ok().flatten())
        .ok_or_else(|| "No monitor detected".to_string())?;

    let work_area = monitor.work_area();
    let (bounds_pos, bounds_size) = effective_work_area(
        *monitor.position(),
        *monitor.size(),
        work_area.position,
        work_area.size,
    );
    let (pw, ph) = popup_dimensions(popup_size);
    let win_size = win
        .outer_size()
        .ok()
        .filter(|s| s.width > 0 && s.height > 0)
        .unwrap_or_else(|| {
            tauri::LogicalSize::new(pw, ph).to_physical(monitor.scale_factor())
        });

    let (x, y) = calculate_popup_coordinates(
        preferred_corner,
        click_pos,
        bounds_pos,
        bounds_size,
        win_size,
    );

    win.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(x, y)))
        .map_err(|e| e.to_string())
}

pub fn show_palette_window(
    app: &tauri::AppHandle,
    click_pos: Option<tauri::PhysicalPosition<f64>>,
) {
    if let Some(win) = app.get_webview_window("palette") {
        let state = app.state::<AppState>();
        state.mark_window_op();
        state.record_activity();
        let cfg = state.get_window_settings();
        if cfg.mode == "popup" {
            apply_window_mode_flags(&win, &cfg, false);
            let _ = position_popup_window(&win, click_pos, &cfg.popup_position, &cfg.popup_size);
        } else {
            apply_window_mode_flags(&win, &cfg, false);
        }
        let _ = win.show();
        let _ = win.set_focus();
    }
}

pub fn toggle_palette_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("palette") {
        if win.is_visible().unwrap_or(false) {
            let _ = win.hide();
        } else {
            show_palette_window(app, None);
        }
    }
}

/// Decide si la ventana debe ser opaca. WebKitGTK sin aceleración GL (caso del
/// runtime GNOME 51 de Flatpak: "No available configurations for the given
/// pixel format") deja invisible una ventana transparente, así que allí se
/// crea opaca. Se puede forzar con AUTHDESK_OPAQUE=1 / AUTHDESK_TRANSPARENT=1.
pub fn should_use_opaque_window(
    opaque_env: Option<&str>,
    transparent_env: Option<&str>,
    in_flatpak: bool,
) -> bool {
    if opaque_env == Some("1") {
        return true;
    }
    if transparent_env == Some("1") {
        return false;
    }
    in_flatpak
}

pub fn compute_resized_normal_dimensions(
    phys_width: u32,
    phys_height: u32,
    is_visible: bool,
    scale_factor: f64,
) -> Option<(u32, u32)> {
    if phys_width == 0 || phys_height == 0 || !is_visible {
        return None;
    }
    let sf = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    let logical = tauri::PhysicalSize::new(phys_width, phys_height).to_logical::<f64>(sf);
    Some(clamp_normal_size(
        logical.width.round().max(0.0) as u32,
        logical.height.round().max(0.0) as u32,
    ))
}

fn create_palette_window(app: &tauri::AppHandle) -> tauri::Result<()> {
    if app.get_webview_window("palette").is_some() {
        return Ok(());
    }
    let Some(window_cfg) = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == "palette")
        .cloned()
    else {
        return Ok(());
    };
    let opaque = should_use_opaque_window(
        std::env::var("AUTHDESK_OPAQUE").ok().as_deref(),
        std::env::var("AUTHDESK_TRANSPARENT").ok().as_deref(),
        autostart::is_flatpak(),
    );
    let mut builder =
        tauri::WebviewWindowBuilder::from_config(app, &window_cfg)?.transparent(!opaque);
    if opaque {
        builder = builder.initialization_script(
            "(function(){var a=function(){document.documentElement.classList.add('opaque-window')};\
             if(document.documentElement){a()}else{document.addEventListener('readystatechange',a)}})();",
        );
    }
    builder.build()?;
    Ok(())
}

pub fn run() {
    let start_hidden = std::env::args().any(|a| a == "--hidden");
    let app = tauri::Builder::default()
        .manage(AppState::new())
        .manage(MonitorChildren(Mutex::new(Vec::new())))
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::Focused(false) => {
                let app = window.app_handle();
                let state = app.state::<AppState>();
                if state.is_auto_hide_suppressed() || state.is_recent_window_op(600) {
                    return;
                }
                let cfg = state.get_window_settings();
                if cfg.auto_hide_on_blur {
                    let _ = window.hide();
                }
            }
            tauri::WindowEvent::Resized(phys_size) => {
                let app = window.app_handle();
                let state = app.state::<AppState>();
                if state.is_recent_window_op(400) {
                    return;
                }
                let cfg = state.get_window_settings();
                if cfg.mode == "normal" && cfg.resizable {
                    let is_visible = window.is_visible().unwrap_or(false);
                    let sf = window.scale_factor().unwrap_or(1.0);
                    if let Some((nw, nh)) = compute_resized_normal_dimensions(
                        phys_size.width,
                        phys_size.height,
                        is_visible,
                        sf,
                    ) {
                        if (nw as i32 - cfg.normal_width as i32).abs() >= 4
                            || (nh as i32 - cfg.normal_height as i32).abs() >= 4
                        {
                            if state.set_normal_window_size(nw, nh).is_ok() {
                                let _ = app.emit("app-settings-changed", ());
                            }
                        }
                    }
                }
            }
            _ => {}
        })
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            if argv.iter().any(|a| a == "--toggle") {
                toggle_palette_window(app);
            } else {
                show_palette_window(app, None);
            }
        }))
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            create_palette_window(app.handle())?;
            let state = app.state::<AppState>();
            let _ = state.auto_unlock_if_passwordless();
            state.record_activity();

            let app_settings = state.get_app_settings();
            let _ = shortcut::setup_global_shortcut(app.handle(), app_settings.shortcut.enabled);

            let show_i = MenuItem::with_id(app, "show", tray::TRAY_SHOW_LABEL, true, None::<&str>)?;
            let lock_i = MenuItem::with_id(
                app,
                "lock",
                tray::TRAY_LOCK_LABEL,
                state.can_lock_vault(),
                None::<&str>,
            )?;
            let quit_i = MenuItem::with_id(app, "quit", tray::TRAY_QUIT_LABEL, true, None::<&str>)?;
            app.manage(TrayLockMenuItem(lock_i.clone()));
            let menu = Menu::with_items(app, &[&show_i, &lock_i, &quit_i])?;

            let mut tray_builder = TrayIconBuilder::new().menu(&menu);
            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            if let Some(tray_dir) = resolve_tray_temp_dir() {
                tray_builder = tray_builder.temp_dir_path(tray_dir);
            }

            let _tray = tray_builder
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        show_palette_window(app, None);
                    }
                    "lock" => {
                        let state = app.state::<AppState>();
                        if state.can_lock_vault() {
                            let _ = state.lock_vault();
                            sync_tray_lock_menu_item(app, &state);
                            let _ = app.emit("vault-status-changed", ());
                        }
                    }
                    "quit" => {
                        let state = app.state::<AppState>();
                        let _ = state.lock_vault();
                        kill_monitor_children(app);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        position,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("palette") {
                            if win.is_visible().unwrap_or(false) {
                                let _ = win.hide();
                            } else {
                                show_palette_window(app, Some(position));
                            }
                        }
                    }
                })
                .build(app)?;

            let cfg = &app_settings.window;
            if let Some(w) = app.get_webview_window("palette") {
                if let Some(icon) = app.default_window_icon().cloned() {
                    let _ = w.set_icon(icon);
                }
                apply_window_mode_flags(&w, cfg, cfg.mode == "normal");
                if !start_hidden {
                    show_palette_window(app.handle(), None);
                }
            }

            let autolock_app = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let st = autolock_app.state::<AppState>();
                let auto_lock_ms = st.get_app_settings().security.auto_lock_ms;
                if auto_lock_ms > 0 && st.can_lock_vault() && !st.is_locked() {
                    let last = st.last_activity_ms.load(Ordering::SeqCst);
                    let now = AppState::current_epoch_ms();
                    if last > 0 && now.saturating_sub(last) >= auto_lock_ms {
                        if st.lock_vault().is_ok() {
                            sync_tray_lock_menu_item(&autolock_app, &st);
                            let _ = autolock_app.emit("vault-status-changed", ());
                        }
                    }
                }
            });

            spawn_dbus_lock_monitor(
                app.handle(),
                &[
                    "monitor",
                    "--system",
                    "--dest",
                    "org.freedesktop.login1",
                    "--object-path",
                    "/org/freedesktop/login1",
                ],
            );
            spawn_dbus_lock_monitor(
                app.handle(),
                &[
                    "monitor",
                    "--session",
                    "--dest",
                    "org.freedesktop.ScreenSaver",
                ],
            );
            spawn_dbus_lock_monitor(
                app.handle(),
                &["monitor", "--session", "--dest", "org.kde.screensaver"],
            );

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            current_codes,
            get_vault_status,
            init_vault,
            unlock_vault,
            set_pin,
            unlock_with_pin,
            disable_pin,
            lock_vault,
            hide_window,
            list_accounts,
            add_account,
            delete_account,
            update_account,
            reorder_accounts,
            toggle_global_shortcut,
            get_shortcut_status,
            start_window_drag,
            get_window_settings,
            get_app_settings,
            update_app_settings,
            set_suppress_auto_hide,
            report_activity,
            copy_code_secure,
            get_autostart_status,
            set_autostart,
            set_window_mode,
            toggle_window_mode,
            minimize_window,
            reset_normal_window_size,
            set_window_resizable,
            set_popup_position,
            set_always_on_top,
            set_auto_hide_on_blur,
            toggle_favorite,
            set_account_category,
            is_wayland,
            create_vault_passwordless,
            auto_unlock_if_passwordless,
            set_master_password,
            remove_master_password,
            change_master_password,
            load_demo_accounts,
            remove_demo_accounts,
            stage_import_uris,
            stage_import_qr_images,
            stage_import_files,
            confirm_staged_import,
            cancel_staged_import,
            export_vault_qr_batches,
            export_encrypted_backup,
            export_encrypted_backup_to_file,
            import_encrypted_backup,
            reset_vault
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            kill_monitor_children(app_handle);
        }
    });
}

pub fn get_current_codes_from_state(state: &AppState) -> Result<Vec<AccountCodeDto>, AuthDeskError> {
    state.get_current_codes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_current_codes_command() {
        let app_state = AppState::with_accounts(AppState::default_test_accounts());

        let result = app_state.get_current_codes().unwrap();
        assert!(result.len() >= 4, "Debe retornar al menos 4 códigos");

        for code_dto in result {
            assert!(!code_dto.code.is_empty(), "El código no debe estar vacío");
            assert!(code_dto.digits == 6 || code_dto.digits == 8);
            assert!(code_dto.seconds_remaining <= code_dto.period);
            assert!(code_dto.seconds_remaining >= 1);
        }
    }

    #[test]
    fn test_opaque_window_decision() {
        assert!(should_use_opaque_window(None, None, true));
        assert!(!should_use_opaque_window(None, None, false));
        assert!(should_use_opaque_window(Some("1"), None, false));
        assert!(!should_use_opaque_window(None, Some("1"), true));
        assert!(should_use_opaque_window(Some("1"), Some("1"), false));
    }

    #[test]
    fn test_current_codes_command_locked_errors() {
        let app_state = AppState::new();
        assert!(app_state.get_current_codes().is_err());
    }

    #[test]
    fn test_current_codes_from_state() {
        let app_state = AppState::with_accounts(AppState::default_test_accounts());
        let codes = get_current_codes_from_state(&app_state).unwrap();
        assert_eq!(codes.len(), app_state.accounts.read().unwrap().len());
    }

    // [ENC-B64::cnB0|Z2Ft|cm9k]
    #[test]
    fn test_calculate_popup_coordinates_small_display_no_panic() {
        let mon_pos = tauri::PhysicalPosition::new(0, 0);
        let mon_size = tauri::PhysicalSize::new(800, 480);
        let win_size = tauri::PhysicalSize::new(420, 560);

        let (x, y) = calculate_popup_coordinates("bottom-right", None, mon_pos, mon_size, win_size);
        assert_eq!(y, 8);
        assert!(x >= 8);

        let mon_size_narrow = tauri::PhysicalSize::new(400, 800);
        let (x2, y2) = calculate_popup_coordinates("top-right", None, mon_pos, mon_size_narrow, win_size);
        assert_eq!(x2, 8);
        assert!(y2 >= 8);
    }

    // [ENC-B64::cnB0|Z2Ft|cm9k]
    #[test]
    fn test_calculate_popup_coordinates_negative_multimonitor() {
        let mon_pos = tauri::PhysicalPosition::new(-1920, 0);
        let mon_size = tauri::PhysicalSize::new(1920, 1080);
        let win_size = tauri::PhysicalSize::new(420, 560);

        let click = Some(tauri::PhysicalPosition::new(-500.0, 20.0));
        let (x, y) = calculate_popup_coordinates("tray-popup", click, mon_pos, mon_size, win_size);
        assert_eq!(x, -500 - 210);
        assert_eq!(y, 32);
    }

    #[test]
    fn test_is_wayland_env_detection() {
        assert!(is_wayland_env(Some("wayland-0"), None));
        assert!(is_wayland_env(Some(" wayland-1 "), Some("x11")));
        assert!(is_wayland_env(None, Some("wayland")));
        assert!(is_wayland_env(Some(""), Some("Wayland")));
        assert!(is_wayland_env(Some("   "), Some("  WAYLAND  ")));
        assert!(!is_wayland_env(None, None));
        assert!(!is_wayland_env(Some(""), Some("x11")));
        assert!(!is_wayland_env(Some("   "), Some("tty")));
        let _ = detect_wayland();
        let _ = is_wayland();
    }

    #[test]
    fn test_monitor_selection_and_work_area_popup_coordinates() {
        let monitors = vec![
            (
                tauri::PhysicalPosition::new(-1920, 0),
                tauri::PhysicalSize::new(1920, 1080),
            ),
            (
                tauri::PhysicalPosition::new(0, 0),
                tauri::PhysicalSize::new(2560, 1440),
            ),
        ];

        assert_eq!(
            select_monitor_index(&monitors, Some(tauri::PhysicalPosition::new(-100.0, 500.0))),
            Some(0)
        );
        assert_eq!(
            select_monitor_index(&monitors, Some(tauri::PhysicalPosition::new(0.0, 0.0))),
            Some(1)
        );
        assert_eq!(
            select_monitor_index(&monitors, Some(tauri::PhysicalPosition::new(3000.0, 100.0))),
            None
        );
        assert_eq!(select_monitor_index(&monitors, None), None);

        let (wa_pos, wa_size) = effective_work_area(
            tauri::PhysicalPosition::new(0, 0),
            tauri::PhysicalSize::new(1920, 1080),
            tauri::PhysicalPosition::new(0, 32),
            tauri::PhysicalSize::new(1920, 1000),
        );
        assert_eq!(wa_pos, tauri::PhysicalPosition::new(0, 32));
        assert_eq!(wa_size, tauri::PhysicalSize::new(1920, 1000));

        let (fb_pos, fb_size) = effective_work_area(
            tauri::PhysicalPosition::new(0, 0),
            tauri::PhysicalSize::new(1920, 1080),
            tauri::PhysicalPosition::new(0, 0),
            tauri::PhysicalSize::new(0, 0),
        );
        assert_eq!(fb_pos, tauri::PhysicalPosition::new(0, 0));
        assert_eq!(fb_size, tauri::PhysicalSize::new(1920, 1080));

        let win_size = tauri::PhysicalSize::new(420, 560);
        assert_eq!(
            calculate_popup_coordinates("top-right", None, wa_pos, wa_size, win_size),
            (1920 - 420 - 16, 32 + 16)
        );
        assert_eq!(
            calculate_popup_coordinates("bottom-right", None, wa_pos, wa_size, win_size),
            (1920 - 420 - 16, 32 + 1000 - 560 - 16)
        );
        assert_eq!(
            calculate_popup_coordinates("center", None, wa_pos, wa_size, win_size),
            ((1920 - 420) / 2, 32 + (1000 - 560) / 2)
        );
    }

    #[test]
    fn test_compute_preserved_normal_logical_size() {
        assert_eq!(
            compute_preserved_normal_logical_size(Some(tauri::PhysicalSize::new(440, 580)), 1.0),
            tauri::LogicalSize::new(440.0, 580.0)
        );
        assert_eq!(
            compute_preserved_normal_logical_size(Some(tauri::PhysicalSize::new(880, 1160)), 2.0),
            tauri::LogicalSize::new(440.0, 580.0)
        );
        assert_eq!(
            compute_preserved_normal_logical_size(Some(tauri::PhysicalSize::new(720, 680)), 1.0),
            tauri::LogicalSize::new(720.0, 680.0)
        );
        assert_eq!(
            compute_preserved_normal_logical_size(Some(tauri::PhysicalSize::new(200, 300)), 1.0),
            tauri::LogicalSize::new(440.0, 580.0)
        );
        assert_eq!(
            compute_preserved_normal_logical_size(Some(tauri::PhysicalSize::new(0, 0)), 1.0),
            tauri::LogicalSize::new(440.0, 580.0)
        );
        assert_eq!(
            compute_preserved_normal_logical_size(None, 0.0),
            tauri::LogicalSize::new(440.0, 580.0)
        );
    }

    #[test]
    fn test_should_lock_on_dbus_line() {
        assert!(should_lock_on_dbus_line(
            "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (true,)"
        ));
        assert!(!should_lock_on_dbus_line(
            "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (false,)"
        ));
        assert!(should_lock_on_dbus_line(
            "/ScreenSaver: org.freedesktop.ScreenSaver.ActiveChanged (true,)"
        ));
        assert!(should_lock_on_dbus_line(
            "/ScreenSaver: org.kde.screensaver.ActiveChanged (true,)"
        ));
        assert!(!should_lock_on_dbus_line(
            "/ScreenSaver: org.freedesktop.ScreenSaver.ActiveChanged (false,)"
        ));
        assert!(!should_lock_on_dbus_line("fake.OtherInterface.ActiveChanged (true,)"));
        assert!(!should_lock_on_dbus_line("unrelated.PrepareForSleep (true,)"));
        assert!(!should_lock_on_dbus_line("unrelated signal (true,)"));
    }

    #[test]
    fn test_compute_resized_normal_dimensions_guards_zero_and_hidden() {
        assert_eq!(compute_resized_normal_dimensions(0, 0, true, 1.0), None);
        assert_eq!(compute_resized_normal_dimensions(640, 0, true, 1.0), None);
        assert_eq!(compute_resized_normal_dimensions(0, 680, true, 1.0), None);
        assert_eq!(compute_resized_normal_dimensions(800, 700, false, 1.0), None);
        assert_eq!(
            compute_resized_normal_dimensions(1280, 1440, true, 2.0),
            Some((640, 720))
        );
    }

    #[test]
    fn test_resolve_tray_temp_dir_from() {
        assert_eq!(
            resolve_tray_temp_dir_from(false, Some("com.rod.authdesk"), Some("/run/user/1000"), None),
            None
        );
        assert_eq!(
            resolve_tray_temp_dir_from(true, Some("com.rod.authdesk"), Some("/run/user/1000"), Some("/cache")),
            Some(PathBuf::from("/run/user/1000/app/com.rod.authdesk/tray"))
        );
        assert_eq!(
            resolve_tray_temp_dir_from(true, None, None, Some("/home/user/.cache")),
            Some(PathBuf::from("/home/user/.cache/tray"))
        );
        assert_eq!(resolve_tray_temp_dir_from(true, None, None, None), None);
    }
}
