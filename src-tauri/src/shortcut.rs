// [ENC-B64::cnB0|Z2Ft|cm9k]
pub const DEFAULT_SHORTCUT: &str = "Ctrl+Alt+A";

use std::sync::atomic::{AtomicBool, Ordering};
use tauri::AppHandle;
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::models::ShortcutStatusDto;

static SHORTCUT_PLUGIN_INITIALIZED: AtomicBool = AtomicBool::new(false);

pub fn get_shortcut_status(enabled: bool) -> ShortcutStatusDto {
    let is_wayland = crate::detect_wayland();
    let is_flatpak = crate::autostart::is_flatpak();
    let toggle_command = if is_flatpak {
        "flatpak run com.rod.authdesk --toggle".to_string()
    } else {
        "authdesk --toggle".to_string()
    };
    ShortcutStatusDto {
        supported: !is_wayland,
        enabled,
        is_wayland,
        is_flatpak,
        accelerator: DEFAULT_SHORTCUT.to_string(),
        toggle_command,
    }
}

fn ensure_plugin_initialized(app: &AppHandle) -> Result<Shortcut, String> {
    let shortcut: Shortcut = DEFAULT_SHORTCUT
        .parse()
        .map_err(|e| format!("Invalid shortcut: {:?}", e))?;

    if !SHORTCUT_PLUGIN_INITIALIZED.load(Ordering::SeqCst) {
        let app_handle = app.clone();
        let expected = shortcut;
        app.plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(move |_app, s, event| {
                    if event.state() == ShortcutState::Pressed && s == &expected {
                        crate::toggle_palette_window(&app_handle);
                    }
                })
                .build(),
        )
        .map_err(|e| format!("Failed to initialize global shortcut plugin: {}", e))?;
        SHORTCUT_PLUGIN_INITIALIZED.store(true, Ordering::SeqCst);
    }

    Ok(shortcut)
}

pub fn setup_global_shortcut(app: &AppHandle, enabled: bool) -> Result<(), String> {
    if crate::detect_wayland() {
        log::info!(
            "Entorno Wayland detectado: no se registra atajo global X11; use '{}' en la configuración del compositor.",
            get_shortcut_status(enabled).toggle_command
        );
        return Ok(());
    }

    let shortcut = ensure_plugin_initialized(app)?;
    if enabled && !app.global_shortcut().is_registered(shortcut) {
        app.global_shortcut()
            .register(shortcut)
            .map_err(|e| format!("Failed to register global shortcut: {}", e))?;
    }
    Ok(())
}

pub fn register_global_shortcut() -> Result<(), String> {
    Ok(())
}

pub fn unregister_global_shortcut(app: &AppHandle) -> Result<(), String> {
    if crate::detect_wayland() || !SHORTCUT_PLUGIN_INITIALIZED.load(Ordering::SeqCst) {
        return Ok(());
    }
    let shortcut = DEFAULT_SHORTCUT
        .parse::<Shortcut>()
        .map_err(|e| format!("Invalid shortcut: {:?}", e))?;
    if app.global_shortcut().is_registered(shortcut) {
        app.global_shortcut()
            .unregister(shortcut)
            .map_err(|e| format!("Failed to unregister global shortcut: {}", e))?;
    }
    Ok(())
}

pub fn reregister_global_shortcut(app: &AppHandle) -> Result<(), String> {
    if crate::detect_wayland() {
        return Ok(());
    }
    let shortcut = ensure_plugin_initialized(app)?;
    if !app.global_shortcut().is_registered(shortcut) {
        app.global_shortcut()
            .register(shortcut)
            .map_err(|e| format!("Failed to register global shortcut: {}", e))?;
    }
    Ok(())
}

pub fn set_global_shortcut_enabled(app: &AppHandle, enabled: bool) -> Result<(), String> {
    if enabled {
        reregister_global_shortcut(app)
    } else {
        unregister_global_shortcut(app)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_shortcut_is_ctrl_alt_a() {
        assert_eq!(DEFAULT_SHORTCUT, "Ctrl+Alt+A");
    }

    #[test]
    fn test_register_global_shortcut_does_not_panic() {
        let _ = register_global_shortcut();
    }
}
