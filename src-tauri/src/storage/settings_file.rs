use std::path::{Path, PathBuf};

use crate::error::AuthDeskError;
use crate::models::AppSettingsDto;
use crate::storage::atomic::{
    atomic_write_file_no_backup, ensure_vault_dir, harden_dir_permissions, harden_file_permissions,
};

pub fn default_settings_dir_from(
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> PathBuf {
    if let Some(xdg) = xdg_config_home {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("authdesk");
        }
    }
    if let Some(h) = home {
        if !h.trim().is_empty() {
            return PathBuf::from(h).join(".config").join("authdesk");
        }
    }
    PathBuf::from("/tmp").join("authdesk")
}

pub fn default_settings_dir() -> PathBuf {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    default_settings_dir_from(xdg.as_deref(), home.as_deref())
}

pub fn default_settings_path() -> PathBuf {
    default_settings_dir().join("settings.json")
}

pub fn load_settings_or_default(path: &Path) -> AppSettingsDto {
    if !path.exists() {
        return AppSettingsDto::default();
    }
    if let Some(parent) = path.parent() {
        let _ = harden_dir_permissions(parent);
    }
    let _ = harden_file_permissions(path);
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<AppSettingsDto>(&bytes) {
            Ok(mut parsed) => {
                if parsed.validate_and_normalize().is_ok() {
                    parsed
                } else {
                    log::warn!("Invalid settings values in {:?}, falling back to defaults", path);
                    AppSettingsDto::default()
                }
            }
            Err(e) => {
                log::warn!("Failed parsing settings file {:?}: {}, using defaults", path, e);
                AppSettingsDto::default()
            }
        },
        Err(e) => {
            log::warn!("Failed reading settings file {:?}: {}, using defaults", path, e);
            AppSettingsDto::default()
        }
    }
}

pub fn save_settings_atomic(path: &Path, settings: &AppSettingsDto) -> Result<(), AuthDeskError> {
    let mut normalized = settings.clone();
    normalized.validate_and_normalize()?;
    if let Some(parent) = path.parent() {
        ensure_vault_dir(parent)?;
    }
    let json = serde_json::to_vec_pretty(&normalized)
        .map_err(|e| AuthDeskError::Vault(format!("Failed serializing settings: {}", e)))?;
    atomic_write_file_no_backup(path, &json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_default_settings_dir_resolution() {
        assert_eq!(
            default_settings_dir_from(Some("/custom/xdg"), Some("/home/user")),
            PathBuf::from("/custom/xdg/authdesk")
        );
        assert_eq!(
            default_settings_dir_from(Some("  "), Some("/home/user")),
            PathBuf::from("/home/user/.config/authdesk")
        );
        assert_eq!(
            default_settings_dir_from(None, Some("/home/user")),
            PathBuf::from("/home/user/.config/authdesk")
        );
        assert_eq!(
            default_settings_dir_from(None, None),
            PathBuf::from("/tmp/authdesk")
        );
    }

    #[test]
    fn test_save_and_load_settings_atomic_permissions() {
        let tmp_dir = std::env::temp_dir().join(format!("authdesk_settings_{}", rand::random::<u64>()));
        let settings_path = tmp_dir.join("settings.json");

        assert_eq!(load_settings_or_default(&settings_path), AppSettingsDto::default());

        let mut cfg = AppSettingsDto::default();
        cfg.window.mode = "normal".to_string();
        cfg.window.popup_position = "center".to_string();
        cfg.startup.autostart_enabled = true;
        cfg.startup.start_hidden = true;
        cfg.security.auto_lock_ms = 60_000;
        cfg.security.clipboard_clear_ms = 10_000;
        cfg.security.lock_on_screen_lock = false;
        cfg.appearance.theme = "coffee".to_string();
        cfg.appearance.lang = "en".to_string();
        cfg.appearance.mask_codes = true;
        cfg.shortcut.enabled = false;

        save_settings_atomic(&settings_path, &cfg).unwrap();

        let dir_mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&settings_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        assert!(!tmp_dir.join("vault.enc.bak").exists());

        let loaded = load_settings_or_default(&settings_path);
        assert_eq!(loaded, cfg);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
