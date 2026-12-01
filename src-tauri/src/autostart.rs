use std::path::{Path, PathBuf};
use std::process::Command;

use crate::models::{AutostartStatusDto, StartupSettingsDto};

pub const DESKTOP_FILENAME: &str = "com.rod.authdesk.desktop";

pub fn is_flatpak_from(has_flatpak_info: bool, flatpak_id: Option<&str>) -> bool {
    has_flatpak_info
        || flatpak_id
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
}

pub fn is_flatpak() -> bool {
    let has_info = Path::new("/.flatpak-info").exists();
    let flatpak_id = std::env::var("FLATPAK_ID").ok();
    is_flatpak_from(has_info, flatpak_id.as_deref())
}

pub fn xdg_autostart_path_from(
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> PathBuf {
    let base = if let Some(xdg) = xdg_config_home.filter(|v| !v.trim().is_empty()) {
        PathBuf::from(xdg)
    } else if let Some(h) = home.filter(|v| !v.trim().is_empty()) {
        PathBuf::from(h).join(".config")
    } else {
        PathBuf::from("/tmp")
    };
    base.join("autostart").join(DESKTOP_FILENAME)
}

pub fn xdg_autostart_path() -> PathBuf {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    xdg_autostart_path_from(xdg.as_deref(), home.as_deref())
}

pub fn build_desktop_entry(exe_path: &str, start_hidden: bool) -> String {
    let quoted_exe = if exe_path.chars().any(char::is_whitespace) {
        format!("\"{}\"", exe_path.replace('"', "\\\""))
    } else {
        exe_path.to_string()
    };
    let exec_line = if start_hidden {
        format!("{} --hidden", quoted_exe)
    } else {
        quoted_exe
    };

    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=AuthDesk\n\
         Comment=Secure Linux Desktop TOTP Manager\n\
         Exec={}\n\
         Icon=com.rod.authdesk\n\
         Categories=Utility;Security;\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n",
        exec_line
    )
}

pub fn apply_xdg_autostart(
    desktop_path: &Path,
    exe_path: &str,
    enabled: bool,
    start_hidden: bool,
) -> Result<(), String> {
    if enabled {
        if let Some(parent) = desktop_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("No se pudo crear carpeta autostart: {}", e))?;
        }
        let content = build_desktop_entry(exe_path, start_hidden);
        std::fs::write(desktop_path, content)
            .map_err(|e| format!("No se pudo escribir entrada autostart: {}", e))?;
    } else if desktop_path.exists() {
        std::fs::remove_file(desktop_path)
            .map_err(|e| format!("No se pudo eliminar entrada autostart: {}", e))?;
    }
    Ok(())
}

pub fn read_xdg_autostart_state(desktop_path: &Path, fallback_hidden: bool) -> (bool, bool) {
    if !desktop_path.exists() {
        return (false, fallback_hidden);
    }
    if let Ok(content) = std::fs::read_to_string(desktop_path) {
        let mut enabled = true;
        let mut start_hidden = fallback_hidden;
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("X-GNOME-Autostart-enabled=") {
                enabled = !val.trim().eq_ignore_ascii_case("false");
            } else if let Some(exec_val) = trimmed.strip_prefix("Exec=") {
                start_hidden = exec_val.split_whitespace().any(|arg| arg == "--hidden");
            }
        }
        return (enabled, start_hidden);
    }
    (true, fallback_hidden)
}

pub fn get_autostart_status(startup: &StartupSettingsDto) -> AutostartStatusDto {
    if is_flatpak() {
        return AutostartStatusDto {
            enabled: startup.autostart_enabled,
            start_hidden: startup.start_hidden,
            is_flatpak: true,
            backend: "flatpak-portal".to_string(),
            note: None,
        };
    }

    let path = xdg_autostart_path();
    let (enabled, start_hidden) = read_xdg_autostart_state(&path, startup.start_hidden);
    AutostartStatusDto {
        enabled,
        start_hidden,
        is_flatpak: false,
        backend: "xdg-autostart".to_string(),
        note: None,
    }
}

pub fn build_flatpak_portal_options(enabled: bool, start_hidden: bool) -> String {
    let cmd = if start_hidden {
        "['authdesk', '--hidden']"
    } else {
        "['authdesk']"
    };
    let reason = if enabled {
        "Iniciar AuthDesk al iniciar sesión"
    } else {
        "Desactivar inicio automático de AuthDesk"
    };
    format!(
        "{{'reason': <'{}'>, 'autostart': <{}>, 'background': <{}>, 'commandline': <{}>}}",
        reason, enabled, enabled, cmd
    )
}

pub fn set_autostart(enabled: bool, start_hidden: bool) -> Result<AutostartStatusDto, String> {
    if is_flatpak() {
        let options = build_flatpak_portal_options(enabled, start_hidden);
        let output = Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.freedesktop.portal.Desktop",
                "--object-path",
                "/org/freedesktop/portal/desktop",
                "--method",
                "org.freedesktop.portal.Background.RequestBackground",
                "",
                &options,
            ])
            .output();

        return match output {
            Ok(out) if out.status.success() => Ok(AutostartStatusDto {
                enabled,
                start_hidden,
                is_flatpak: true,
                backend: "flatpak-portal".to_string(),
                note: None,
            }),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let detail = if stderr.is_empty() {
                    format!("código {}", out.status)
                } else {
                    stderr
                };
                Ok(AutostartStatusDto {
                    enabled: false,
                    start_hidden,
                    is_flatpak: true,
                    backend: "flatpak-portal".to_string(),
                    note: Some(format!(
                        "El portal de escritorio rechazó o no soportó el inicio automático ({}). Puedes configurarlo manualmente en los ajustes del sistema.",
                        detail
                    )),
                })
            }
            Err(e) => Ok(AutostartStatusDto {
                enabled: false,
                start_hidden,
                is_flatpak: true,
                backend: "flatpak-portal".to_string(),
                note: Some(format!(
                    "No se pudo invocar el portal Flatpak ({}). Puedes configurarlo manualmente en los ajustes del sistema.",
                    e
                )),
            }),
        };
    }

    let exe = std::env::current_exe()
        .map_err(|e| format!("No se pudo resolver el ejecutable actual: {}", e))?;
    let exe_str = exe.to_string_lossy().to_string();
    let path = xdg_autostart_path();
    apply_xdg_autostart(&path, &exe_str, enabled, start_hidden)?;
    Ok(AutostartStatusDto {
        enabled,
        start_hidden,
        is_flatpak: false,
        backend: "xdg-autostart".to_string(),
        note: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flatpak_detection_from_inputs() {
        assert!(!is_flatpak_from(false, None));
        assert!(!is_flatpak_from(false, Some("   ")));
        assert!(is_flatpak_from(true, None));
        assert!(is_flatpak_from(false, Some("com.rod.authdesk")));
    }

    #[test]
    fn test_xdg_autostart_path_and_desktop_entry_lifecycle() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "authdesk_autostart_test_{}",
            rand::random::<u64>()
        ));
        let desktop_path = xdg_autostart_path_from(tmp_dir.to_str(), None);
        assert!(desktop_path.ends_with("autostart/com.rod.authdesk.desktop"));

        apply_xdg_autostart(&desktop_path, "/usr/bin/authdesk", true, false).unwrap();
        let content_visible = std::fs::read_to_string(&desktop_path).unwrap();
        assert!(content_visible.contains("Exec=/usr/bin/authdesk\n"));
        assert!(!content_visible.contains("--hidden"));
        assert!(content_visible.contains("Icon=com.rod.authdesk"));
        assert!(content_visible.contains("Name=AuthDesk"));
        assert!(content_visible.contains("Terminal=false"));
        assert!(content_visible.contains("X-GNOME-Autostart-enabled=true"));
        assert_eq!(read_xdg_autostart_state(&desktop_path, true), (true, false));

        apply_xdg_autostart(&desktop_path, "/usr/bin/authdesk", true, true).unwrap();
        let content_hidden = std::fs::read_to_string(&desktop_path).unwrap();
        assert!(content_hidden.contains("Exec=/usr/bin/authdesk --hidden\n"));
        assert_eq!(read_xdg_autostart_state(&desktop_path, false), (true, true));

        apply_xdg_autostart(&desktop_path, "/usr/bin/authdesk", false, true).unwrap();
        assert!(!desktop_path.exists());
        assert_eq!(read_xdg_autostart_state(&desktop_path, false), (false, false));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_build_flatpak_portal_options_commandline() {
        let visible = build_flatpak_portal_options(true, false);
        assert!(visible.contains("'autostart': <true>"));
        assert!(visible.contains("'background': <true>"));
        assert!(visible.contains("'commandline': <['authdesk']>"));

        let hidden = build_flatpak_portal_options(true, true);
        assert!(hidden.contains("'commandline': <['authdesk', '--hidden']>"));
    }
}
