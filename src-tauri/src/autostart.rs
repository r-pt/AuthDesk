use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use crate::models::{AutostartStatusDto, StartupSettingsDto};

pub const DESKTOP_FILENAME: &str = "com.rod.authdesk.desktop";

pub fn resolve_autostart_exe_from(
    appimage_env: Option<&str>,
    current_exe: Option<&Path>,
) -> Result<String, String> {
    if let Some(appimage) = appimage_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(appimage.to_string());
    }
    current_exe
        .map(|p| p.to_string_lossy().to_string())
        .ok_or_else(|| "No se pudo resolver el ejecutable actual".to_string())
}

pub fn escape_desktop_exec_arg(exe_path: &str) -> Result<String, String> {
    if exe_path.is_empty()
        || exe_path
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0')
    {
        return Err("Ruta de ejecutable inválida para autostart".to_string());
    }

    let needs_quotes = exe_path.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\\' | '$' | '`' | '\'' | '>' | '<' | '~' | '|' | '&' | ';' | '*' | '?' | '#' | '(' | ')'
            )
    });

    let percent_escaped = exe_path.replace('%', "%%");
    if !needs_quotes {
        return Ok(percent_escaped);
    }

    let mut out = String::with_capacity(percent_escaped.len() + 4);
    out.push('"');
    for ch in percent_escaped.chars() {
        match ch {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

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

pub fn build_desktop_entry(exe_path: &str, start_hidden: bool) -> Result<String, String> {
    let escaped_exe = escape_desktop_exec_arg(exe_path)?;
    let exec_line = if start_hidden {
        format!("{} --hidden", escaped_exe)
    } else {
        escaped_exe
    };

    Ok(format!(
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
    ))
}

pub fn apply_xdg_autostart(
    desktop_path: &Path,
    exe_path: &str,
    enabled: bool,
    start_hidden: bool,
) -> Result<(), String> {
    if enabled {
        let content = build_desktop_entry(exe_path, start_hidden)?;
        if let Some(parent) = desktop_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("No se pudo crear carpeta autostart: {}", e))?;
        }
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

pub fn build_flatpak_portal_options_with_token(
    enabled: bool,
    start_hidden: bool,
    handle_token: Option<&str>,
) -> String {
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
    if let Some(tok) = handle_token.filter(|t| !t.trim().is_empty()) {
        format!(
            "{{'handle_token': <'{}'>, 'reason': <'{}'>, 'autostart': <{}>, 'background': <{}>, 'commandline': <{}>}}",
            tok, reason, enabled, enabled, cmd
        )
    } else {
        format!(
            "{{'reason': <'{}'>, 'autostart': <{}>, 'background': <{}>, 'commandline': <{}>}}",
            reason, enabled, enabled, cmd
        )
    }
}

pub fn build_flatpak_portal_options(enabled: bool, start_hidden: bool) -> String {
    build_flatpak_portal_options_with_token(enabled, start_hidden, None)
}

fn parse_gdbus_object_path(stdout: &str) -> Option<String> {
    let start = stdout.find("objectpath '")? + "objectpath '".len();
    let rest = &stdout[start..];
    let end = rest.find('\'')?;
    Some(rest[..end].to_string())
}

pub fn parse_portal_response_code(line: &str, handle_path: &str) -> Option<u32> {
    if !line.contains(handle_path) || !line.contains("org.freedesktop.portal.Request.Response") {
        return None;
    }
    let idx = line.find("Response (")? + "Response (".len();
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix("uint32 ").unwrap_or(rest);
    let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num_str.parse::<u32>().ok()
}

pub fn set_autostart(enabled: bool, start_hidden: bool) -> Result<AutostartStatusDto, String> {
    if is_flatpak() {
        let token = format!("authdesk_{}", rand::random::<u32>());
        let options = build_flatpak_portal_options_with_token(enabled, start_hidden, Some(&token));

        let mut monitor_child = Command::new("gdbus")
            .args([
                "monitor",
                "--session",
                "--dest",
                "org.freedesktop.portal.Desktop",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok();

        let rx = monitor_child.as_mut().and_then(|c| c.stdout.take()).map(|stdout| {
            let (tx, rx) = mpsc::channel::<String>();
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
            rx
        });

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

        let status_res = match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let handle_path = parse_gdbus_object_path(&stdout);
                let mut portal_code: Option<u32> = None;

                if let (Some(rx), Some(ref handle)) = (rx, handle_path.as_ref()) {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) {
                        match rx.recv_timeout(remaining) {
                            Ok(line) => {
                                if let Some(code) = parse_portal_response_code(&line, handle) {
                                    portal_code = Some(code);
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }

                match portal_code {
                    Some(0) => Ok(AutostartStatusDto {
                        enabled,
                        start_hidden,
                        is_flatpak: true,
                        backend: "flatpak-portal".to_string(),
                        note: None,
                    }),
                    Some(_) => Ok(AutostartStatusDto {
                        enabled: false,
                        start_hidden,
                        is_flatpak: true,
                        backend: "flatpak-portal".to_string(),
                        note: Some(
                            "El permiso de inicio automático fue cancelado o denegado por el portal de escritorio."
                                .to_string(),
                        ),
                    }),
                    None => Ok(AutostartStatusDto {
                        enabled: false,
                        start_hidden,
                        is_flatpak: true,
                        backend: "flatpak-portal".to_string(),
                        note: Some(
                            "No se recibió confirmación del portal de escritorio; verificá los permisos de inicio automático en los ajustes del sistema."
                                .to_string(),
                        ),
                    }),
                }
            }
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

        if let Some(mut c) = monitor_child {
            let _ = c.kill();
            let _ = c.wait();
        }
        return status_res;
    }

    let appimage_env = std::env::var("APPIMAGE").ok();
    let current_exe = std::env::current_exe().ok();
    let exe_str = resolve_autostart_exe_from(appimage_env.as_deref(), current_exe.as_deref())?;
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

    #[test]
    fn test_desktop_entry_escaping_and_appimage_resolution() {
        assert!(build_desktop_entry("/tmp/bad\nExec=evil", false).is_err());
        assert!(build_desktop_entry("/tmp/bad\rpath", false).is_err());
        assert!(build_desktop_entry("/tmp/bad\0path", false).is_err());

        let entry = build_desktop_entry("/opt/My $App/authdesk%u\"test", true).unwrap();
        assert!(entry.contains("Exec=\"/opt/My \\$App/authdesk%%u\\\"test\" --hidden\n"));

        assert_eq!(
            resolve_autostart_exe_from(
                Some("/home/user/Apps/AuthDesk.AppImage"),
                Some(Path::new("/tmp/.mount_abc/usr/bin/authdesk"))
            )
            .unwrap(),
            "/home/user/Apps/AuthDesk.AppImage"
        );
        assert_eq!(
            resolve_autostart_exe_from(Some("  "), Some(Path::new("/usr/bin/authdesk"))).unwrap(),
            "/usr/bin/authdesk"
        );

        assert_eq!(
            parse_portal_response_code(
                "/org/freedesktop/portal/desktop/request/1_2/authdesk_9: org.freedesktop.portal.Request.Response (uint32 0, {})",
                "/org/freedesktop/portal/desktop/request/1_2/authdesk_9"
            ),
            Some(0)
        );
        assert_eq!(
            parse_portal_response_code(
                "/org/freedesktop/portal/desktop/request/1_2/authdesk_9: org.freedesktop.portal.Request.Response (uint32 1, {})",
                "/org/freedesktop/portal/desktop/request/1_2/authdesk_9"
            ),
            Some(1)
        );
    }
}
