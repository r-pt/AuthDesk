// [ENC-B64::cnB0|Z2Ft|cm9k]

use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

use crate::error::AuthDeskError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    #[serde(rename = "SHA1")]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

impl Default for Algorithm {
    fn default() -> Self {
        Algorithm::Sha1
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Algorithm::Sha1 => write!(f, "SHA1"),
            Algorithm::Sha256 => write!(f, "SHA256"),
            Algorithm::Sha512 => write!(f, "SHA512"),
        }
    }
}

impl std::str::FromStr for Algorithm {
    type Err = AuthDeskError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().trim() {
            "SHA1" => Ok(Algorithm::Sha1),
            "SHA256" => Ok(Algorithm::Sha256),
            "SHA512" => Ok(Algorithm::Sha512),
            other => Err(AuthDeskError::InvalidParameter(format!(
                "Algoritmo no soportado: {}",
                other
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AccountType {
    Totp,
    Hotp,
}

impl Default for AccountType {
    fn default() -> Self {
        AccountType::Totp
    }
}

impl fmt::Display for AccountType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccountType::Totp => write!(f, "TOTP"),
            AccountType::Hotp => write!(f, "HOTP"),
        }
    }
}

pub fn normalize_category(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let truncated: String = trimmed.chars().take(32).collect();
    let final_str = truncated.trim().to_string();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub secret: String,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub account_type: AccountType,
    pub counter: Option<u64>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub category: Option<String>,
}

impl Account {
    pub fn new(
        id: String,
        issuer: String,
        account: String,
        secret: String,
        algorithm: Algorithm,
        digits: u32,
        period: u64,
        account_type: AccountType,
        counter: Option<u64>,
    ) -> Result<Self, AuthDeskError> {
        Self::with_metadata(
            id,
            issuer,
            account,
            secret,
            algorithm,
            digits,
            period,
            account_type,
            counter,
            false,
            None,
        )
    }

    pub fn with_metadata(
        id: String,
        issuer: String,
        account: String,
        secret: String,
        algorithm: Algorithm,
        digits: u32,
        period: u64,
        account_type: AccountType,
        counter: Option<u64>,
        favorite: bool,
        category: Option<String>,
    ) -> Result<Self, AuthDeskError> {
        if digits != 6 && digits != 8 {
            return Err(AuthDeskError::InvalidParameter(format!(
                "La longitud de dígitos debe ser 6 u 8, se recibió: {}",
                digits
            )));
        }
        if period == 0 {
            return Err(AuthDeskError::InvalidParameter(
                "El período debe ser mayor a 0 segundos".to_string(),
            ));
        }
        if secret.trim().is_empty() {
            return Err(AuthDeskError::InvalidParameter(
                "El secreto Base32 no puede estar vacío".to_string(),
            ));
        }

        Ok(Self {
            id,
            issuer,
            account,
            secret,
            algorithm,
            digits,
            period,
            account_type,
            counter,
            favorite,
            category: normalize_category(category.as_deref()),
        })
    }

    pub fn to_code_dto(&self, code: String, seconds_remaining: u64) -> AccountCodeDto {
        AccountCodeDto {
            id: self.id.clone(),
            issuer: self.issuer.clone(),
            account: self.account.clone(),
            code,
            seconds_remaining,
            period: self.period,
            digits: self.digits,
            algorithm: self.algorithm,
            favorite: self.favorite,
            category: self.category.clone(),
        }
    }

    pub fn to_summary_dto(&self) -> AccountSummaryDto {
        AccountSummaryDto {
            id: self.id.clone(),
            issuer: self.issuer.clone(),
            account: self.account.clone(),
            digits: self.digits,
            period: self.period,
            algorithm: self.algorithm,
            account_type: self.account_type,
            favorite: self.favorite,
            category: self.category.clone(),
        }
    }
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("account_type", &self.account_type)
            .field("counter", &self.counter)
            .field("favorite", &self.favorite)
            .field("category", &self.category)
            .finish()
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCodeDto {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub code: String,
    pub seconds_remaining: u64,
    pub period: u64,
    pub digits: u32,
    pub algorithm: Algorithm,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub category: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummaryDto {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub digits: u32,
    pub period: u64,
    pub algorithm: Algorithm,
    pub account_type: AccountType,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub category: Option<String>,
}

// [ENC-B64::cnB0|Z2Ft|cm9k]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatusDto {
    pub initialized: bool,
    pub locked: bool,
    pub account_count: usize,
    pub pin_available: bool,
    pub pin_enabled: bool,
    pub pin_attempts_remaining: Option<u32>,
    pub passwordless: bool,
}

// [ENC-B64::cnB0|Z2Ft|cm9k]
fn default_popup_mode() -> String {
    "popup".to_string()
}

fn default_popup_position() -> String {
    "top-right".to_string()
}

fn default_popup_size() -> String {
    "medium".to_string()
}

fn default_normal_width() -> u32 {
    640
}

fn default_normal_height() -> u32 {
    680
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowSettingsDto {
    #[serde(default = "default_popup_mode")]
    pub mode: String,
    #[serde(default = "default_popup_position")]
    pub popup_position: String,
    #[serde(default = "default_popup_size")]
    pub popup_size: String,
    #[serde(default = "default_normal_width")]
    pub normal_width: u32,
    #[serde(default = "default_normal_height")]
    pub normal_height: u32,
    #[serde(default = "default_true")]
    pub normal_decorations: bool,
    #[serde(default)]
    pub show_in_taskbar_in_popup: bool,
    #[serde(default = "default_true")]
    pub always_on_top: bool,
    #[serde(default)]
    pub auto_hide_on_blur: bool,
    #[serde(default = "default_true")]
    pub hide_on_copy: bool,
    #[serde(default = "default_true")]
    pub resizable: bool,
}

impl Default for WindowSettingsDto {
    fn default() -> Self {
        Self {
            mode: default_popup_mode(),
            popup_position: default_popup_position(),
            popup_size: default_popup_size(),
            normal_width: default_normal_width(),
            normal_height: default_normal_height(),
            normal_decorations: true,
            show_in_taskbar_in_popup: false,
            always_on_top: true,
            auto_hide_on_blur: false,
            hide_on_copy: true,
            resizable: true,
        }
    }
}

pub fn normalize_popup_size(size: &str) -> Result<&'static str, AuthDeskError> {
    match size.trim().to_ascii_lowercase().as_str() {
        "compact" => Ok("compact"),
        "medium" => Ok("medium"),
        "large" => Ok("large"),
        other => Err(AuthDeskError::InvalidParameter(format!(
            "Tamaño de popup no soportado: {}",
            other
        ))),
    }
}

pub fn popup_dimensions(preset: &str) -> (f64, f64) {
    match preset.trim().to_ascii_lowercase().as_str() {
        "compact" => (380.0, 500.0),
        "large" => (520.0, 660.0),
        _ => (440.0, 580.0),
    }
}

pub fn clamp_normal_size(width: u32, height: u32) -> (u32, u32) {
    (width.clamp(420, 1600), height.clamp(520, 1200))
}

pub fn normalize_window_mode(mode: &str) -> Result<&'static str, AuthDeskError> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "popup" | "floating" | "tray-popup" => Ok("popup"),
        "normal" | "taskbar" => Ok("normal"),
        other => Err(AuthDeskError::InvalidParameter(format!(
            "Modo de ventana no soportado: {}",
            other
        ))),
    }
}

pub fn normalize_popup_position(pos: &str) -> Result<&'static str, AuthDeskError> {
    match pos.trim().to_ascii_lowercase().as_str() {
        "top-right" => Ok("top-right"),
        "bottom-right" => Ok("bottom-right"),
        "center" => Ok("center"),
        other => Err(AuthDeskError::InvalidParameter(format!(
            "Posición de ventana no soportada: {}",
            other
        ))),
    }
}

pub fn normalize_theme(theme: &str) -> Result<&'static str, AuthDeskError> {
    match theme.trim().to_ascii_lowercase().as_str() {
        "dark" => Ok("dark"),
        "light" => Ok("light"),
        "coffee" => Ok("coffee"),
        other => Err(AuthDeskError::InvalidParameter(format!(
            "Tema no soportado: {}",
            other
        ))),
    }
}

pub fn normalize_lang(lang: &str) -> Result<&'static str, AuthDeskError> {
    match lang.trim().to_ascii_lowercase().as_str() {
        "es" => Ok("es"),
        "en" => Ok("en"),
        other => Err(AuthDeskError::InvalidParameter(format!(
            "Idioma no soportado: {}",
            other
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartupSettingsDto {
    pub autostart_enabled: bool,
    pub start_hidden: bool,
}

impl Default for StartupSettingsDto {
    fn default() -> Self {
        Self {
            autostart_enabled: false,
            start_hidden: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecuritySettingsDto {
    pub auto_lock_ms: u64,
    pub clipboard_clear_ms: u64,
    pub lock_on_screen_lock: bool,
}

impl Default for SecuritySettingsDto {
    fn default() -> Self {
        Self {
            auto_lock_ms: 300_000,
            clipboard_clear_ms: 30_000,
            lock_on_screen_lock: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppearanceSettingsDto {
    pub theme: String,
    pub lang: String,
    pub mask_codes: bool,
}

impl Default for AppearanceSettingsDto {
    fn default() -> Self {
        Self {
            theme: "dark".to_string(),
            lang: "es".to_string(),
            mask_codes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShortcutSettingsDto {
    pub enabled: bool,
}

impl Default for ShortcutSettingsDto {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppSettingsDto {
    pub window: WindowSettingsDto,
    pub startup: StartupSettingsDto,
    pub security: SecuritySettingsDto,
    pub appearance: AppearanceSettingsDto,
    pub shortcut: ShortcutSettingsDto,
}

impl AppSettingsDto {
    pub fn validate_and_normalize(&mut self) -> Result<(), AuthDeskError> {
        self.window.mode = normalize_window_mode(&self.window.mode)?.to_string();
        self.window.popup_position =
            normalize_popup_position(&self.window.popup_position)?.to_string();
        self.window.popup_size = normalize_popup_size(&self.window.popup_size)?.to_string();
        let (nw, nh) = clamp_normal_size(self.window.normal_width, self.window.normal_height);
        self.window.normal_width = nw;
        self.window.normal_height = nh;
        self.appearance.theme = normalize_theme(&self.appearance.theme)?.to_string();
        self.appearance.lang = normalize_lang(&self.appearance.lang)?.to_string();
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartStatusDto {
    pub enabled: bool,
    pub start_hidden: bool,
    pub is_flatpak: bool,
    pub backend: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutStatusDto {
    pub supported: bool,
    pub enabled: bool,
    pub is_wayland: bool,
    pub is_flatpak: bool,
    pub accelerator: String,
    pub toggle_command: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackupExportDto {
    pub filename: String,
    pub bytes: Vec<u8>,
    pub account_count: usize,
}

impl fmt::Debug for EncryptedBackupExportDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedBackupExportDto")
            .field("filename", &self.filename)
            .field("bytes_len", &self.bytes.len())
            .field("account_count", &self.account_count)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetVaultResultDto {
    pub backup_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackupSaveResultDto {
    pub saved: bool,
    pub path: Option<String>,
    pub filename: String,
    pub account_count: usize,
}


#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AddAccountDto {
    pub issuer: String,
    pub account: String,
    pub secret: String,
    pub algorithm: Option<Algorithm>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default)]
    pub category: Option<String>,
}

impl std::fmt::Debug for AddAccountDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddAccountDto")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("favorite", &self.favorite)
            .field("category", &self.category)
            .finish()
    }
}

impl Drop for AddAccountDto {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

// [ENC-B64::cnB0|Z2Ft|cm9k]
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct UpdateAccountDto {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub secret: Option<String>,
    pub algorithm: Option<Algorithm>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default)]
    pub category: Option<String>,
}

impl std::fmt::Debug for UpdateAccountDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateAccountDto")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("favorite", &self.favorite)
            .field("category", &self.category)
            .finish()
    }
}

impl Drop for UpdateAccountDto {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.secret {
            s.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPreviewItemDto {
    pub index: usize,
    pub issuer: String,
    pub account: String,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub is_duplicate: bool,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub category: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSkippedItemDto {
    pub source: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPreviewResultDto {
    pub items: Vec<ImportPreviewItemDto>,
    pub skipped: Vec<ImportSkippedItemDto>,
    pub total_found: usize,
    pub ready_count: usize,
    pub duplicate_count: usize,
    pub skipped_count: usize,
    #[serde(default)]
    pub detected_format: Option<String>,
    #[serde(default)]
    pub format_notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportConfirmResultDto {
    pub imported_count: usize,
    pub skipped_duplicates: usize,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct QrImageInputDto {
    pub name: String,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for QrImageInputDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrImageInputDto")
            .field("name", &self.name)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

impl Drop for QrImageInputDto {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ImportFileInputDto {
    pub name: String,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for ImportFileInputDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportFileInputDto")
            .field("name", &self.name)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

impl Drop for ImportFileInputDto {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportQrBatchDto {
    pub batch_index: usize,
    pub batch_size: usize,
    pub account_count: usize,
    pub svg: String,
}

impl fmt::Debug for ExportQrBatchDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportQrBatchDto")
            .field("batch_index", &self.batch_index)
            .field("batch_size", &self.batch_size)
            .field("account_count", &self.account_count)
            .field("svg", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ExportQrBatchDto {
    fn drop(&mut self) {
        self.svg.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportQrResultDto {
    pub batches: Vec<ExportQrBatchDto>,
    pub total_accounts: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_account_debug_redaction() {
        let secret = "JBSWY3DPEHPK3PXP";
        let account = Account::new(
            "acc-1".to_string(),
            "GitHub".to_string(),
            "user@github.com".to_string(),
            secret.to_string(),
            Algorithm::Sha1,
            6,
            30,
            AccountType::Totp,
            None,
        )
        .expect("Creación válida");

        let debug_str = format!("{:?}", account);
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains(secret));
    }

    #[test]
    fn test_account_validation_rejection() {
        assert!(Account::new(
            "1".into(), "Iss".into(), "Acc".into(), "SECRET".into(),
            Algorithm::Sha1, 5, 30, AccountType::Totp, None
        ).is_err());

        assert!(Account::new(
            "1".into(), "Iss".into(), "Acc".into(), "SECRET".into(),
            Algorithm::Sha1, 7, 30, AccountType::Totp, None
        ).is_err());

        assert!(Account::new(
            "1".into(), "Iss".into(), "Acc".into(), "SECRET".into(),
            Algorithm::Sha1, 6, 0, AccountType::Totp, None
        ).is_err());

        assert!(Account::new(
            "1".into(), "Iss".into(), "Acc".into(), "   ".into(),
            Algorithm::Sha1, 6, 30, AccountType::Totp, None
        ).is_err());
    }

    #[test]
    fn test_dto_has_no_secret_field() {
        let dto = AccountCodeDto {
            id: "id-123".to_string(),
            issuer: "Google".to_string(),
            account: "test@gmail.com".to_string(),
            code: "123456".to_string(),
            seconds_remaining: 28,
            period: 30,
            digits: 6,
            algorithm: Algorithm::Sha1,
            favorite: false,
            category: None,
        };

        let json = serde_json::to_string(&dto).expect("Debe serializar");
        assert!(!json.contains("secret"));
        assert!(!json.contains("password"));
        assert!(json.contains("\"code\":\"123456\""));
        assert!(json.contains("\"seconds_remaining\":28"));
    }

    #[test]
    fn test_algorithm_display_and_from_str() {
        assert_eq!(Algorithm::Sha1.to_string(), "SHA1");
        assert_eq!(Algorithm::Sha256.to_string(), "SHA256");
        assert_eq!(Algorithm::Sha512.to_string(), "SHA512");

        assert_eq!("sha1".parse::<Algorithm>().unwrap(), Algorithm::Sha1);
        assert_eq!("SHA256".parse::<Algorithm>().unwrap(), Algorithm::Sha256);
        assert_eq!("Sha512".parse::<Algorithm>().unwrap(), Algorithm::Sha512);
        assert!("MD5".parse::<Algorithm>().is_err());
    }

    #[test]
    fn test_update_dto_debug_redacted() {
        let dto = UpdateAccountDto {
            id: "acc-1".to_string(),
            issuer: "Google".to_string(),
            account: "user@gmail.com".to_string(),
            secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            algorithm: Some(Algorithm::Sha256),
            digits: Some(8),
            period: Some(60),
            favorite: Some(true),
            category: Some("Work".to_string()),
        };
        let debug_str = format!("{:?}", dto);
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn test_window_settings_default_and_mode_normalization() {
        let cfg = WindowSettingsDto::default();
        assert_eq!(cfg.mode, "popup");
        assert_eq!(cfg.popup_position, "top-right");
        assert_eq!(cfg.popup_size, "medium");
        assert_eq!(cfg.normal_width, 640);
        assert_eq!(cfg.normal_height, 680);
        assert!(cfg.normal_decorations);
        assert!(!cfg.show_in_taskbar_in_popup);
        assert!(cfg.hide_on_copy);
        assert!(cfg.resizable);

        assert_eq!(normalize_window_mode("popup").unwrap(), "popup");
        assert_eq!(normalize_window_mode("floating").unwrap(), "popup");
        assert_eq!(normalize_window_mode("tray-popup").unwrap(), "popup");
        assert_eq!(normalize_window_mode("normal").unwrap(), "normal");
        assert_eq!(normalize_window_mode("taskbar").unwrap(), "normal");
        assert_eq!(normalize_window_mode("  POPUP ").unwrap(), "popup");
        assert_eq!(normalize_window_mode(" TaskBar ").unwrap(), "normal");
        assert!(normalize_window_mode("").is_err());
        assert!(normalize_window_mode("unknown").is_err());

        assert_eq!(popup_dimensions("compact"), (380.0, 500.0));
        assert_eq!(popup_dimensions("medium"), (440.0, 580.0));
        assert_eq!(popup_dimensions("large"), (520.0, 660.0));
        assert_eq!(clamp_normal_size(100, 100), (420, 520));
        assert_eq!(clamp_normal_size(3000, 3000), (1600, 1200));
    }

    #[test]
    fn test_v02_settings_backwards_compatible_deserialization() {
        let legacy_json = r#"{
            "window": {
                "mode": "popup",
                "popup_position": "bottom-right",
                "always_on_top": false,
                "auto_hide_on_blur": true,
                "hide_on_copy": false,
                "resizable": false
            }
        }"#;
        let mut parsed: AppSettingsDto = serde_json::from_str(legacy_json).unwrap();
        parsed.validate_and_normalize().unwrap();
        assert_eq!(parsed.window.popup_size, "medium");
        assert_eq!(parsed.window.normal_width, 640);
        assert_eq!(parsed.window.normal_height, 680);
        assert!(parsed.window.normal_decorations);
        assert!(!parsed.window.show_in_taskbar_in_popup);
        assert_eq!(parsed.appearance.theme, "dark");
        assert_eq!(parsed.appearance.lang, "es");
    }

    #[test]
    fn test_normalize_category_truncates_and_trims() {
        assert_eq!(normalize_category(None), None);
        assert_eq!(normalize_category(Some("   ")), None);
        assert_eq!(normalize_category(Some("  Trabajo  ")), Some("Trabajo".to_string()));
        let long = "a".repeat(50);
        assert_eq!(normalize_category(Some(&long)).unwrap().len(), 32);
    }

    #[test]
    fn test_import_preview_dtos_have_no_secret_fields() {
        let preview = ImportPreviewResultDto {
            items: vec![ImportPreviewItemDto {
                index: 0,
                issuer: "GitHub".to_string(),
                account: "user@github.com".to_string(),
                algorithm: Algorithm::Sha1,
                digits: 6,
                period: 30,
                is_duplicate: false,
                favorite: false,
                category: Some("Dev".to_string()),
            }],
            skipped: vec![ImportSkippedItemDto {
                source: "Entrada #2".to_string(),
                reason: "HOTP no soportado".to_string(),
            }],
            total_found: 2,
            ready_count: 1,
            duplicate_count: 0,
            skipped_count: 1,
            detected_format: Some("aegis_json".to_string()),
            format_notice: None,
        };
        let json = serde_json::to_string(&preview).unwrap();
        assert!(!json.contains("secret"));
        assert!(json.contains("\"ready_count\":1"));
        assert!(json.contains("\"is_duplicate\":false"));
        assert!(json.contains("\"category\":\"Dev\""));
    }

    #[test]
    fn test_export_qr_batch_dto_debug_redacts_svg() {
        let batch = ExportQrBatchDto {
            batch_index: 0,
            batch_size: 1,
            account_count: 1,
            svg: "<svg>SENSITIVE_QR_CONTENT</svg>".to_string(),
        };
        let dbg = format!("{:?}", batch);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("SENSITIVE_QR_CONTENT"));
    }
}
