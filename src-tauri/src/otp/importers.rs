use std::collections::HashMap;

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::error::AuthDeskError;
use crate::models::{
    normalize_category, Account, AccountType, Algorithm, ImportFileInputDto,
    ImportSkippedItemDto, QrImageInputDto,
};
use crate::otp::base32::{decode_base32, normalize_base32};
use crate::otp::migration::{
    format_safe_label, parse_import_qr_images, parse_single_import_uri, split_issuer_and_account,
    ParsedImportBatch,
};

const MAX_IMPORT_FILES: usize = 32;
const MAX_IMPORT_FILE_BYTES: usize = 10 * 1024 * 1024;
const MICROSOFT_CSV_NOTICE: &str = "Este archivo CSV de Microsoft Authenticator solo contiene contraseñas guardadas (Microsoft no exporta códigos TOTP en CSV). Revisá la guía de migración abajo para transferir tus cuentas TOTP mediante QR o Entra ID.";

fn is_image_magic(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return true;
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return true;
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return true;
    }
    false
}

fn file_extension_lower(name: &str) -> String {
    name.rsplit('.')
        .next()
        .filter(|_| name.contains('.'))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

fn make_account_with_category(
    issuer: String,
    account: String,
    raw_secret: &str,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    category: Option<String>,
    source_label: &str,
) -> Result<Account, ImportSkippedItemDto> {
    let safe_label = format_safe_label(&issuer, &account);
    let item_source = if safe_label.is_empty() {
        source_label.to_string()
    } else {
        format!("{} ({})", source_label, safe_label)
    };

    if issuer.trim().is_empty() && account.trim().is_empty() {
        return Err(ImportSkippedItemDto {
            source: item_source,
            reason: "Falta el nombre o emisor de la cuenta".to_string(),
        });
    }

    let norm_secret = normalize_base32(raw_secret).map_err(|_| ImportSkippedItemDto {
        source: item_source.clone(),
        reason: "Secreto Base32 inválido".to_string(),
    })?;

    let mut decoded = decode_base32(&norm_secret).map_err(|_| ImportSkippedItemDto {
        source: item_source.clone(),
        reason: "Secreto Base32 inválido".to_string(),
    })?;
    let empty_secret = decoded.is_empty();
    decoded.zeroize();
    if empty_secret {
        return Err(ImportSkippedItemDto {
            source: item_source,
            reason: "Secreto Base32 vacío".to_string(),
        });
    }

    let id = format!("staged_{}_{}", std::process::id(), rand::random::<u64>());
    Account::with_metadata(
        id,
        issuer.trim().to_string(),
        account.trim().to_string(),
        norm_secret,
        algorithm,
        digits,
        period,
        AccountType::Totp,
        None,
        false,
        normalize_category(category.as_deref()),
    )
    .map_err(|e| ImportSkippedItemDto {
        source: item_source,
        reason: e.to_string(),
    })
}

fn parse_algorithm_opt(raw: Option<&str>, source_label: &str) -> Result<Algorithm, ImportSkippedItemDto> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(Algorithm::Sha1),
        Some(s) => s.parse::<Algorithm>().map_err(|_| ImportSkippedItemDto {
            source: source_label.to_string(),
            reason: format!("Algoritmo no soportado: {}", s.to_uppercase()),
        }),
    }
}

fn parse_digits_opt(val: Option<&Value>, source_label: &str) -> Result<u32, ImportSkippedItemDto> {
    let parsed = match val {
        None | Some(Value::Null) => 6,
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u32::try_from(v).ok()).unwrap_or(0),
        Some(Value::String(s)) if s.trim().is_empty() => 6,
        Some(Value::String(s)) => s.trim().parse::<u32>().unwrap_or(0),
        _ => 0,
    };
    if parsed == 6 || parsed == 8 {
        Ok(parsed)
    } else {
        Err(ImportSkippedItemDto {
            source: source_label.to_string(),
            reason: "Cantidad de dígitos no soportada (solo 6 u 8)".to_string(),
        })
    }
}

fn parse_period_opt(val: Option<&Value>, source_label: &str) -> Result<u64, ImportSkippedItemDto> {
    let parsed = match val {
        None | Some(Value::Null) => 30,
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) if s.trim().is_empty() => 30,
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    if parsed > 0 {
        Ok(parsed)
    } else {
        Err(ImportSkippedItemDto {
            source: source_label.to_string(),
            reason: "Período TOTP inválido (debe ser > 0)".to_string(),
        })
    }
}

fn value_as_non_empty_str(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        _ => None,
    }
}

fn parse_aegis_json(
    root: &Value,
    file_name: &str,
    accounts: &mut Vec<Account>,
    skipped: &mut Vec<ImportSkippedItemDto>,
) -> Option<String> {
    let db = root.get("db");
    if root.get("header").is_some() && matches!(db, Some(Value::String(_))) {
        skipped.push(ImportSkippedItemDto {
            source: file_name.to_string(),
            reason: "El respaldo de Aegis está cifrado; expórtalo como JSON sin cifrar desde Aegis".to_string(),
        });
        return Some("aegis_encrypted".to_string());
    }

    let entries = db
        .and_then(|d| d.get("entries"))
        .and_then(Value::as_array)
        .or_else(|| root.get("entries").and_then(Value::as_array))?;

    let mut groups_map: HashMap<String, String> = HashMap::new();
    if let Some(groups) = db
        .and_then(|d| d.get("groups"))
        .and_then(Value::as_array)
        .or_else(|| root.get("groups").and_then(Value::as_array))
    {
        for g in groups {
            let uuid = value_as_non_empty_str(g.get("uuid"))
                .or_else(|| value_as_non_empty_str(g.get("id")));
            let name = value_as_non_empty_str(g.get("name"));
            if let (Some(u), Some(n)) = (uuid, name) {
                groups_map.insert(u, n);
            }
        }
    }

    for (idx, entry) in entries.iter().enumerate() {
        let entry_type = value_as_non_empty_str(entry.get("type"))
            .unwrap_or_else(|| "totp".to_string())
            .to_ascii_lowercase();
        let entry_name = value_as_non_empty_str(entry.get("name")).unwrap_or_default();
        let entry_issuer = value_as_non_empty_str(entry.get("issuer")).unwrap_or_default();
        let label = format_safe_label(&entry_issuer, &entry_name);
        let src = if label.is_empty() {
            format!("{} (Aegis #{})", file_name, idx + 1)
        } else {
            format!("{} ({})", file_name, label)
        };

        if entry_type != "totp" {
            skipped.push(ImportSkippedItemDto {
                source: src,
                reason: format!("Tipo '{}' no soportado (solo TOTP)", entry_type.to_uppercase()),
            });
            continue;
        }

        let category = entry
            .get("groups")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .or_else(|| entry.get("group").and_then(Value::as_str))
            .map(|g| {
                groups_map
                    .get(g)
                    .cloned()
                    .unwrap_or_else(|| g.trim().to_string())
            });

        let info = entry.get("info").unwrap_or(entry);
        let secret = match info.get("secret").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => Zeroizing::new(s.to_string()),
            _ => {
                skipped.push(ImportSkippedItemDto {
                    source: src,
                    reason: "Falta el campo 'secret'".to_string(),
                });
                continue;
            }
        };

        let algo = match parse_algorithm_opt(info.get("algo").and_then(Value::as_str), &src) {
            Ok(a) => a,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };
        let digits = match parse_digits_opt(info.get("digits"), &src) {
            Ok(d) => d,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };
        let period = match parse_period_opt(info.get("period"), &src) {
            Ok(p) => p,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };

        let (issuer, account) = split_issuer_and_account(&entry_issuer, &entry_name);
        match make_account_with_category(
            issuer,
            account,
            secret.as_str(),
            algo,
            digits,
            period,
            category,
            file_name,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(s) => skipped.push(s),
        }
    }

    Some("aegis_json".to_string())
}

fn parse_twofas_json(
    root: &Value,
    file_name: &str,
    accounts: &mut Vec<Account>,
    skipped: &mut Vec<ImportSkippedItemDto>,
) -> Option<String> {
    let services = root.get("services").and_then(Value::as_array)?;

    let mut groups_map: HashMap<String, String> = HashMap::new();
    if let Some(groups) = root.get("groups").and_then(Value::as_array) {
        for g in groups {
            let id = value_as_non_empty_str(g.get("id"));
            let name = value_as_non_empty_str(g.get("name"));
            if let (Some(i), Some(n)) = (id, name) {
                groups_map.insert(i, n);
            }
        }
    }

    for (idx, svc) in services.iter().enumerate() {
        let otp = svc.get("otp");
        let svc_name = value_as_non_empty_str(svc.get("name")).unwrap_or_default();
        let otp_issuer = otp.and_then(|o| value_as_non_empty_str(o.get("issuer")));
        let otp_account = otp.and_then(|o| value_as_non_empty_str(o.get("account")));
        let otp_label = otp.and_then(|o| value_as_non_empty_str(o.get("label")));

        let raw_issuer = otp_issuer.unwrap_or_else(|| svc_name.clone());
        let raw_account = otp_account
            .or(otp_label)
            .unwrap_or_default();
        let (issuer, account) = split_issuer_and_account(&raw_issuer, &raw_account);
        let safe_label = format_safe_label(&issuer, &account);
        let src = if safe_label.is_empty() {
            format!("{} (2FAS #{})", file_name, idx + 1)
        } else {
            format!("{} ({})", file_name, safe_label)
        };

        if let Some(token_type) = otp.and_then(|o| value_as_non_empty_str(o.get("tokenType"))) {
            if !token_type.eq_ignore_ascii_case("totp") {
                skipped.push(ImportSkippedItemDto {
                    source: src,
                    reason: format!("Tipo '{}' no soportado (solo TOTP)", token_type),
                });
                continue;
            }
        }

        let secret = match svc.get("secret").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => Zeroizing::new(s.to_string()),
            _ => {
                skipped.push(ImportSkippedItemDto {
                    source: src,
                    reason: "Falta el campo 'secret'".to_string(),
                });
                continue;
            }
        };

        let category = value_as_non_empty_str(svc.get("groupId"))
            .and_then(|gid| groups_map.get(&gid).cloned());

        let algo = match parse_algorithm_opt(
            otp.and_then(|o| o.get("algorithm")).and_then(Value::as_str),
            &src,
        ) {
            Ok(a) => a,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };
        let digits = match parse_digits_opt(otp.and_then(|o| o.get("digits")), &src) {
            Ok(d) => d,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };
        let period = match parse_period_opt(otp.and_then(|o| o.get("period")), &src) {
            Ok(p) => p,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };

        match make_account_with_category(
            issuer,
            account,
            secret.as_str(),
            algo,
            digits,
            period,
            category,
            file_name,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(s) => skipped.push(s),
        }
    }

    Some("2fas_json".to_string())
}

fn parse_totp_or_uri_value(
    raw_totp: &str,
    fallback_issuer: &str,
    fallback_account: &str,
    category: Option<String>,
    source_label: &str,
    accounts: &mut Vec<Account>,
    skipped: &mut Vec<ImportSkippedItemDto>,
) {
    let trimmed = raw_totp.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://")
        || trimmed.to_ascii_lowercase().starts_with("otpauth-migration://")
    {
        let start_len = accounts.len();
        parse_single_import_uri(trimmed, source_label, accounts, skipped);
        for acc in accounts[start_len..].iter_mut() {
            if acc.issuer.trim().is_empty() && !fallback_issuer.trim().is_empty() {
                acc.issuer = fallback_issuer.trim().to_string();
            }
            if acc.account.trim().is_empty() && !fallback_account.trim().is_empty() {
                acc.account = fallback_account.trim().to_string();
            }
            if acc.category.is_none() {
                acc.category = normalize_category(category.as_deref());
            }
        }
    } else if trimmed.to_ascii_lowercase().starts_with("steam://") {
        skipped.push(ImportSkippedItemDto {
            source: source_label.to_string(),
            reason: "Tokens Steam Guard no son compatibles con TOTP estándar".to_string(),
        });
    } else {
        match make_account_with_category(
            fallback_issuer.to_string(),
            fallback_account.to_string(),
            trimmed,
            Algorithm::Sha1,
            6,
            30,
            category,
            source_label,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(s) => skipped.push(s),
        }
    }
}

fn parse_bitwarden_json(
    root: &Value,
    file_name: &str,
    accounts: &mut Vec<Account>,
    skipped: &mut Vec<ImportSkippedItemDto>,
) -> Option<String> {
    let items = root.get("items").and_then(Value::as_array)?;

    let mut folders_map: HashMap<String, String> = HashMap::new();
    if let Some(folders) = root.get("folders").and_then(Value::as_array) {
        for f in folders {
            let id = value_as_non_empty_str(f.get("id"));
            let name = value_as_non_empty_str(f.get("name"));
            if let (Some(i), Some(n)) = (id, name) {
                folders_map.insert(i, n);
            }
        }
    }

    for (idx, item) in items.iter().enumerate() {
        let login = match item.get("login") {
            Some(l) => l,
            None => continue,
        };
        let raw_totp = match login.get("totp").and_then(Value::as_str) {
            Some(t) if !t.trim().is_empty() => Zeroizing::new(t.to_string()),
            _ => continue,
        };

        let item_name = value_as_non_empty_str(item.get("name")).unwrap_or_default();
        let username = value_as_non_empty_str(login.get("username")).unwrap_or_default();
        let category = value_as_non_empty_str(item.get("folderId"))
            .and_then(|fid| folders_map.get(&fid).cloned());
        let label = format_safe_label(&item_name, &username);
        let src = if label.is_empty() {
            format!("{} (Bitwarden #{})", file_name, idx + 1)
        } else {
            format!("{} ({})", file_name, label)
        };

        parse_totp_or_uri_value(
            raw_totp.as_str(),
            &item_name,
            &username,
            category,
            &src,
            accounts,
            skipped,
        );
    }

    Some("bitwarden_json".to_string())
}

fn parse_generic_json_entries(
    entries: &[Value],
    file_name: &str,
    accounts: &mut Vec<Account>,
    skipped: &mut Vec<ImportSkippedItemDto>,
) -> String {
    for (idx, entry) in entries.iter().enumerate() {
        let issuer_raw = value_as_non_empty_str(entry.get("issuer"))
            .or_else(|| value_as_non_empty_str(entry.get("service")))
            .or_else(|| value_as_non_empty_str(entry.get("name")))
            .unwrap_or_default();
        let account_raw = value_as_non_empty_str(entry.get("account"))
            .or_else(|| value_as_non_empty_str(entry.get("username")))
            .or_else(|| value_as_non_empty_str(entry.get("user")))
            .or_else(|| value_as_non_empty_str(entry.get("email")))
            .or_else(|| value_as_non_empty_str(entry.get("label")))
            .unwrap_or_default();

        let (issuer, account) = split_issuer_and_account(&issuer_raw, &account_raw);
        let label = format_safe_label(&issuer, &account);
        let src = if label.is_empty() {
            format!("{} (#{})", file_name, idx + 1)
        } else {
            format!("{} ({})", file_name, label)
        };

        if let Some(t) = value_as_non_empty_str(entry.get("type"))
            .or_else(|| value_as_non_empty_str(entry.get("tokenType")))
        {
            if !t.eq_ignore_ascii_case("totp") {
                skipped.push(ImportSkippedItemDto {
                    source: src,
                    reason: format!("Tipo '{}' no soportado (solo TOTP)", t),
                });
                continue;
            }
        }

        let category = value_as_non_empty_str(entry.get("category"))
            .or_else(|| value_as_non_empty_str(entry.get("folder")))
            .or_else(|| value_as_non_empty_str(entry.get("group")))
            .or_else(|| {
                entry
                    .get("tags")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
            });

        if let Some(uri_val) = value_as_non_empty_str(entry.get("uri"))
            .or_else(|| value_as_non_empty_str(entry.get("otpauth")))
        {
            parse_totp_or_uri_value(
                &uri_val,
                &issuer,
                &account,
                category,
                &src,
                accounts,
                skipped,
            );
            continue;
        }

        let secret = match entry
            .get("secret")
            .or_else(|| entry.get("seed"))
            .and_then(Value::as_str)
        {
            Some(s) if !s.trim().is_empty() => Zeroizing::new(s.to_string()),
            _ => {
                skipped.push(ImportSkippedItemDto {
                    source: src,
                    reason: "Falta el campo 'secret'".to_string(),
                });
                continue;
            }
        };

        let algo = match parse_algorithm_opt(
            entry
                .get("algorithm")
                .or_else(|| entry.get("algo"))
                .and_then(Value::as_str),
            &src,
        ) {
            Ok(a) => a,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };
        let digits = match parse_digits_opt(entry.get("digits"), &src) {
            Ok(d) => d,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };
        let period = match parse_period_opt(entry.get("period"), &src) {
            Ok(p) => p,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };

        match make_account_with_category(
            issuer,
            account,
            secret.as_str(),
            algo,
            digits,
            period,
            category,
            file_name,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(s) => skipped.push(s),
        }
    }

    "generic_json".to_string()
}

pub fn parse_csv_records(input: &str) -> Vec<Vec<String>> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if matches!(chars.peek(), Some('"')) {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if matches!(chars.peek(), Some('\n')) {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut field));
                    if !current_row.iter().all(|f| f.trim().is_empty()) {
                        records.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut field));
                    if !current_row.iter().all(|f| f.trim().is_empty()) {
                        records.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }

    if !field.is_empty() || !current_row.is_empty() {
        current_row.push(field);
        if !current_row.iter().all(|f| f.trim().is_empty()) {
            records.push(current_row);
        }
    }

    records
}

fn find_csv_col(headers: &[String], candidates: &[&str]) -> Option<usize> {
    for cand in candidates {
        if let Some(idx) = headers.iter().position(|h| h == cand) {
            return Some(idx);
        }
    }
    None
}

fn parse_csv_text(
    text: &str,
    file_name: &str,
    accounts: &mut Vec<Account>,
    skipped: &mut Vec<ImportSkippedItemDto>,
) -> (Option<String>, Option<String>) {
    let records = parse_csv_records(text);
    if records.is_empty() {
        skipped.push(ImportSkippedItemDto {
            source: file_name.to_string(),
            reason: "Archivo CSV vacío".to_string(),
        });
        return (Some("csv".to_string()), None);
    }

    let headers: Vec<String> = records[0]
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
        .collect();

    let has_password = headers.iter().any(|h| h == "password" || h == "passwords");
    let has_ms_identity = headers
        .iter()
        .any(|h| h == "username" || h == "url" || h == "title");
    let totp_col = find_csv_col(
        &headers,
        &[
            "login_totp",
            "totp",
            "otpauth",
            "uri",
            "secret",
            "otp",
            "token",
            "seed",
        ],
    );

    if has_password && has_ms_identity && totp_col.is_none() {
        return (
            Some("microsoft_csv_no_totp".to_string()),
            Some(MICROSOFT_CSV_NOTICE.to_string()),
        );
    }

    let secret_idx = match totp_col {
        Some(idx) => idx,
        None => {
            skipped.push(ImportSkippedItemDto {
                source: file_name.to_string(),
                reason: "El CSV no contiene una columna de secreto TOTP/URI (secret, totp, login_totp, otpauth)".to_string(),
            });
            return (Some("csv".to_string()), None);
        }
    };

    let issuer_idx = find_csv_col(&headers, &["issuer", "service", "name", "title", "url"]);
    let account_idx = find_csv_col(
        &headers,
        &["login_username", "username", "account", "email", "user", "label"],
    );
    let type_idx = find_csv_col(&headers, &["type", "tokentype", "otp_type"]);
    let algo_idx = find_csv_col(&headers, &["algorithm", "algo"]);
    let digits_idx = find_csv_col(&headers, &["digits"]);
    let period_idx = find_csv_col(&headers, &["period"]);
    let cat_idx = find_csv_col(&headers, &["category", "folder", "group", "tags"]);
    let is_bitwarden = headers.iter().any(|h| h == "login_totp");

    for (row_num, row) in records.iter().enumerate().skip(1) {
        let raw_secret = Zeroizing::new(
            row.get(secret_idx)
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
        );
        if raw_secret.is_empty() {
            continue;
        }

        let issuer = issuer_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let account = account_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let category = cat_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let label = format_safe_label(&issuer, &account);
        let src = if label.is_empty() {
            format!("{} (fila #{})", file_name, row_num + 1)
        } else {
            format!("{} ({})", file_name, label)
        };

        if let Some(t_val) = type_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if !t_val.eq_ignore_ascii_case("totp") && !t_val.eq_ignore_ascii_case("login") {
                skipped.push(ImportSkippedItemDto {
                    source: src,
                    reason: format!("Tipo '{}' no soportado (solo TOTP)", t_val.to_uppercase()),
                });
                continue;
            }
        }

        let lower = raw_secret.to_ascii_lowercase();
        if lower.starts_with("otpauth://")
            || lower.starts_with("otpauth-migration://")
            || lower.starts_with("steam://")
        {
            parse_totp_or_uri_value(
                raw_secret.as_str(),
                &issuer,
                &account,
                category,
                &src,
                accounts,
                skipped,
            );
            continue;
        }

        let algo = match parse_algorithm_opt(
            algo_idx.and_then(|i| row.get(i)).map(String::as_str),
            &src,
        ) {
            Ok(a) => a,
            Err(s) => {
                skipped.push(s);
                continue;
            }
        };
        let digits = match digits_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            None => 6,
            Some("6") => 6,
            Some("8") => 8,
            Some(_) => {
                skipped.push(ImportSkippedItemDto {
                    source: src,
                    reason: "Cantidad de dígitos no soportada (solo 6 u 8)".to_string(),
                });
                continue;
            }
        };
        let period = match period_idx
            .and_then(|i| row.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            None => 30,
            Some(p) => match p.parse::<u64>() {
                Ok(v) if v > 0 => v,
                _ => {
                    skipped.push(ImportSkippedItemDto {
                        source: src,
                        reason: "Período TOTP inválido (debe ser > 0)".to_string(),
                    });
                    continue;
                }
            },
        };

        match make_account_with_category(
            issuer,
            account,
            raw_secret.as_str(),
            algo,
            digits,
            period,
            category,
            file_name,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(s) => skipped.push(s),
        }
    }

    let fmt = if is_bitwarden {
        "bitwarden_csv".to_string()
    } else {
        "generic_csv".to_string()
    };
    (Some(fmt), None)
}

fn parse_text_uris(
    text: &str,
    file_name: &str,
    accounts: &mut Vec<Account>,
    skipped: &mut Vec<ImportSkippedItemDto>,
) -> String {
    let mut parsed_any = false;
    let mut is_ente = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if trimmed
                .trim_start_matches('#')
                .trim()
                .to_ascii_lowercase()
                .starts_with("ente")
            {
                is_ente = true;
            }
            continue;
        }
        parsed_any = true;
        let src = format!("{} (línea #{})", file_name, idx + 1);
        parse_single_import_uri(trimmed, &src, accounts, skipped);
    }
    if !parsed_any {
        skipped.push(ImportSkippedItemDto {
            source: file_name.to_string(),
            reason: "El archivo de texto no contiene URIs otpauth://".to_string(),
        });
    }
    if is_ente {
        "ente_txt".to_string()
    } else {
        "otpauth_uris".to_string()
    }
}

pub fn parse_import_files(files: &[ImportFileInputDto]) -> Result<ParsedImportBatch, AuthDeskError> {
    if files.is_empty() {
        return Err(AuthDeskError::InvalidParameter(
            "Debe seleccionar o pegar al menos un archivo".to_string(),
        ));
    }
    if files.len() > MAX_IMPORT_FILES {
        return Err(AuthDeskError::InvalidParameter(format!(
            "Máximo {} archivos por importación",
            MAX_IMPORT_FILES
        )));
    }

    let mut accounts: Vec<Account> = Vec::new();
    let mut skipped: Vec<ImportSkippedItemDto> = Vec::new();
    let mut image_inputs: Vec<QrImageInputDto> = Vec::new();
    let mut detected_format: Option<String> = None;
    let mut format_notice: Option<String> = None;

    for (idx, file) in files.iter().enumerate() {
        let safe_name = if file.name.trim().is_empty() {
            format!("Archivo #{}", idx + 1)
        } else {
            file.name.trim().to_string()
        };

        if file.bytes.is_empty() {
            skipped.push(ImportSkippedItemDto {
                source: safe_name,
                reason: "Archivo vacío".to_string(),
            });
            continue;
        }
        if file.bytes.len() > MAX_IMPORT_FILE_BYTES {
            skipped.push(ImportSkippedItemDto {
                source: safe_name,
                reason: "El archivo excede el tamaño máximo permitido (10 MiB)".to_string(),
            });
            continue;
        }

        let ext = file_extension_lower(&safe_name);
        if is_image_magic(&file.bytes)
            || matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp")
        {
            image_inputs.push(QrImageInputDto {
                name: safe_name,
                bytes: file.bytes.clone(),
            });
            continue;
        }

        let text = match std::str::from_utf8(&file.bytes) {
            Ok(s) => Zeroizing::new(s.trim_start_matches('\u{feff}').to_string()),
            Err(_) => {
                skipped.push(ImportSkippedItemDto {
                    source: safe_name,
                    reason: "Formato de archivo no soportado o codificación UTF-8 inválida".to_string(),
                });
                continue;
            }
        };

        let trimmed = text.trim();
        let looks_json = ext == "json"
            || ext == "2fas"
            || trimmed.starts_with('{')
            || trimmed.starts_with('[');

        if looks_json {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(root) => {
                    if let Some(fmt) = parse_aegis_json(&root, &safe_name, &mut accounts, &mut skipped) {
                        detected_format.get_or_insert(fmt);
                    } else if let Some(fmt) =
                        parse_twofas_json(&root, &safe_name, &mut accounts, &mut skipped)
                    {
                        detected_format.get_or_insert(fmt);
                    } else if let Some(fmt) =
                        parse_bitwarden_json(&root, &safe_name, &mut accounts, &mut skipped)
                    {
                        detected_format.get_or_insert(fmt);
                    } else if let Some(arr) = root.as_array() {
                        let fmt = parse_generic_json_entries(
                            arr,
                            &safe_name,
                            &mut accounts,
                            &mut skipped,
                        );
                        detected_format.get_or_insert(fmt);
                    } else if let Some(arr) = root
                        .get("tokens")
                        .or_else(|| root.get("accounts"))
                        .and_then(Value::as_array)
                    {
                        let fmt = parse_generic_json_entries(
                            arr,
                            &safe_name,
                            &mut accounts,
                            &mut skipped,
                        );
                        detected_format.get_or_insert(fmt);
                    } else {
                        skipped.push(ImportSkippedItemDto {
                            source: safe_name,
                            reason: "Estructura JSON no reconocida para cuentas TOTP".to_string(),
                        });
                    }
                    continue;
                }
                Err(_) if ext == "json" || ext == "2fas" => {
                    skipped.push(ImportSkippedItemDto {
                        source: safe_name,
                        reason: "JSON inválido o corrupto".to_string(),
                    });
                    continue;
                }
                Err(_) => {}
            }
        }

        if ext == "csv" {
            let (fmt, notice) = parse_csv_text(text.as_str(), &safe_name, &mut accounts, &mut skipped);
            if let Some(f) = fmt {
                if f == "microsoft_csv_no_totp" || detected_format.is_none() {
                    detected_format = Some(f);
                }
            }
            if notice.is_some() {
                format_notice = notice;
            }
            continue;
        }

        let looks_uri_text = trimmed
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .any(|l| {
                let low = l.to_ascii_lowercase();
                low.starts_with("otpauth://") || low.starts_with("otpauth-migration://")
            });

        if looks_uri_text {
            let fmt = parse_text_uris(text.as_str(), &safe_name, &mut accounts, &mut skipped);
            detected_format.get_or_insert(fmt);
        } else if trimmed.contains(',') {
            let (fmt, notice) = parse_csv_text(text.as_str(), &safe_name, &mut accounts, &mut skipped);
            if let Some(f) = fmt {
                if f == "microsoft_csv_no_totp" || detected_format.is_none() {
                    detected_format = Some(f);
                }
            }
            if notice.is_some() {
                format_notice = notice;
            }
        } else {
            let fmt = parse_text_uris(text.as_str(), &safe_name, &mut accounts, &mut skipped);
            detected_format.get_or_insert(fmt);
        }
    }

    if !image_inputs.is_empty() {
        let img_batch = parse_import_qr_images(&image_inputs)?;
        accounts.extend(img_batch.accounts);
        skipped.extend(img_batch.skipped);
        detected_format.get_or_insert_with(|| "qr_image".to_string());
    }

    Ok(ParsedImportBatch {
        accounts,
        skipped,
        detected_format,
        format_notice,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, ImageFormat, Luma};
    use qrcode::{EcLevel, QrCode};
    use std::io::Cursor;

    fn make_file(name: &str, content: &str) -> ImportFileInputDto {
        ImportFileInputDto {
            name: name.to_string(),
            bytes: content.as_bytes().to_vec(),
        }
    }

    #[test]
    fn test_import_aegis_json_with_groups_and_skips_hotp() {
        let json = r#"{
            "version": 1,
            "db": {
                "version": 3,
                "groups": [
                    { "uuid": "g1", "name": "Trabajo" }
                ],
                "entries": [
                    {
                        "type": "totp",
                        "name": "dev@corp.com",
                        "issuer": "GitHub",
                        "group": "g1",
                        "info": {
                            "secret": "JBSWY3DPEHPK3PXP",
                            "algo": "SHA256",
                            "digits": 8,
                            "period": 60
                        }
                    },
                    {
                        "type": "hotp",
                        "name": "legacy@corp.com",
                        "issuer": "Legacy",
                        "info": {
                            "secret": "JBSWY3DPEHPK3PXP",
                            "algo": "SHA1",
                            "digits": 6,
                            "counter": 1
                        }
                    }
                ]
            }
        }"#;
        let batch = parse_import_files(&[make_file("aegis-export.json", json)]).unwrap();
        assert_eq!(batch.detected_format.as_deref(), Some("aegis_json"));
        assert_eq!(batch.accounts.len(), 1);
        assert_eq!(batch.skipped.len(), 1);
        assert_eq!(batch.accounts[0].issuer, "GitHub");
        assert_eq!(batch.accounts[0].account, "dev@corp.com");
        assert_eq!(batch.accounts[0].algorithm, Algorithm::Sha256);
        assert_eq!(batch.accounts[0].digits, 8);
        assert_eq!(batch.accounts[0].period, 60);
        assert_eq!(batch.accounts[0].category.as_deref(), Some("Trabajo"));
    }

    #[test]
    fn test_import_2fas_with_groups() {
        let json = r#"{
            "schemaVersion": 4,
            "groups": [{ "id": "grp-fin", "name": "Finanzas" }],
            "services": [
                {
                    "name": "Wise",
                    "secret": "GEZDGNBVGY3TQOJQ",
                    "groupId": "grp-fin",
                    "otp": {
                        "account": "user@bank.com",
                        "issuer": "Wise",
                        "digits": 6,
                        "period": 30,
                        "algorithm": "SHA1",
                        "tokenType": "TOTP"
                    }
                }
            ]
        }"#;
        let batch = parse_import_files(&[make_file("backup.2fas", json)]).unwrap();
        assert_eq!(batch.detected_format.as_deref(), Some("2fas_json"));
        assert_eq!(batch.accounts.len(), 1);
        assert_eq!(batch.accounts[0].issuer, "Wise");
        assert_eq!(batch.accounts[0].category.as_deref(), Some("Finanzas"));
    }

    #[test]
    fn test_import_bitwarden_json_and_csv() {
        let bw_json = r#"{
            "folders": [{ "id": "f1", "name": "Dev" }],
            "items": [
                {
                    "name": "Cloudflare",
                    "folderId": "f1",
                    "login": {
                        "username": "ops@cf.com",
                        "totp": "otpauth://totp/Cloudflare:ops@cf.com?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare"
                    }
                },
                {
                    "name": "PasswordOnlySite",
                    "login": { "username": "no2fa" }
                }
            ]
        }"#;
        let batch_json = parse_import_files(&[make_file("bitwarden.json", bw_json)]).unwrap();
        assert_eq!(batch_json.detected_format.as_deref(), Some("bitwarden_json"));
        assert_eq!(batch_json.accounts.len(), 1);
        assert_eq!(batch_json.skipped.len(), 0);
        assert_eq!(batch_json.accounts[0].category.as_deref(), Some("Dev"));

        let bw_csv = "\u{feff}folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Personal,0,login,\"Proton, Inc\",,,,https://proton.me,alice@proton.me,secretpass,GEZDGNBVGY3TQOJQ\n\
Work,0,login,NoTotpSite,,,,https://x.com,bob,pw,\n";
        let batch_csv = parse_import_files(&[make_file("bw.csv", bw_csv)]).unwrap();
        assert_eq!(batch_csv.detected_format.as_deref(), Some("bitwarden_csv"));
        assert_eq!(batch_csv.accounts.len(), 1);
        assert_eq!(batch_csv.accounts[0].issuer, "Proton, Inc");
        assert_eq!(batch_csv.accounts[0].account, "alice@proton.me");
        assert_eq!(batch_csv.accounts[0].category.as_deref(), Some("Personal"));
    }

    #[test]
    fn test_import_microsoft_csv_returns_clear_notice() {
        let ms_csv = "url,username,password\nhttps://github.com,user@gh.com,MyPass123\n";
        let batch = parse_import_files(&[make_file("ms-passwords.csv", ms_csv)]).unwrap();
        assert_eq!(batch.detected_format.as_deref(), Some("microsoft_csv_no_totp"));
        assert!(batch.format_notice.is_some());
        assert_eq!(batch.accounts.len(), 0);
        assert_eq!(batch.skipped.len(), 0);
    }

    #[test]
    fn test_import_ente_txt_and_png_qr_bytes() {
        let ente_txt = "# Ente Auth export\n\
otpauth://totp/GitLab:dev@gl.com?secret=JBSWY3DPEHPK3PXP&issuer=GitLab\n\
otpauth://totp/AWS:root@aws.com?secret=GEZDGNBVGY3TQOJQ&issuer=AWS\n";
        let batch_txt = parse_import_files(&[make_file("ente-auth.txt", ente_txt)]).unwrap();
        assert_eq!(batch_txt.detected_format.as_deref(), Some("ente_txt"));
        assert_eq!(batch_txt.accounts.len(), 2);

        let qr = QrCode::with_error_correction_level(
            b"otpauth://totp/PasteTest:user@paste.dev?secret=JBSWY3DPEHPK3PXP&issuer=PasteTest",
            EcLevel::M,
        )
        .unwrap();
        let img = qr.render::<Luma<u8>>().min_dimensions(256, 256).quiet_zone(true).build();
        let mut png_bytes = Vec::new();
        DynamicImage::ImageLuma8(img)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();

        let pasted_file = ImportFileInputDto {
            name: "pasted-qr.png".to_string(),
            bytes: png_bytes,
        };
        let batch_qr = parse_import_files(&[pasted_file]).unwrap();
        assert_eq!(batch_qr.accounts.len(), 1);
        assert_eq!(batch_qr.accounts[0].issuer, "PasteTest");
    }

    #[test]
    fn test_csv_hotp_rejected_digits_u32_overflow_and_ente_false_positive() {
        let csv_with_hotp = "type,issuer,account,secret\n\
HOTP,Legacy,user@legacy.io,JBSWY3DPEHPK3PXP\n\
TOTP,Modern,user@modern.io,GEZDGNBVGY3TQOJQ\n";
        let csv_batch = parse_import_files(&[make_file("mixed.csv", csv_with_hotp)]).unwrap();
        assert_eq!(csv_batch.accounts.len(), 1);
        assert_eq!(csv_batch.accounts[0].issuer, "Modern");
        assert_eq!(csv_batch.skipped.len(), 1);
        assert!(csv_batch.skipped[0].reason.contains("HOTP"));

        let overflow_json = r#"[{
            "issuer": "OverflowTest",
            "account": "u@x.io",
            "secret": "JBSWY3DPEHPK3PXP",
            "digits": 4294967302
        }]"#;
        let overflow_batch = parse_import_files(&[make_file("overflow.json", overflow_json)]).unwrap();
        assert_eq!(overflow_batch.accounts.len(), 0);
        assert_eq!(overflow_batch.skipped.len(), 1);

        let plain_txt = "otpauth://totp/Entertainment:u@ent.io?secret=JBSWY3DPEHPK3PXP&issuer=Entertainment\n";
        let txt_batch = parse_import_files(&[make_file("plain.txt", plain_txt)]).unwrap();
        assert_eq!(txt_batch.detected_format.as_deref(), Some("otpauth_uris"));
        assert_eq!(txt_batch.accounts.len(), 1);

        let csv_in_txt = "issuer,account,secret\nGitHub,u@gh.com,JBSWY3DPEHPK3PXP\n";
        let csv_txt_batch = parse_import_files(&[make_file("accounts.txt", csv_in_txt)]).unwrap();
        assert_eq!(csv_txt_batch.detected_format.as_deref(), Some("generic_csv"));
        assert_eq!(csv_txt_batch.accounts.len(), 1);
    }
}
