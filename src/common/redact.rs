//! Output redaction, audit text sanitization, and UTF-8 safe string truncation.

fn redact_token(token: &str) -> Option<String> {
    let clean = token.trim_matches(['"', '\'', ';', ',']);
    let lower = clean.to_ascii_lowercase();
    if lower.contains("mvb-rk1-") || lower.contains("mvb-admin-rk1-") {
        return Some("[REDACTED-RECOVERY-KEY]".to_string());
    }
    // Redact embedded URL credentials (`https://user:pass@host`) and sensitive query params (`?token=...`)
    if lower.starts_with("http://") || lower.starts_with("https://") {
        if let Ok(mut parsed) = reqwest::Url::parse(clean) {
            let mut changed = false;
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("[REDACTED]");
                let _ = parsed.set_password(None);
                changed = true;
            }
            if let Some(q) = parsed.query() {
                let q_low = q.to_ascii_lowercase();
                if q_low.contains("token=")
                    || q_low.contains("access_token=")
                    || q_low.contains("secret=")
                    || q_low.contains("key=")
                    || q_low.contains("password=")
                    || q_low.contains("sig=")
                {
                    parsed.set_query(Some("[REDACTED]"));
                    changed = true;
                }
            }
            if changed {
                return Some(parsed.to_string());
            }
        }
    }
    // Redact compact JSON pairs like `{"password":"..."}` or `"access_token":"..."`
    if clean.contains("\":\"") {
        let mut scrubbed = clean.to_string();
        let mut changed = false;
        for key in [
            "password",
            "passwd",
            "passphrase",
            "secret",
            "token",
            "access_token",
            "api_key",
            "apikey",
            "private_key",
            "client_secret",
            "authorization",
            "recovery_code",
            "admin_recovery_code",
        ] {
            let pat = format!("\"{key}\":\"");
            let mut search_from = 0;
            while let Some(rel) = scrubbed[search_from..].to_ascii_lowercase().find(&pat) {
                let val_start = search_from + rel + pat.len();
                let mut idx = val_start;
                let sb = scrubbed.as_bytes();
                while idx < sb.len() {
                    if sb[idx] == b'\\' && idx + 1 < sb.len() {
                        idx += 2;
                        continue;
                    }
                    if sb[idx] == b'"' {
                        break;
                    }
                    idx += 1;
                }
                scrubbed.replace_range(val_start..idx, "[REDACTED]");
                search_from = val_start + "[REDACTED]".len();
                changed = true;
            }
        }
        if changed {
            return Some(scrubbed);
        }
    }
    if lower.starts_with("--password=") {
        return Some("--password=[REDACTED]".to_string());
    }
    if lower.starts_with("mysql_pwd=") {
        return Some("MYSQL_PWD=[REDACTED]".to_string());
    }
    if lower.starts_with("pgpassword=") {
        return Some("PGPASSWORD=[REDACTED]".to_string());
    }
    if clean.starts_with("-p=") && clean.len() > 3 {
        return Some("-p=[REDACTED]".to_string());
    }
    if clean.starts_with("-p")
        && clean.len() > 2
        && !clean.starts_with("-p=")
        && !matches!(clean, "-path" | "-print" | "-print0" | "-prune")
    {
        return Some("-p[REDACTED]".to_string());
    }
    if let Some((key, val)) = clean.split_once('=') {
        if !val.is_empty() {
            let key_low = key.to_ascii_lowercase();
            let last_seg = key_low
                .rsplit(['.', '_', '-', '/'])
                .next()
                .unwrap_or(&key_low);
            let is_secret_key = matches!(
                last_seg,
                "password" | "passwd" | "passphrase" | "secret" | "token" | "apikey" | "pwd"
            ) || key_low.ends_with("api_key")
                || key_low.ends_with("access_key")
                || key_low.ends_with("secret_key")
                || key_low.ends_with("private_key")
                || key_low.ends_with("client_secret");
            if is_secret_key {
                return Some(format!("{key}=[REDACTED]"));
            }
        }
    }
    None
}

fn redact_pem_private_keys(input: &str) -> String {
    if !input.contains("PRIVATE KEY-----") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut in_key = false;
    for line in input.split_inclusive('\n') {
        if !in_key && line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            in_key = true;
            out.push_str("[REDACTED PEM PRIVATE KEY]\n");
            if line.contains("-----END ") {
                in_key = false;
            }
            continue;
        }
        if in_key {
            if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                in_key = false;
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

fn is_space_separated_secret_flag(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "--password"
            | "--passwd"
            | "--passphrase"
            | "--token"
            | "--secret"
            | "--api-key"
            | "--apikey"
            | "--auth-token"
            | "--access-key"
            | "--secret-key"
    )
}

fn is_colon_secret_key(tok: &str) -> bool {
    let trimmed = tok.trim_end_matches(':').trim_matches(['"', '\'']);
    if !tok.ends_with(':') || trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    let last = low.rsplit(['.', '_', '-']).next().unwrap_or(&low);
    matches!(
        last,
        "password" | "passwd" | "passphrase" | "secret" | "token" | "apikey" | "authorization"
    ) || low.ends_with("api_key")
        || low.ends_with("access_key")
        || low.ends_with("secret_key")
        || low.ends_with("private_key")
        || low.ends_with("client_secret")
}

/// Redacts PEM private keys, Authorization headers, space-separated CLI secret flags,
/// YAML/JSON `password: ...` pairs, and inline database/service/JVM passwords & tokens
/// from captured stdout/stderr while preserving indentation.
pub fn redact_exec_output(raw: &str) -> String {
    let pem_scrubbed = redact_pem_private_keys(raw);
    let mut out = String::with_capacity(pem_scrubbed.len());
    let bytes = pem_scrubbed.as_bytes();
    let mut i = 0;
    let mut redact_next_token = false;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    redact_next_token = false;
                }
                i += 1;
            }
            out.push_str(&pem_scrubbed[start..i]);
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let token = &pem_scrubbed[start..i];
            if redact_next_token {
                // Keep auth scheme keyword (`Authorization: Bearer <secret>`) while redacting the actual credential.
                if token.eq_ignore_ascii_case("bearer") || token.eq_ignore_ascii_case("basic") {
                    out.push_str(token);
                } else {
                    out.push_str("[REDACTED]");
                    redact_next_token = false;
                }
            } else if is_space_separated_secret_flag(token)
                || token.eq_ignore_ascii_case("bearer")
                || is_colon_secret_key(token)
            {
                out.push_str(token);
                redact_next_token = true;
            } else if let Some(redacted) = redact_token(token) {
                out.push_str(&redacted);
            } else {
                out.push_str(token);
            }
        }
    }
    out
}

/// Redacts passwords, tokens, authorization headers, PEM blocks, and truncates audit text
/// so secrets/commands/DB rows never enter audit logs or notifications.
pub fn sanitize_audit_text(raw: &str, max_chars: usize) -> String {
    let mut cleaned = redact_exec_output(raw);
    let markers = [
        "authorization:",
        "bearer ",
        "token=",
        "secret=",
        "mvb-rk1-",
        "mvb-admin-rk1-",
        "begin openssh private key",
        "begin rsa private key",
        "begin ec private key",
        "begin private key",
    ];
    let lower = cleaned.to_ascii_lowercase();
    if let Some(idx) = markers.iter().filter_map(|m| lower.find(m)).min() {
        cleaned.truncate(idx);
        cleaned.push_str("[REDACTED]");
    }
    let single: String = cleaned.replace(['\r', '\n', '\t'], " ").trim().to_string();
    truncate_chars(&single, max_chars)
}

/// Truncates a string to at most `max_chars` Unicode scalar values, appending `…` when clipped.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}
