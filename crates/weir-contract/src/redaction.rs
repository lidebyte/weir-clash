use std::sync::{Mutex, OnceLock};

pub const REDACTED_URL_CACHE_CAPACITY: usize = 256;

static REGISTERED_URLS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

const SENSITIVE_KEYS: &[&str] = &[
    "subscription-url",
    "subscription_url",
    "subscription",
    "authorization",
    "proxy-auth",
    "proxy_auth",
    "publickey",
    "public-key",
    "public_key",
    "privatekey",
    "private-key",
    "private_key",
    "password",
    "passwd",
    "psk",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "auth_token",
    "secret",
    "token",
    "uuid",
];

const URI_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "hysteria2://",
    "anytls://",
    "socks5://",
    "vmess://",
    "vless://",
    "trojan://",
    "ssr://",
    "tuic://",
    "hy2://",
    "ss://",
];

const UNIX_PATH_PREFIXES: &[&str] = &[
    "/home/",
    "/users/",
    "/root/",
    "/var/",
    "/tmp/",
    "/etc/",
    "/opt/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/mnt/",
    "/media/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/run/",
    "/srv/",
    "/private/",
    "/applications/",
    "/volumes/",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathStyle {
    Log,
    Copy,
}

/// Registers a subscription URL (or any temporary user-entered URL) so every
/// log, diagnostics bundle and feedback rendering replaces it with the
/// canonical `[redacted-url]` marker, including its token/query payload.
/// The registry is bounded and LRU-ordered: re-registering refreshes recency
/// and the least recently used entry is evicted at capacity.
pub fn register_redacted_url(url: &str) {
    let trimmed = url.trim();
    if trimmed.len() < 8 {
        return;
    }
    let registry = REGISTERED_URLS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut urls) = registry.lock() {
        if let Some(index) = urls.iter().position(|existing| existing == trimmed) {
            let existing = urls.remove(index);
            urls.push(existing);
            return;
        }
        if urls.len() >= REDACTED_URL_CACHE_CAPACITY {
            urls.remove(0);
        }
        urls.push(trimmed.to_string());
    }
}

pub fn registered_redacted_urls() -> Vec<String> {
    REGISTERED_URLS
        .get()
        .and_then(|registry| registry.lock().ok().map(|urls| urls.clone()))
        .unwrap_or_default()
}

/// Replaces registered URLs and any HTTP(S) or proxy-protocol URI span with
/// `[redacted-url]` before the credential and path scanners run.
pub fn redact_urls_pass(input: &str) -> String {
    let mut working = input.to_string();
    for url in registered_redacted_urls() {
        if !url.is_empty() {
            working = working.replace(&url, "[redacted-url]");
        }
    }
    let lower = working.to_ascii_lowercase();
    let bytes = working.as_bytes();
    let lower_bytes = lower.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        let matched = URI_SCHEMES.iter().find_map(|scheme| {
            let scheme_len = scheme.len();
            (boundary_ok
                && i + scheme_len <= len
                && lower_bytes
                    .get(i..i + scheme_len)
                    .is_some_and(|tail| tail == scheme.as_bytes()))
            .then_some(scheme_len)
        });
        if let Some(scheme_len) = matched {
            out.push_str("[redacted-url]");
            let mut j = i + scheme_len;
            while j < len && !is_url_end(bytes[j]) {
                j += 1;
            }
            i = j;
            continue;
        }
        let ch = working[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Redacts credentials, URLs, UUIDs, SIDs and local paths for logs,
/// diagnostics and console output.
pub fn redact_sensitive(input: &str) -> String {
    redact_with_style(input, PathStyle::Log)
}

/// Redacts the same sensitive surface for user-copied error details, using
/// `[LOCAL_PATH]` for every absolute local path.
pub fn redact_copy_text(input: &str) -> String {
    redact_with_style(input, PathStyle::Copy)
}

fn redact_with_style(input: &str, style: PathStyle) -> String {
    let urls = redact_urls_pass(input);
    let paths = redact_local_paths(&urls, style);
    redact_tokens(&paths)
}

fn redact_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        // UUID (8-4-4-4-12)
        if i + 36 <= len
            && let Some(candidate) = input.get(i..i + 36)
        {
            let end_ok = i + 36 == len || !is_word_byte(bytes[i + 36]);
            if boundary_ok && end_ok && is_uuid(candidate) {
                out.push_str("[uuid-redacted]");
                i += 36;
                continue;
            }
        }
        // Windows SID (S-1-<rid>-...)
        if boundary_ok && let Some(end) = sid_span_end(input, i) {
            out.push_str("[sid-redacted]");
            i = end;
            continue;
        }
        // Standalone bearer tokens ("Bearer <token>")
        if boundary_ok
            && i + 7 <= len
            && input
                .get(i..i + 7)
                .is_some_and(|chunk| chunk.eq_ignore_ascii_case("bearer "))
        {
            out.push_str("Bearer [secret-redacted]");
            let mut j = i + 7;
            while j < len {
                let b = bytes[j];
                if b.is_ascii_whitespace()
                    || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
                {
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        // key=value / key: value / JSON "key": "value"
        if boundary_ok && let Some((value_start, value_end)) = sensitive_value_span(&input[i..]) {
            let candidate = &input[i + value_start..i + value_end];
            let already_redacted = candidate.starts_with("[secret-redacted")
                || candidate.starts_with("[redacted-url")
                || candidate.starts_with("[uuid-redacted");
            if !already_redacted {
                out.push_str(&input[i..i + value_start]);
                out.push_str("[secret-redacted]");
                i += value_end;
                continue;
            }
        }
        // Long hex token (secrets, controller tokens)
        if bytes[i].is_ascii_hexdigit() {
            let mut j = i;
            while j < len && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            let end_ok = j == len || !is_word_byte(bytes[j]);
            if boundary_ok && end_ok && j - i >= 32 {
                out.push_str("[secret-redacted]");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn sid_span_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if start + 4 > len
        || !bytes[start].eq_ignore_ascii_case(&b'S')
        || bytes[start + 1] != b'-'
        || bytes[start + 2] != b'1'
        || bytes[start + 3] != b'-'
    {
        return None;
    }
    let mut j = start + 4;
    let digit_start = j;
    while j < len && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j == digit_start {
        return None;
    }
    let mut groups = 0usize;
    while j < len && bytes[j] == b'-' {
        let next = j + 1;
        let mut k = next;
        while k < len && bytes[k].is_ascii_digit() {
            k += 1;
        }
        if k == next {
            break;
        }
        groups += 1;
        j = k;
    }
    if groups == 0 || (j < len && is_word_byte(bytes[j])) {
        return None;
    }
    Some(j)
}

fn redact_local_paths(input: &str, style: PathStyle) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        // Windows drive path, including JSON-escaped double separators.
        if boundary_ok
            && i + 3 <= len
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && matches!(bytes[i + 2], b'\\' | b'/')
        {
            if let Some((prefix_end, user_end)) = windows_user_path_span(bytes, i) {
                if style == PathStyle::Copy {
                    let path_end = scan_path_end_smart(bytes, user_end);
                    out.push_str("[LOCAL_PATH]");
                    i = path_end;
                } else {
                    out.push_str(&input[i..prefix_end]);
                    out.push_str("[user]");
                    i = user_end;
                }
                continue;
            }
            let path_end = scan_windows_path_end(bytes, i);
            out.push_str("[LOCAL_PATH]");
            i = path_end;
            continue;
        }
        // Literal %USERPROFILE% reference.
        if boundary_ok
            && i + 13 <= len
            && input
                .get(i..i + 13)
                .is_some_and(|chunk| chunk.eq_ignore_ascii_case("%userprofile%"))
        {
            let end = scan_path_end_smart(bytes, i + 13);
            out.push_str("[LOCAL_PATH]");
            i = end;
            continue;
        }
        // UNC path: two or more leading backslashes, server, and a separator.
        if boundary_ok && bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\\') {
            let end = scan_unc_path_end(bytes, i);
            if let Some(end) = end {
                out.push_str("[LOCAL_PATH]");
                i = end;
                continue;
            }
        }
        // Common Unix absolute path prefixes.
        if boundary_ok && bytes[i] == b'/' && bytes.get(i + 1) != Some(&b'/') {
            let rest = &input[i..];
            let matched = UNIX_PATH_PREFIXES.iter().any(|prefix| {
                rest.len() >= prefix.len()
                    && rest
                        .get(..prefix.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            });
            if matched {
                let end = scan_unix_path_end(bytes, i);
                out.push_str("[LOCAL_PATH]");
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_path_hard_end(byte: u8) -> bool {
    byte.is_ascii_control()
        || matches!(
            byte,
            b'"' | b'\''
                | b'<'
                | b'>'
                | b'|'
                | b'*'
                | b'?'
                | b'('
                | b')'
                | b';'
                | b','
                | b'}'
                | b']'
                | b'{'
                | b'['
        )
}

fn token_is_path_continuation(bytes: &[u8], start: usize, end: usize) -> bool {
    if start >= end {
        return false;
    }
    let token = &bytes[start..end];
    let starts_new_path = token.len() >= 3
        && token[0].is_ascii_alphabetic()
        && token[1] == b':'
        && matches!(token[2], b'\\' | b'/');
    let starts_marker = matches!(token[0], b'/' | b'%');
    !starts_new_path && !starts_marker && token.iter().any(|&byte| matches!(byte, b'\\' | b'/'))
}

fn scan_path_end_smart(bytes: &[u8], start: usize) -> usize {
    let mut j = start;
    while j < bytes.len() && !is_path_hard_end(bytes[j]) {
        if bytes[j].is_ascii_whitespace() {
            let mut next = j;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            let mut token_end = next;
            while token_end < bytes.len()
                && !bytes[token_end].is_ascii_whitespace()
                && !is_path_hard_end(bytes[token_end])
            {
                token_end += 1;
            }
            if !token_is_path_continuation(bytes, next, token_end) {
                break;
            }
        }
        j += 1;
    }
    j
}

fn scan_windows_path_end(bytes: &[u8], start: usize) -> usize {
    scan_path_end_smart(bytes, start + 3)
}

fn separator_run(bytes: &[u8], mut j: usize) -> (usize, usize) {
    let start = j;
    while j < bytes.len() && matches!(bytes[j], b'\\' | b'/') {
        j += 1;
    }
    (j, j - start)
}

fn windows_user_path_span(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let (after_sep, run) = separator_run(bytes, start + 2);
    if run == 0 || after_sep + 5 > bytes.len() {
        return None;
    }
    if !bytes[after_sep..after_sep + 5].eq_ignore_ascii_case(b"users") {
        return None;
    }
    let (prefix_end, run) = separator_run(bytes, after_sep + 5);
    if run == 0 || prefix_end >= bytes.len() {
        return None;
    }
    if bytes[prefix_end..].starts_with(b"[user]") {
        return Some((prefix_end, prefix_end + 6));
    }
    let mut user_end = prefix_end;
    while user_end < bytes.len()
        && !matches!(bytes[user_end], b'\\' | b'/')
        && !is_path_hard_end(bytes[user_end])
    {
        user_end += 1;
    }
    if user_end == prefix_end {
        return None;
    }
    Some((prefix_end, user_end))
}

fn scan_unc_path_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start;
    while j < bytes.len() && bytes[j] == b'\\' {
        j += 1;
    }
    if j == start + 1 {
        return None;
    }
    let server_start = j;
    while j < bytes.len() && !is_path_hard_end(bytes[j]) && !bytes[j].is_ascii_whitespace() {
        if bytes[j] == b'\\' || bytes[j] == b'/' {
            break;
        }
        j += 1;
    }
    if j == server_start || j >= bytes.len() {
        return None;
    }
    let (after_sep, run) = separator_run(bytes, j);
    if run == 0 {
        return None;
    }
    let end = scan_path_end_smart(bytes, after_sep);
    Some(end)
}

fn scan_unix_path_end(bytes: &[u8], start: usize) -> usize {
    let mut j = start;
    while j < bytes.len() && !bytes[j].is_ascii_whitespace() && !is_path_hard_end(bytes[j]) {
        j += 1;
    }
    j
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_url_end(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'<' | b'>' | b'`'
        )
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (ix, b) in s.bytes().enumerate() {
        if matches!(ix, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn sensitive_value_span(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return None;
    }
    let (key_quote, key_start) = match bytes[0] {
        b'"' | b'\'' => (Some(bytes[0]), 1usize),
        _ => (None, 0usize),
    };
    let mut key_end = key_start;
    while key_end < len
        && (bytes[key_end].is_ascii_alphanumeric() || matches!(bytes[key_end], b'_' | b'-'))
    {
        key_end += 1;
    }
    if key_end == key_start {
        return None;
    }
    let key = &s[key_start..key_end];
    if !SENSITIVE_KEYS
        .iter()
        .any(|wanted| key.eq_ignore_ascii_case(wanted))
    {
        return None;
    }
    let mut j = key_end;
    if let Some(quote) = key_quote {
        if j >= len || bytes[j] != quote {
            return None;
        }
        j += 1;
    }
    while j < len && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= len || !matches!(bytes[j], b':' | b'=') {
        return None;
    }
    j += 1;
    while j < len && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    let quote = if j < len && matches!(bytes[j], b'"' | b'\'') {
        let q = bytes[j];
        j += 1;
        Some(q)
    } else {
        None
    };
    let value_start = j;
    while j < len {
        if let Some(q) = quote {
            if bytes[j] == q {
                break;
            }
        } else if bytes[j].is_ascii_whitespace()
            || matches!(bytes[j], b',' | b';' | b'"' | b'\'' | b'}' | b']' | b')')
        {
            break;
        }
        j += 1;
    }
    if j > value_start {
        if quote.is_none() && s[value_start..j].eq_ignore_ascii_case("bearer") {
            let mut k = j;
            while k < len && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            while k < len {
                let b = bytes[k];
                if b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'"' | b'\'') {
                    break;
                }
                k += 1;
            }
            if k > j {
                return Some((value_start, k));
            }
        }
        return Some((value_start, j));
    }
    None
}
