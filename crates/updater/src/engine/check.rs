use super::*;

pub(super) fn sibling_signature_url(feed_url: &str) -> String {
    match feed_url.split_once('?') {
        Some((base, query)) => format!("{base}.minisig?{query}"),
        None => format!("{feed_url}.minisig"),
    }
}

pub(super) const MAX_REDIRECT_AUTHORITY_BYTES: usize = 255;

/// Validates and normalizes a redirect authority (host plus optional numeric
/// port). Userinfo (`@`), backslashes, whitespace, control characters and
/// malformed hosts or ports are rejected so policy checks compare the exact
/// host that a client would connect to.
pub(super) fn parse_authority(authority: &str) -> Option<String> {
    if authority.is_empty()
        || authority.len() > MAX_REDIRECT_AUTHORITY_BYTES
        || authority.contains('@')
        || authority.contains('\\')
        || authority
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.chars().all(|ch| ch.is_ascii_digit()) {
                return None;
            }
            let port: u16 = port.parse().ok()?;
            if port == 0 {
                return None;
            }
            (host, Some(port))
        }
        None => (authority, None),
    };
    if host.is_empty()
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        })
    {
        return None;
    }
    let mut normalized = host.to_ascii_lowercase();
    if let Some(port) = port {
        normalized.push(':');
        normalized.push_str(&port.to_string());
    }
    Some(normalized)
}

pub(super) fn origin_parts(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = parse_authority(authority)?;
    Some((scheme.to_ascii_lowercase(), authority))
}

pub(super) const GITHUB_RELEASE_HOSTS: &[&str] = &["github.com", "www.github.com"];

pub(super) const GITHUB_ASSET_HOSTS: &[&str] = &[
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

pub(super) fn authority_host(authority: &str) -> &str {
    authority.split(':').next().unwrap_or(authority)
}

pub(super) fn trusted_github_asset_hop(current_authority: &str, next_authority: &str) -> bool {
    GITHUB_RELEASE_HOSTS.contains(&authority_host(current_authority))
        && GITHUB_ASSET_HOSTS.contains(&authority_host(next_authority))
}

pub(super) fn allow_local_http(url: &str) -> bool {
    if !cfg!(any(debug_assertions, test)) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("");
    host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost")
}

pub(super) fn resolve_trusted_redirect(current: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.is_empty()
        || location.contains('\\')
        || location
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("invalid redirect location".to_string());
    }
    let (current_scheme, current_authority) =
        origin_parts(current).ok_or_else(|| "invalid current URL".to_string())?;
    let local_http = allow_local_http(current);
    if current_scheme != "https" && !local_http {
        return Err("only https feed URLs are allowed".to_string());
    }
    let base_scheme = if local_http { "http" } else { "https" };
    let next = if location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with("http://") {
        if local_http && allow_local_http(location) {
            location.to_string()
        } else {
            return Err("refused https to http redirect".to_string());
        }
    } else if location.starts_with("//") {
        return Err("refused protocol-relative redirect".to_string());
    } else if location.starts_with('/') {
        format!("{base_scheme}://{current_authority}{location}")
    } else {
        return Err("refused relative redirect".to_string());
    };
    let (next_scheme, next_authority) =
        origin_parts(&next).ok_or_else(|| "invalid redirect URL".to_string())?;
    let allowed_scheme = if local_http {
        next_scheme == "http"
    } else {
        next_scheme == "https"
    };
    if !allowed_scheme {
        return Err("refused cross-origin or downgraded redirect".to_string());
    }
    if next_authority == current_authority
        || (!local_http && trusted_github_asset_hop(&current_authority, &next_authority))
    {
        Ok(next)
    } else {
        Err("refused cross-origin redirect".to_string())
    }
}

pub(super) fn is_timeout_detail(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("time out")
        || lower.contains("deadline exceeded")
        || lower.contains("10060")
        || lower.contains("wsaetimedout")
}

pub(super) fn classify_error_detail(detail: &str) -> CheckErrorKind {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("minisign")
        || lower.contains("signature")
        || lower.contains("sha256 mismatch")
    {
        CheckErrorKind::SignatureRejected
    } else if is_timeout_detail(detail) {
        CheckErrorKind::NetworkTimeout
    } else if lower.contains("http ")
        || lower.contains("redirect")
        || lower.contains("manifest")
        || lower.contains("language mismatch")
        || lower.contains("schema")
        || lower.contains("package payload")
    {
        CheckErrorKind::SourceRejected
    } else {
        CheckErrorKind::Other
    }
}
