use super::*;

pub(super) fn override_file_format(override_path: &Path) -> (String, bool) {
    let file_name = override_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("override.json")
        .to_string();
    let is_yaml = override_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        .unwrap_or(false);
    (file_name, is_yaml)
}

pub(super) fn parse_override_named(
    raw: &str,
    is_yaml: bool,
    file: &str,
) -> Result<Value, ConfigIssueSnapshot> {
    if is_yaml {
        let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        serde_yaml::from_str::<Value>(raw).map_err(|err| {
            let (line, column) = err
                .location()
                .map(|loc| (loc.line() as u32, loc.column() as u32))
                .unwrap_or((1, 1));
            issue(
                file,
                line,
                column,
                format!("YAML syntax error: {}", first_line(&err.to_string())),
                err.to_string(),
            )
        })
    } else {
        serde_json::from_str::<Value>(raw).map_err(|err| {
            let summary = err
                .to_string()
                .split(" at line ")
                .next()
                .unwrap_or("invalid JSON")
                .to_string();
            issue(
                file,
                err.line() as u32,
                err.column() as u32,
                format!("JSON syntax error: {summary}"),
                err.to_string(),
            )
        })
    }
}

pub(super) fn map_preflight_issue(
    output: &str,
    composed: &str,
    raw: &str,
    file: &str,
    is_yaml: bool,
) -> ConfigIssueSnapshot {
    let summary = extract_preflight_summary(output);
    let detail = truncate(&collapse_whitespace(output), 900);
    let mut mapped: Option<(u32, u32)> = None;

    if let Some(temp_line) = parse_line_number(output)
        && let Some(line_text) = composed.lines().nth(temp_line.saturating_sub(1))
    {
        for fragment in quoted_fragments(line_text) {
            if fragment.len() >= 3
                && let Some(pos) = raw.find(&fragment)
            {
                mapped = Some(line_col_at(raw, pos));
                break;
            }
        }
    }
    if mapped.is_none()
        && let Some((line, column)) = parse_line_col_pair(output)
    {
        mapped = Some((line, column));
    }
    let (line, column) = mapped.unwrap_or_else(|| locate_key(raw, "rules", is_yaml));
    issue(file, line, column, format!("mihomo -t: {summary}"), detail)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn map_preflight_issue_with_profile(
    output: &str,
    composed: &str,
    override_raw: &str,
    override_file: &str,
    override_yaml: bool,
    profile_raw: &str,
    profile_file: &str,
    profile_yaml: bool,
) -> ConfigIssueSnapshot {
    let summary = extract_preflight_summary(output);
    let detail = truncate(&collapse_whitespace(output), 900);
    // When the error text points at the override document, keep attributing it
    // to the override; otherwise a profile-backed preflight belongs to the
    // profile (active `profile.yaml` or `subscription-candidate.yaml`), never
    // blindly to override.json.
    let fallback_file = if summary_mentions_raw(&summary, override_raw)
        && !summary_mentions_raw(&summary, profile_raw)
    {
        override_file.to_string()
    } else {
        profile_file.to_string()
    };
    let mut mapped: Option<(String, u32, u32)> = None;
    if let Some(temp_line) = parse_line_number(output)
        && let Some(line_text) = composed.lines().nth(temp_line.saturating_sub(1))
    {
        for fragment in quoted_fragments(line_text) {
            if fragment.len() < 3 {
                continue;
            }
            if let Some(pos) = override_raw.find(&fragment) {
                let (line, column) = line_col_at(override_raw, pos);
                mapped = Some((override_file.to_string(), line, column));
                break;
            }
            if let Some(pos) = profile_raw.find(&fragment) {
                let (line, column) = line_col_at(profile_raw, pos);
                mapped = Some((profile_file.to_string(), line, column));
                break;
            }
        }
    }
    if mapped.is_none()
        && let Some((line, column)) = parse_line_col_pair(output)
    {
        mapped = Some((fallback_file.clone(), line, column));
    }
    let (file, line, column) = mapped.unwrap_or_else(|| {
        let (line, column) = if fallback_file == override_file {
            locate_key(override_raw, "rules", override_yaml)
        } else {
            locate_key(profile_raw, "rules", profile_yaml)
        };
        (fallback_file, line, column)
    });
    issue(&file, line, column, format!("mihomo -t: {summary}"), detail)
}

pub(super) fn summary_mentions_raw(summary: &str, raw: &str) -> bool {
    summary
        .rsplit(|c: char| c.is_whitespace() || matches!(c, ':' | ',' | '`' | '"' | '\''))
        .find(|token| token.len() >= 3)
        .is_some_and(|token| raw.contains(token))
}

pub(super) fn extract_preflight_summary(output: &str) -> String {
    let candidate = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .find(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("error") || lower.contains("fatal") || lower.contains("invalid")
        })
        .or_else(|| output.lines().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or("configuration test failed");
    let mut text = candidate.to_string();
    if let Some(start) = text.find("msg=\"") {
        let rest = &text[start + 5..];
        if let Some(end) = rest.rfind('"') {
            text = rest[..end].to_string();
        }
    }
    truncate(&collapse_whitespace(&text), 200)
}

pub(super) fn parse_line_number(output: &str) -> Option<usize> {
    let lower = output.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("line ") {
        let start = cursor + rel + 5;
        let digits: String = lower[start..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(value) = digits.parse::<usize>()
            && value > 0
        {
            return Some(value);
        }
        cursor = start;
    }
    None
}

pub(super) fn parse_line_col_pair(output: &str) -> Option<(u32, u32)> {
    for token in output.split(|c: char| c.is_whitespace() || c == '(' || c == ')') {
        if let Some((line, col)) = token.split_once(':')
            && let (Ok(line), Ok(col)) = (line.parse::<u32>(), col.parse::<u32>())
            && line > 0
            && col > 0
        {
            return Some((line, col));
        }
    }
    None
}

pub(super) fn quoted_fragments(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut parts = line.split('"');
    let _ = parts.next();
    while let Some(fragment) = parts.next() {
        let _ = parts.next();
        if !fragment.is_empty() {
            out.push(fragment.to_string());
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out
}

pub(super) fn locate_key(raw: &str, key: &str, is_yaml: bool) -> (u32, u32) {
    if is_yaml {
        for (ix, line) in raw.lines().enumerate() {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix(key)
                && rest.trim_start().starts_with(':')
            {
                let indent = line.len() - trimmed.len();
                return ((ix + 1) as u32, (indent + 1) as u32);
            }
        }
    } else {
        let needle = format!("\"{key}\"");
        if let Some(pos) = raw.find(&needle) {
            return line_col_at(raw, pos);
        }
    }
    (1, 1)
}

pub(super) fn line_col_at(raw: &str, pos: usize) -> (u32, u32) {
    let prefix = &raw[..pos.min(raw.len())];
    let line = prefix.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let column = prefix
        .rsplit_once('\n')
        .map(|(_, tail)| tail.chars().count())
        .unwrap_or_else(|| prefix.chars().count()) as u32
        + 1;
    (line, column)
}

pub(super) fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or(text).trim().to_string()
}

pub(super) fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max).collect();
        out.push('…');
        out
    }
}
