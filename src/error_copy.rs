use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::{Captures, Regex};
use weir_contract::{build_info, weir_text};

pub(crate) const COPIED_FEEDBACK_MS: u64 = 1600;

static URL_SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+"#).expect("url regex"));
static SID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bS-1-\d+(?:-\d+){2,}\b"#).expect("sid regex"));
static SECRET_ASSIGNMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(access_token|refresh_token|api_key|apikey|auth_token|token|password|passwd|secret|authorization)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;}\]]+)"#,
    )
    .expect("secret assignment regex")
});
static WINDOWS_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|[^A-Za-z0-9])([A-Za-z]:(?:\\+|/)(?:[^\\/\r\n"'<>|:*?()]+(?:\\+|/))*[^\\/\r\n"'<>|:*?()\s]*)"#,
    )
    .expect("windows path regex")
});
static UNC_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|[^A-Za-z0-9])(\\\\[A-Za-z0-9._-]+\\[^\r\n"'<>|:*?()\s]+(?:\\[^\r\n"'<>|:*?()\s]+)*)"#,
    )
    .expect("unc path regex")
});
static UNIX_HOME_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[^A-Za-z0-9])(/(?:home|Users)/[^\s"'<>]+)"#).expect("unix path regex")
});

fn replace_preserving_prefix(regex: &Regex, input: &str, replacement: &str) -> String {
    regex
        .replace_all(input, |captures: &Captures<'_>| {
            let whole = captures.get(0).map(|m| m.as_str()).unwrap_or("");
            let path = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            let prefix = &whole[..whole.len().saturating_sub(path.len())];
            format!("{prefix}{replacement}")
        })
        .into_owned()
}

pub(crate) fn redact_error_copy_text(input: &str) -> String {
    let base = weir_diagnostics::redact_text(input);
    let without_urls = URL_SCHEME_RE.replace_all(&base, "[redacted-url]");
    let without_sids = SID_RE.replace_all(&without_urls, "[sid-redacted]");
    let without_secrets =
        SECRET_ASSIGNMENT_RE.replace_all(&without_sids, |captures: &Captures<'_>| {
            let key = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            let separator = captures.get(2).map(|m| m.as_str()).unwrap_or("");
            format!("{key}{separator}[secret-redacted]")
        });
    let without_windows =
        replace_preserving_prefix(&WINDOWS_PATH_RE, &without_secrets, "[LOCAL_PATH]");
    let without_unc = replace_preserving_prefix(&UNC_PATH_RE, &without_windows, "[LOCAL_PATH]");
    replace_preserving_prefix(&UNIX_HOME_PATH_RE, &without_unc, "[LOCAL_PATH]")
}

pub(crate) fn copy_hint_label(copied: bool) -> &'static str {
    if copied {
        weir_text!("已复制", "Copied")
    } else {
        weir_text!("点击复制", "Click to copy")
    }
}

pub(crate) fn format_error_copy(
    title: &str,
    message: &str,
    detail: Option<&str>,
    code: &str,
) -> String {
    let title = redact_error_copy_text(title);
    let message = redact_error_copy_text(message);
    let code = redact_error_copy_text(code);
    let mut sections = vec![
        format!(
            "Weir {} ({})",
            build_info::DISPLAY_VERSION,
            build_info::COMMIT_LABEL
        ),
        format!("{}: {}", weir_text!("标题", "Title"), title.trim()),
        format!("{}: {}", weir_text!("错误", "Error"), message.trim()),
        format!("{}: {}", weir_text!("错误码", "Code"), code.trim()),
    ];
    if let Some(detail) = detail {
        let detail = redact_error_copy_text(detail);
        if !detail.trim().is_empty() && detail.trim() != message.trim() {
            sections.push(format!(
                "{}: {}",
                weir_text!("详情", "Detail"),
                detail.trim()
            ));
        }
    }
    sections.join("\n")
}

#[derive(Default)]
pub(crate) struct CopyFeedbackState {
    key: Option<&'static str>,
    generation: u64,
    copied_at: Option<Instant>,
}

impl CopyFeedbackState {
    pub(crate) fn mark(&mut self, key: &'static str, now: Instant) -> u64 {
        self.key = Some(key);
        self.generation = self.generation.wrapping_add(1);
        self.copied_at = Some(now);
        self.generation
    }

    pub(crate) fn is_copied(&self, key: &str, now: Instant) -> bool {
        self.key.is_some_and(|current| current == key)
            && self.copied_at.is_some_and(|at| {
                now.saturating_duration_since(at) < Duration::from_millis(COPIED_FEEDBACK_MS)
            })
    }

    pub(crate) fn clear_if(&mut self, key: &str, generation: u64) -> bool {
        if self.key.is_some_and(|current| current == key) && self.generation == generation {
            self.key = None;
            self.copied_at = None;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use weir_contract::{build_info, weir_text};

    #[test]
    fn formats_redacted_complete_copy_with_version_title_error_code_and_detail() {
        let raw_title = "TUN 启动失败";
        let fake_user_home = [
            "C:",
            "Users",
            "alice",
            "AppData",
            "Local",
            "Weir",
            "runtime",
            "config.yaml",
        ]
        .join("\\");
        let fake_program_path =
            ["C:", "Program Files", "Weir", "bin", "weir-tun-service.exe"].join("\\");
        let raw_message = format!(
            "无法打开 {fake_user_home}: failed for https://user:pass@sub.example.test/api?token=secret123 \
and ss://method:pass@host.test:443#node; sid S-1-5-21-1-2-3-500; \
password=topsecret refresh_token=refresh999"
        );
        let raw_detail = format!("{fake_program_path} (os error 2); api_key=apikey777");
        let text = format_error_copy(
            raw_title,
            &raw_message,
            Some(&raw_detail),
            "TUN_START_FAILED",
        );
        assert!(
            text.starts_with(&format!(
                "Weir {} ({})",
                build_info::DISPLAY_VERSION,
                build_info::COMMIT_LABEL
            )),
            "copy header must include version and commit label"
        );
        assert!(text.contains(raw_title), "copy must include the title");
        assert!(
            text.contains("TUN_START_FAILED"),
            "copy must include the error code"
        );
        assert!(
            text.contains(weir_text!("错误码", "Code")),
            "copy must include the localized code label"
        );
        for (idx, forbidden_fixture) in [
            "alice",
            "Program Files",
            "C:",
            "sub.example.test",
            "secret123",
            "ss://",
            "method:pass",
            "host.test",
            "S-1-5-21",
            "1-2-3-500",
            "topsecret",
            "refresh999",
            "apikey777",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !text.contains(forbidden_fixture),
                "forbidden sample #{idx} was not redacted"
            );
        }
        assert!(
            text.contains("[LOCAL_PATH]"),
            "local path placeholder missing"
        );
        assert!(text.contains("[redacted-url]"), "URL placeholder missing");
        assert!(text.contains("[sid-redacted]"), "SID placeholder missing");
        assert!(
            text.contains("[secret-redacted]"),
            "secret placeholder missing"
        );
    }

    #[test]
    fn long_error_copy_is_not_truncated() {
        let long = format!("start-{}-end", "x".repeat(600));
        let text = format_error_copy("错误", &long, None, "TUN_START_FAILED");
        assert!(text.contains("start-"), "{text}");
        assert!(text.contains("-end"), "{text}");
        assert!(text.len() >= 600);
    }

    #[test]
    fn copy_feedback_marks_only_current_notice_and_expires() {
        let now = Instant::now();
        let mut state = CopyFeedbackState::default();
        let generation = state.mark("tun", now);
        assert!(state.is_copied("tun", now + Duration::from_millis(50)));
        assert!(!state.is_copied("config", now + Duration::from_millis(50)));
        assert!(state.is_copied(
            "tun",
            now + Duration::from_millis(COPIED_FEEDBACK_MS.saturating_sub(1))
        ));
        assert!(!state.is_copied("tun", now + Duration::from_millis(COPIED_FEEDBACK_MS)));
        assert!(!state.clear_if("config", generation));
        assert!(state.clear_if("tun", generation));
        assert!(!state.is_copied("tun", now));
        assert!(!state.clear_if("tun", generation));
    }
}
