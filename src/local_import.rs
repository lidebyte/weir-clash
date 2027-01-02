//! Global Ctrl+V smart import strip and shared UI flow for subscription URLs,
//! node URIs, Base64 node lists and Clash YAML. Clipboard access happens only
//! on an explicit user key press inside this window; nothing polls.

use gpui_kit::component::{
    Icon, IconName, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
};
use gpui_kit::*;
use weir_contract::local_nodes::{self as parser, ImportInput};
use weir_contract::{register_redacted_url, weir_text};

use crate::app::{StatusCapsuleError, WeirApp};
use crate::bridge::{ActionCategory, BridgeCommand};
use crate::theme::palette;

#[derive(Clone)]
pub(crate) enum PendingImport {
    Remote {
        url: String,
        host: String,
    },
    Nodes {
        raw: String,
        count: usize,
        protocols: String,
    },
    Yaml {
        text: String,
        lines: usize,
    },
}

impl std::fmt::Debug for PendingImport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingImport")
            .field("summary", &self.summary())
            .field("detail", &self.detail())
            .finish()
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ImportSummaryLayout {
    pub flex_shrink_1: bool,
    pub min_w_0: bool,
    pub truncate: bool,
}

#[cfg(test)]
pub(crate) fn import_summary_layout() -> ImportSummaryLayout {
    ImportSummaryLayout {
        flex_shrink_1: true,
        min_w_0: true,
        truncate: true,
    }
}

impl PendingImport {
    pub(crate) fn summary(&self) -> String {
        match self {
            Self::Remote { host, .. } => {
                format!("{} · {host}", weir_text!("远程订阅", "Remote subscription"))
            }
            Self::Nodes { count, .. } => format!(
                weir_text!("本地自建 · {} 个节点", "Local nodes · {} node(s)"),
                count
            ),
            Self::Yaml { lines, .. } => {
                format!(
                    weir_text!("Clash YAML · {} 行", "Clash YAML · {} lines"),
                    lines
                )
            }
        }
    }

    pub(crate) fn detail(&self) -> String {
        match self {
            Self::Remote { .. } => weir_text!(
                "点击确认后拉取并校验订阅",
                "Fetched and validated after you confirm"
            )
            .to_string(),
            Self::Nodes { protocols, .. } => format!(
                weir_text!("纯本地解析 · {}", "Parsed locally · {}"),
                if protocols.is_empty() {
                    weir_text!("节点", "nodes")
                } else {
                    protocols.as_str()
                }
            ),
            Self::Yaml { .. } => weir_text!(
                "纯本地清洗并校验，不经过第三方转换",
                "Cleaned and validated locally; no third-party converter"
            )
            .to_string(),
        }
    }
}

/// Classifies one input and builds a strictly redacted preview. Node servers,
/// credentials and URI payloads never enter the preview strings.
pub(crate) fn pending_from_text(raw: &str) -> Result<PendingImport, String> {
    match parser::detect_import(raw).map_err(|err| err.message())? {
        ImportInput::RemoteUrl(url) => {
            let host = parser::redacted_remote_host(&url);
            if host.is_empty() {
                return Err(
                    weir_text!("订阅链接缺少主机名", "Subscription URL has no host").to_string(),
                );
            }
            Ok(PendingImport::Remote { url, host })
        }
        ImportInput::Nodes(nodes) => Ok(PendingImport::Nodes {
            raw: raw.trim_start_matches('\u{feff}').trim().to_string(),
            count: nodes.len(),
            protocols: parser::redacted_nodes_summary(&nodes),
        }),
        ImportInput::Yaml(text) => {
            let lines = text.lines().count().max(1);
            Ok(PendingImport::Yaml { text, lines })
        }
    }
}

pub(crate) fn is_import_shortcut(key: &str, modifiers: &Modifiers) -> bool {
    key.eq_ignore_ascii_case("v")
        && modifiers.control
        && !modifiers.alt
        && !modifiers.shift
        && !modifiers.platform
        && !modifiers.function
}

/// Focus and overlay guard for the global Ctrl+V import shortcut. Focused
/// text inputs keep their native paste behavior.
#[allow(clippy::too_many_arguments)]
pub(crate) fn import_shortcut_allowed(
    is_held: bool,
    key: &str,
    modifiers: &Modifiers,
    window_active: bool,
    has_dialog: bool,
    has_sheet: bool,
    focused_input: bool,
    console_open: bool,
) -> bool {
    !is_held
        && is_import_shortcut(key, modifiers)
        && window_active
        && !has_dialog
        && !has_sheet
        && !focused_input
        && !console_open
}

impl WeirApp {
    pub(crate) fn begin_import_from_clipboard(&mut self, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.pending_import = None;
            self.import_notice = Some(
                weir_text!(
                    "剪贴板为空，未发现可导入内容",
                    "Clipboard is empty; nothing to import"
                )
                .to_string(),
            );
            cx.notify();
            return;
        };
        match pending_from_text(&text) {
            Ok(pending) => {
                self.import_notice = None;
                self.pending_import = Some(pending);
            }
            Err(message) => {
                self.pending_import = None;
                self.import_notice = Some(message);
            }
        }
        cx.notify();
    }

    /// Used by the onboarding button and the subscription sheet input. The
    /// flow is the same as Ctrl+V, minus the extra confirmation strip.
    pub(crate) fn smart_import_from_text(&mut self, raw: &str, cx: &mut Context<Self>) {
        if raw.trim().is_empty() {
            self.tun_notice = None;
            self.tun_error = Some(StatusCapsuleError::new(
                ActionCategory::Subscription,
                "IMPORT_INVALID",
                weir_text!(
                    "请输入订阅链接、节点 URI 或 YAML",
                    "Enter a subscription URL, node URIs, or YAML"
                ),
            ));
            cx.notify();
            return;
        }
        match pending_from_text(raw) {
            Ok(pending) => {
                self.pending_import = Some(pending);
                self.import_notice = None;
                self.confirm_pending_import(cx);
            }
            Err(message) => {
                self.pending_import = None;
                self.tun_notice = None;
                self.tun_error = Some(StatusCapsuleError::new(
                    ActionCategory::Subscription,
                    "IMPORT_INVALID",
                    message,
                ));
                cx.notify();
            }
        }
    }

    pub(crate) fn confirm_pending_import(&mut self, cx: &mut Context<Self>) {
        let Some(pending) = self.pending_import.take() else {
            return;
        };
        self.import_notice = None;
        match pending {
            PendingImport::Remote { url, .. } => {
                register_redacted_url(&url);
                self.tun_error = None;
                self.tun_notice = Some(
                    weir_text!(
                        "正在拉取并校验订阅…",
                        "Fetching and validating subscription…"
                    )
                    .to_string(),
                );
                let request_seq = self.next_action_seq();
                self.bridge.send(BridgeCommand::SubscriptionAdd {
                    url,
                    name: None,
                    request_seq,
                });
                tracing::info!(target: "weir::import", kind = "remote", "subscription import requested");
            }
            PendingImport::Nodes { raw, count, .. } => {
                self.tun_error = None;
                self.tun_notice = Some(
                    weir_text!(
                        "正在校验并写入本地自建配置…",
                        "Validating and saving local nodes…"
                    )
                    .to_string(),
                );
                self.pending_profile_notice_seq = self
                    .supervisor
                    .as_ref()
                    .map(|supervisor| supervisor.config.seq);
                let request_seq = self.next_action_seq();
                self.bridge.send(BridgeCommand::LocalNodesImport {
                    text: raw,
                    request_seq,
                });
                tracing::info!(target: "weir::import", kind = "nodes", nodes = count, "local node import requested");
            }
            PendingImport::Yaml { text, lines } => {
                self.tun_error = None;
                self.tun_notice = Some(
                    weir_text!(
                        "正在清洗并校验本地配置…",
                        "Cleaning and validating local profile…"
                    )
                    .to_string(),
                );
                self.pending_profile_notice_seq = self
                    .supervisor
                    .as_ref()
                    .map(|supervisor| supervisor.config.seq);
                let request_seq = self.next_action_seq();
                self.bridge.send(BridgeCommand::SubscriptionImportYaml {
                    name: weir_text!("本地 YAML", "Local YAML").to_string(),
                    yaml: text,
                    request_seq,
                });
                tracing::info!(target: "weir::import", kind = "yaml", lines, "local YAML import requested");
            }
        }
        cx.notify();
    }

    pub(crate) fn dismiss_import_strip(&mut self, cx: &mut Context<Self>) {
        self.pending_import = None;
        self.import_notice = None;
        cx.notify();
    }

    pub(crate) fn on_global_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.console.is_some() {
            if window.is_window_active()
                && !window.has_active_dialog(cx)
                && self.handle_console_command_key(event, window, cx)
            {
                cx.stop_propagation();
            }
            return;
        }
        if !import_shortcut_allowed(
            event.is_held,
            &event.keystroke.key,
            &event.keystroke.modifiers,
            window.is_window_active(),
            window.has_active_dialog(cx),
            window.has_active_sheet(cx),
            window.has_focused_input(cx),
            self.console.is_some(),
        ) {
            return;
        }
        cx.stop_propagation();
        self.begin_import_from_clipboard(cx);
    }

    pub(crate) fn render_import_capsule(
        &self,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let p = palette(self.dark);
        let max_w = px(if compact { 700. } else { 860. });
        let close_button = |id: &'static str, weak: WeakEntity<Self>| {
            div()
                .id(id)
                .role(Role::Button)
                .aria_label(weir_text!("关闭导入提示", "Dismiss import notice"))
                .cursor_pointer()
                .flex_shrink_0()
                .size(px(24.))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(7.))
                .text_color(p.muted)
                .hover(move |style| style.bg(p.hover).text_color(p.fg))
                .on_click(move |_, _window, cx| {
                    let _ = weak.update(cx, |app, cx| app.dismiss_import_strip(cx));
                })
                .child(div().text_size(px(14.)).child(Icon::new(IconName::Close)))
                .into_any_element()
        };

        if let Some(pending) = &self.pending_import {
            let weak_confirm = cx.weak_entity();
            let weak_close = cx.weak_entity();
            let summary = pending.summary();
            let detail = pending.detail();
            return Some(
                h_flex()
                    .id("import-confirm-capsule")
                    .max_w(max_w)
                    .w_full()
                    .h(px(36.))
                    .px(px(14.))
                    .gap(px(9.))
                    .items_center()
                    .rounded_full()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(
                        gpui_kit::component::badge::Badge::new()
                            .dot()
                            .color(p.amber)
                            .child(div().size(px(5.5))),
                    )
                    .child(
                        div()
                            .id("import-confirm-summary")
                            .flex_shrink_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(summary),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.))
                            .text_color(p.muted)
                            .child(detail),
                    )
                    .child(
                        Button::new("import-confirm")
                            .small()
                            .primary()
                            .h(px(26.))
                            .px(px(10.))
                            .rounded(px(7.))
                            .label(weir_text!("确认导入", "Import"))
                            .on_click(move |_, _window, cx| {
                                let _ = weak_confirm
                                    .update(cx, |app, cx| app.confirm_pending_import(cx));
                            }),
                    )
                    .child(close_button("import-strip-close", weak_close))
                    .into_any_element(),
            );
        }

        if let Some(notice) = &self.import_notice {
            let weak_close = cx.weak_entity();
            let weak_copy = cx.weak_entity();
            let copied = self.capsule_copied("import");
            let copy_notice = notice.clone();
            let tooltip = crate::update_ui::capsule_tooltip_text(notice);
            return Some(
                h_flex()
                    .id("import-notice-capsule")
                    .max_w(max_w)
                    .w_full()
                    .min_h(px(crate::update_ui::BOTTOM_CAPSULE_MIN_HEIGHT))
                    .py(px(7.))
                    .px(px(14.))
                    .gap(px(9.))
                    .items_center()
                    .rounded_full()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(
                        gpui_kit::component::badge::Badge::new()
                            .dot()
                            .color(p.amber)
                            .child(div().size(px(5.5))),
                    )
                    .child(
                        h_flex()
                            .id("import-notice-message")
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .cursor_pointer()
                            .aria_label(tooltip.clone())
                            .tooltip(crate::widgets::tip(tooltip))
                            .on_click(move |_, _window, cx| {
                                let _ = weak_copy.update(cx, |app, cx| {
                                    app.copy_capsule_error(
                                        "import",
                                        weir_text!("导入提示", "Import notice"),
                                        &copy_notice,
                                        None,
                                        "IMPORT_REJECTED",
                                        cx,
                                    );
                                });
                            })
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .line_height(px(
                                        crate::update_ui::BOTTOM_CAPSULE_TEXT_LINE_HEIGHT,
                                    ))
                                    .max_h(px(crate::update_ui::BOTTOM_CAPSULE_TEXT_MAX_HEIGHT))
                                    .line_clamp(crate::update_ui::BOTTOM_CAPSULE_TEXT_MAX_LINES)
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(notice.clone()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(3.))
                                    .text_size(px(10.))
                                    .text_color(if copied { p.green } else { p.muted })
                                    .child(Icon::new(if copied {
                                        IconName::Check
                                    } else {
                                        IconName::Copy
                                    }))
                                    .child(crate::error_copy::copy_hint_label(copied)),
                            ),
                    )
                    .child(close_button("import-notice-close", weak_close))
                    .into_any_element(),
            );
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::{PendingImport, is_import_shortcut, pending_from_text};
    use gpui_kit::Modifiers;
    use weir_contract::weir_text;

    #[test]
    fn pending_preview_is_redacted_for_every_import_kind() {
        let remote = pending_from_text("https://sub.example.test/secret-path?token=topsecret#frag")
            .expect("remote preview");
        let summary = remote.summary();
        let detail = remote.detail();
        assert!(summary.contains("sub.example.test"));
        for secret in ["secret-path", "topsecret", "frag", "https://"] {
            assert!(
                !summary.contains(secret),
                "redacted summary must hide sensitive input"
            );
            assert!(
                !detail.contains(secret),
                "redacted detail must hide sensitive input"
            );
        }

        let node = pending_from_text(
            "trojan://very-secret@node.example.test:443#My%20Node\nvless://11111111-2222-3333-4444-555555555555@other.example.test:443#Second",
        )
        .expect("node preview");
        let summary = node.summary();
        let detail = node.detail();
        assert!(summary.contains("2"));
        assert!(detail.contains("trojan×1"));
        assert!(detail.contains("vless×1"));
        for secret in [
            "very-secret",
            "node.example.test",
            "other.example.test",
            "11111111-2222-3333-4444-555555555555",
        ] {
            assert!(
                !summary.contains(secret),
                "redacted summary must hide sensitive input"
            );
            assert!(
                !detail.contains(secret),
                "redacted detail must hide sensitive input"
            );
        }

        let yaml = pending_from_text(
            "proxies:\n  - { name: A, type: trojan, server: a.test, port: 443, password: p }\n",
        )
        .expect("yaml preview");
        assert!(!yaml.summary().contains("a.test"));
        assert!(!yaml.detail().contains("password"));

        let raw_secret = "trojan://leaked-password@example.test:443";
        let invalid = pending_from_text(&format!("{raw_secret}\nnot-a-node")).unwrap_err();
        assert!(!invalid.contains("leaked-password"));
        assert!(!invalid.contains("example.test:443"));
    }

    #[test]
    fn anchored_yaml_preview_is_classified_as_local_yaml() {
        let raw = "node_defaults: &base\n  type: trojan\n  server: a.example.test\n  port: 443\n  password: p\nproxies:\n  - <<: *base\n    name: Anchored\n";
        let pending = pending_from_text(raw).expect("anchored YAML recognized");
        assert!(matches!(pending, PendingImport::Yaml { .. }));
        assert!(!pending.summary().contains("a.example.test"));
        assert!(!pending.detail().contains("password"));
        let alias_section = "nodes: &nodes\n  - { name: A, type: trojan, server: a.example.test, port: 443, password: p }\nproxies: *nodes\n";
        assert!(matches!(
            pending_from_text(alias_section).expect("aliased section recognized"),
            PendingImport::Yaml { .. }
        ));
    }

    #[test]
    fn remote_preview_never_includes_url_userinfo_path_or_query() {
        let pending = pending_from_text("https://user:pass@sub.example.test/path?k=v")
            .expect("remote preview");
        match pending {
            PendingImport::Remote { host, .. } => assert_eq!(host, "sub.example.test"),
            _ => panic!("expected remote pending import"),
        }
    }

    #[test]
    fn ctrl_v_shortcut_requires_plain_control_and_no_other_modifier() {
        let ctrl = Modifiers {
            control: true,
            ..Modifiers::default()
        };
        assert!(is_import_shortcut("v", &ctrl));
        assert!(is_import_shortcut("V", &ctrl));
        assert!(!is_import_shortcut("c", &ctrl));
        assert!(!is_import_shortcut("v", &Modifiers::default()));
        let shifted = Modifiers {
            control: true,
            shift: true,
            ..Modifiers::default()
        };
        assert!(!is_import_shortcut("v", &shifted));
        let alt = Modifiers {
            control: true,
            alt: true,
            ..Modifiers::default()
        };
        assert!(!is_import_shortcut("v", &alt));
        let empty = pending_from_text("   ").unwrap_err();
        assert_eq!(
            empty,
            weir_text!(
                "剪贴板为空，未发现可导入内容",
                "Clipboard is empty; nothing to import"
            )
        );
    }

    #[test]
    fn provider_only_yaml_and_singbox_json_get_clear_classification() {
        let provider_only = r#"proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport]
rules:
  - MATCH,PROXY
"#;
        let pending = pending_from_text(provider_only).expect("provider-only YAML recognized");
        assert!(matches!(pending, PendingImport::Yaml { .. }));
        assert!(!pending.summary().contains("providers.example.test"));

        let singbox = r#"{"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"vless","tag":"proxy","server":"a.example.test","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}],"route":{"rules":[]}}"#;
        let err = pending_from_text(singbox).unwrap_err();
        assert!(err.contains("Sing-box"));
        assert!(!err.contains("a.example.test"));
        assert!(!err.contains("11111111-2222-3333-4444-555555555555"));
    }
}
