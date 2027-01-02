use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BottomOverlayMetrics {
    pub nav_height: f32,
    pub capsule_bottom: f32,
    pub capsule_height: f32,
    pub capsule_flow_height: f32,
    pub card_base_bottom: f32,
    pub card_capsule_clearance: f32,
    pub card_raised_bottom: f32,
}

pub(crate) fn bottom_nav_height(compact: bool) -> f32 {
    if compact { 54. } else { 62. }
}

pub(crate) fn bottom_overlay_metrics(compact: bool) -> BottomOverlayMetrics {
    let nav_height = bottom_nav_height(compact);
    let card_base_bottom = if compact {
        CARD_BOTTOM_COMPACT
    } else {
        CARD_BOTTOM
    };
    BottomOverlayMetrics {
        nav_height,
        capsule_bottom: nav_height + 4.,
        capsule_height: BOTTOM_CAPSULE_HEIGHT,
        capsule_flow_height: BOTTOM_CAPSULE_FLOW_HEIGHT,
        card_base_bottom,
        card_capsule_clearance: UPDATE_CARD_CAPSULE_CLEARANCE,
        card_raised_bottom: card_base_bottom + UPDATE_CARD_CAPSULE_CLEARANCE,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BottomCapsuleOverlayPlacement {
    pub absolute: bool,
    pub bottom: f32,
    pub height: f32,
    pub flow_height: f32,
    pub mouse_passthrough_outside_content: bool,
}

pub(crate) fn bottom_capsule_overlay_placement(compact: bool) -> BottomCapsuleOverlayPlacement {
    let metrics = bottom_overlay_metrics(compact);
    BottomCapsuleOverlayPlacement {
        absolute: true,
        bottom: metrics.capsule_bottom,
        height: metrics.capsule_height,
        flow_height: metrics.capsule_flow_height,
        mouse_passthrough_outside_content: true,
    }
}

pub(crate) fn bottom_capsule_safe_padding(capsule_visible: bool) -> f32 {
    if capsule_visible {
        BOTTOM_CAPSULE_HEIGHT + 12.
    } else {
        0.
    }
}

pub(crate) fn tun_service_upgrade_action_visible(
    snapshot_upgrade_required: bool,
    message: Option<&str>,
) -> bool {
    snapshot_upgrade_required
        || message.is_some_and(|text| text.contains(weir_text!("更新服务", "Update service")))
}

pub(crate) fn capsule_tooltip_text(raw: &str) -> String {
    weir_diagnostics::redact_text(raw).trim().to_string()
}

pub(crate) fn compact_update_entry_should_show(
    card: &UpdateCardState,
    hidden: bool,
    overview_page: bool,
    compact: bool,
    viewport_height: f32,
) -> bool {
    !hidden
        && !matches!(card, UpdateCardState::Hidden)
        && overview_page
        && !update_card_should_float(card, false, false, true, compact, viewport_height)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct UpdateCardOverlayPlacement {
    pub absolute: bool,
    pub right: f32,
    pub bottom: f32,
    pub flow_height: f32,
}

pub(crate) fn update_card_overlay_placement(
    compact: bool,
    capsule_present: bool,
) -> UpdateCardOverlayPlacement {
    let metrics = bottom_overlay_metrics(compact);
    UpdateCardOverlayPlacement {
        absolute: true,
        right: if compact {
            CARD_RIGHT_COMPACT
        } else {
            CARD_RIGHT
        },
        bottom: if capsule_present {
            metrics.card_raised_bottom
        } else {
            metrics.card_base_bottom
        },
        flow_height: UPDATE_CARD_FLOW_HEIGHT,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct OverviewUpdateCardPlacement {
    pub top: f32,
    pub right: f32,
    pub width: f32,
}

pub(crate) fn overview_update_card_placement(viewport_width: f32) -> OverviewUpdateCardPlacement {
    let viewport_width = if viewport_width.is_finite() && viewport_width > 0. {
        viewport_width
    } else {
        crate::page_layout::PAGE_MAX_WIDTH
    };
    let ring_right = viewport_width * 0.5 + crate::overview::OVERVIEW_RING_MAX_DIAMETER * 0.5;
    let available_width = viewport_width - CARD_RIGHT - (ring_right + OVERVIEW_CARD_RING_GAP);
    OverviewUpdateCardPlacement {
        top: TITLEBAR_H + OVERVIEW_CARD_TOP_OFFSET,
        right: CARD_RIGHT,
        width: available_width.clamp(OVERVIEW_CARD_MIN_WIDTH, CARD_WIDTH),
    }
}

pub(crate) fn update_card_reserve_height(card: &UpdateCardState) -> f32 {
    match card {
        UpdateCardState::Hidden => 0.,
        UpdateCardState::Downloading { .. } | UpdateCardState::Failed { .. } => {
            UPDATE_CARD_RESERVE_DOWNLOADING
        }
        _ => UPDATE_CARD_RESERVE,
    }
}

/// The update card is an absolute root-viewport overlay. Bottom capsules only
/// raise the overlay offset; they never trigger reserved flow height.
pub(crate) fn update_card_should_float(
    card: &UpdateCardState,
    hidden: bool,
    _capsule_present: bool,
    overview_page: bool,
    compact: bool,
    viewport_height: f32,
) -> bool {
    if hidden || matches!(card, UpdateCardState::Hidden) {
        return false;
    }
    if overview_page {
        if compact {
            return false;
        }
        let extra = update_card_reserve_height(card) - UPDATE_CARD_RESERVE;
        if viewport_height < UPDATE_CARD_OVERVIEW_MIN_HEIGHT + extra {
            return false;
        }
    }
    true
}

fn update_card_animation_key(card: &UpdateCardState) -> usize {
    match card {
        UpdateCardState::Hidden => 0,
        UpdateCardState::WhatsNew { .. } => 1,
        UpdateCardState::Available { .. } => 2,
        UpdateCardState::Downloading { .. } => 3,
        UpdateCardState::Ready { .. } => 4,
        UpdateCardState::Failed { .. } => 5,
    }
}

pub(super) fn update_card_button(id: &'static str, label: String, _p: Palette) -> Button {
    Button::new(id)
        .small()
        .h(px(28.))
        .px(px(10.))
        .rounded(px(8.))
        .label(label)
}

pub(super) fn icon_block(icon: IconName, p: Palette, size: f32, radius: f32) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .size(px(size))
        .rounded(px(radius))
        .border_1()
        .border_color(p.border)
        .bg(p.surface)
        .flex()
        .items_center()
        .justify_center()
        .text_color(p.fg)
        .child(Icon::new(icon).size(px((size * 0.44).max(14.))))
}

pub(super) fn loader_icon_block(
    loader: Entity<DotMatrixEntity>,
    p: Palette,
    size: f32,
    radius: f32,
) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .size(px(size))
        .rounded(px(radius))
        .border_1()
        .border_color(p.border)
        .bg(p.surface)
        .flex()
        .items_center()
        .justify_center()
        .child(loader)
}

pub(super) fn version_badge(version: &str, p: Palette, background: Hsla) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .h(px(22.))
        .px(px(8.))
        .rounded_full()
        .border_1()
        .border_color(p.border)
        .bg(background)
        .flex()
        .items_center()
        .font_family(MONO_FAMILY)
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(p.fg)
        .child(format!("v{version}"))
}

pub(super) fn close_icon_button(
    id: &'static str,
    label: &'static str,
    p: Palette,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .cursor_pointer()
        .flex_shrink_0()
        .size(px(28.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(8.))
        .text_color(p.muted)
        .hover(move |style| style.bg(p.hover).text_color(p.fg))
        .on_click(on_click)
        .child(div().text_size(px(15.)).child(Icon::new(IconName::Close)))
}

impl WeirApp {
    pub(crate) fn floating_update_card_allowed(
        &self,
        compact: bool,
        capsule_present: bool,
        overview_page: bool,
        viewport_height: f32,
    ) -> bool {
        update_card_should_float(
            &self.update_ui.card,
            self.update_ui.hidden,
            capsule_present,
            overview_page,
            compact,
            viewport_height,
        )
    }

    pub(crate) fn render_compact_update_entry(
        &self,
        compact: bool,
        overview_page: bool,
        viewport_height: f32,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !compact_update_entry_should_show(
            &self.update_ui.card,
            self.update_ui.hidden,
            overview_page,
            compact,
            viewport_height,
        ) {
            return None;
        }
        let p = palette(self.dark);
        let weak = cx.weak_entity();
        let (icon, text, action) = match &self.update_ui.card {
            UpdateCardState::Hidden => return None,
            UpdateCardState::WhatsNew { version, .. } => (
                IconName::Star,
                format!(
                    weir_text!("新功能 · 已更新到 {}", "What's new · running {}"),
                    version
                ),
                Some((
                    "compact-update-whats-new",
                    weir_text!("查看更新", "View update"),
                    CompactUpdateAction::WhatsNew,
                )),
            ),
            UpdateCardState::Available { version, .. } => (
                IconName::Bell,
                crate::update::update_available_status(version, false),
                Some((
                    "compact-update-available",
                    weir_text!("查看更新", "View update"),
                    CompactUpdateAction::Notes,
                )),
            ),
            UpdateCardState::Downloading {
                version,
                downloaded,
                total,
                verifying,
            } => (
                IconName::Loader,
                download_status_line(version, *downloaded, *total, *verifying),
                None,
            ),
            UpdateCardState::Failed { version, .. } => (
                IconName::TriangleAlert,
                format!(
                    weir_text!("下载失败 · v{}", "Download failed · v{}"),
                    version
                ),
                Some((
                    "compact-update-retry",
                    weir_text!("重试下载", "Retry download"),
                    CompactUpdateAction::Retry,
                )),
            ),
            UpdateCardState::Ready { version, .. } => (
                IconName::Check,
                crate::update::update_ready_status(version, false),
                Some((
                    "compact-update-ready",
                    weir_text!("查看更新", "View update"),
                    CompactUpdateAction::Notes,
                )),
            ),
        };
        let action_button = action.map(|(id, label, kind)| {
            let weak_button = weak.clone();
            update_card_button(id, label.to_string(), p)
                .outline()
                .on_click(move |_, window, cx| {
                    let weak_button = weak_button.clone();
                    match kind {
                        CompactUpdateAction::Retry => {
                            let _ = weak_button.update(cx, |app, cx| {
                                app.start_update_download(cx);
                            });
                        }
                        CompactUpdateAction::Notes | CompactUpdateAction::WhatsNew => {
                            let opened = weak_button.update(cx, |app, cx| {
                                let home = crate::config::runtime_home();
                                let opened = if kind == CompactUpdateAction::WhatsNew {
                                    app.update_ui.open_whats_new_modal(&home)
                                } else {
                                    app.update_ui.open_notes_modal(&home)
                                };
                                if opened {
                                    cx.notify();
                                }
                                opened
                            });
                            if opened.unwrap_or(false) {
                                let _ = weak_button.update(cx, |app, cx| {
                                    app.open_update_notes_dialog(window, cx);
                                });
                            }
                        }
                    }
                })
                .into_any_element()
        });
        Some(
            h_flex()
                .id("compact-update-entry")
                .w_full()
                .flex_shrink_0()
                .items_center()
                .gap(px(8.))
                .px(px(if compact { 16. } else { 24. }))
                .py(px(6.))
                .border_b_1()
                .border_color(p.border)
                .bg(p.surface)
                .child(icon_block(icon, p, 26., 8.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(text),
                )
                .when_some(action_button, |this, button| this.child(button))
                .into_any_element(),
        )
    }

    pub(crate) fn render_update_card(
        &self,
        compact: bool,
        capsule_present: bool,
        overview_page: bool,
        viewport_width: f32,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.update_ui.card_is_visible() {
            return None;
        }
        let p = palette(self.dark);
        let weak = cx.weak_entity();
        let (width, right, top, bottom) = if overview_page {
            let placement = overview_update_card_placement(viewport_width);
            (placement.width, placement.right, Some(placement.top), None)
        } else {
            let placement = update_card_overlay_placement(compact, capsule_present);
            (
                if compact {
                    CARD_WIDTH_COMPACT
                } else {
                    CARD_WIDTH
                },
                placement.right,
                None,
                Some(placement.bottom),
            )
        };
        let card = match &self.update_ui.card {
            UpdateCardState::Hidden => return None,
            UpdateCardState::WhatsNew { version, .. } => {
                let weak_close = weak.clone();
                let weak_view = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::Star, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(format!(
                                        weir_text!(
                                            "您当前使用的是版本 {}",
                                            "You're now on version {}"
                                        ),
                                        version
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-whats-new-close",
                                    weir_text!("关闭", "Close").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_close.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        if app.update_ui.acknowledge_whats_new(&home) {
                                            cx.notify();
                                        }
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-whats-new-view",
                                    weir_text!("查看新功能", "See what's new").to_string(),
                                    p,
                                )
                                .outline()
                                .on_click(move |_, window, cx| {
                                    let opened = weak_view.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        let opened = app.update_ui.open_whats_new_modal(&home);
                                        if opened {
                                            cx.notify();
                                        }
                                        opened
                                    });
                                    if opened.unwrap_or(false) {
                                        let weak = weak_view.clone();
                                        let _ = weak.update(cx, |app, cx| {
                                            app.open_update_notes_dialog(window, cx);
                                        });
                                    }
                                }),
                            ),
                    )
            }
            UpdateCardState::Available { version, .. } => {
                let weak_close = weak.clone();
                let weak_view = weak.clone();
                let weak_download = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::Bell, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(crate::update::update_available_status(version, false)),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-available-close",
                                    weir_text!("关闭", "Close").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_close.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        if app.update_ui.dismiss_available(&home) {
                                            app.update_available = None;
                                            cx.notify();
                                        }
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-available-view",
                                    weir_text!("查看更新", "View update").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, window, cx| {
                                    let weak = weak_view.clone();
                                    let opened = weak.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        let opened = app.update_ui.open_notes_modal(&home);
                                        if opened {
                                            cx.notify();
                                        }
                                        opened
                                    });
                                    if opened.unwrap_or(false) {
                                        let _ = weak.update(cx, |app, cx| {
                                            app.open_update_notes_dialog(window, cx);
                                        });
                                    }
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-available-download",
                                    weir_text!("下载更新", "Download update").to_string(),
                                    p,
                                )
                                .outline()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_download.update(cx, |app, cx| {
                                        app.start_update_download(cx);
                                    });
                                }),
                            ),
                    )
            }
            UpdateCardState::Downloading {
                version,
                downloaded,
                total,
                verifying,
            } => {
                let weak_hide = weak.clone();
                let status = download_status_line(version, *downloaded, *total, *verifying);
                let ratio = if *verifying {
                    1.0
                } else if *total > 0 {
                    (*downloaded as f32 / *total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(loader_icon_block(
                                self.dot_matrix_update.clone(),
                                p,
                                34.,
                                10.,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(status.clone()),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(4.))
                            .rounded_full()
                            .bg(p.track)
                            .overflow_hidden()
                            .child(div().h_full().w(relative(ratio)).rounded_full().bg(p.fg)),
                    )
                    .child(
                        h_flex().w_full().justify_end().child(
                            update_card_button(
                                "update-card-downloading-hide",
                                weir_text!("隐藏", "Hide").to_string(),
                                p,
                            )
                            .ghost()
                            .on_click(move |_, _window, cx| {
                                let _ = weak_hide.update(cx, |app, cx| {
                                    if app.update_ui.hide_card() {
                                        cx.notify();
                                    }
                                });
                            }),
                        ),
                    )
            }
            UpdateCardState::Failed { version, reason } => {
                let weak_close = weak.clone();
                let weak_retry = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::TriangleAlert, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(format!(
                                        weir_text!("下载失败 · v{}", "Download failed · v{}"),
                                        version
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .text_size(px(11.5))
                            .line_height(px(16.))
                            .text_color(p.red)
                            .child(reason.clone()),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-failed-close",
                                    weir_text!("关闭", "Close").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_close.update(cx, |app, cx| {
                                        app.dismiss_update_failure(cx);
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-failed-retry",
                                    weir_text!("重试下载", "Retry download").to_string(),
                                    p,
                                )
                                .primary()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_retry.update(cx, |app, cx| {
                                        app.start_update_download(cx);
                                    });
                                }),
                            ),
                    )
            }
            UpdateCardState::Ready { version, .. } => {
                let weak_later = weak.clone();
                let weak_view = weak.clone();
                let weak_restart = weak.clone();
                v_flex()
                    .w_full()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap(px(10.))
                            .child(icon_block(IconName::Check, p, 34., 10.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.))
                                    .line_height(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child(crate::update::update_ready_status(version, false)),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap(px(6.))
                            .child(
                                update_card_button(
                                    "update-card-ready-later",
                                    weir_text!("稍后", "Later").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_later.update(cx, |app, cx| {
                                        if app.update_ui.defer_ready() {
                                            cx.notify();
                                        }
                                    });
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-ready-view",
                                    weir_text!("查看更新", "View update").to_string(),
                                    p,
                                )
                                .ghost()
                                .on_click(move |_, window, cx| {
                                    let weak = weak_view.clone();
                                    let opened = weak.update(cx, |app, cx| {
                                        let home = crate::config::runtime_home();
                                        let opened = app.update_ui.open_notes_modal(&home);
                                        if opened {
                                            cx.notify();
                                        }
                                        opened
                                    });
                                    if opened.unwrap_or(false) {
                                        let _ = weak.update(cx, |app, cx| {
                                            app.open_update_notes_dialog(window, cx);
                                        });
                                    }
                                }),
                            )
                            .child(
                                update_card_button(
                                    "update-card-ready-restart",
                                    weir_text!("重启更新", "Restart to update").to_string(),
                                    p,
                                )
                                .primary()
                                .on_click(move |_, _window, cx| {
                                    let _ = weak_restart.update(cx, |app, cx| {
                                        app.apply_ready_update_and_restart(cx);
                                    });
                                }),
                            ),
                    )
            }
        };
        let animation_key = update_card_animation_key(&self.update_ui.card);
        let motion_ms = crate::motion_polish::effective_motion_ms(
            crate::motion_polish::OVERLAY_MS,
            self.reduce_motion_enabled(),
        );
        let shadow = BoxShadow::new(
            px(0.),
            px(6.),
            p.overlay.opacity(if self.dark { 0.36 } else { 0.16 }),
        )
        .blur_radius(px(18.));
        Some(
            div()
                .id("update-floating-card")
                .absolute()
                .right(px(right))
                .when_some(top, |this, top| this.top(px(top)))
                .when_some(bottom, |this, bottom| this.bottom(px(bottom)))
                .w(px(width))
                .rounded(px(12.))
                .border_1()
                .border_color(p.border)
                .bg(p.bg)
                .shadow(vec![shadow])
                .py(px(10.))
                .px(px(12.))
                .child(card)
                .with_animation(
                    ("weir-update-card", animation_key),
                    Animation::new(Duration::from_millis(motion_ms))
                        .with_easing(|t| 1.0 - (1.0 - t).powi(3)),
                    move |this, delta| {
                        let this = this.opacity(0.55 + 0.45 * delta);
                        if let Some(top) = top {
                            this.top(px(top - 6. * (1. - delta)))
                        } else if let Some(bottom) = bottom {
                            this.bottom(px(bottom - 6. * (1. - delta)))
                        } else {
                            this
                        }
                    },
                )
                .into_any_element(),
        )
    }

    pub(crate) fn render_advanced_update_notes(
        &self,
        p: Palette,
        weak: WeakEntity<WeirApp>,
    ) -> AnyElement {
        let has_notes = self.update_ui.has_current_notes();
        v_flex()
            .w_full()
            .gap(px(2.))
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.fg)
                    .child(weir_text!("当前版本更新日志", "Current release notes")),
            )
            .child(
                div()
                    .text_size(px(10.5))
                    .line_height(px(14.))
                    .text_color(p.muted)
                    .child(weir_text!(
                        "随时重看已安装版本的更新内容",
                        "Re-read what changed in the installed build"
                    )),
            )
            .child(
                h_flex().w_full().justify_end().pt(px(2.)).child(
                    Button::new("advanced-view-update-notes")
                        .small()
                        .outline()
                        .h(px(26.))
                        .px(px(9.))
                        .rounded(px(8.))
                        .label(weir_text!("查看更新日志", "View release notes"))
                        .disabled(!has_notes)
                        .on_click(move |_, window, cx| {
                            let _ = weak.update(cx, |app, cx| {
                                app.open_current_notes_dialog(window, cx);
                            });
                        }),
                ),
            )
            .into_any_element()
    }

    pub(crate) fn render_advanced_rollback(
        &self,
        p: Palette,
        weak: WeakEntity<WeirApp>,
    ) -> Option<AnyElement> {
        let candidate = self.update_ui.rollback.as_ref()?;
        let target = candidate.version.clone();
        let label = format!(
            weir_text!(
                "回退到上一版本 (v{})",
                "Roll back to the previous version (v{})"
            ),
            target
        );
        let weak_button = weak.clone();
        Some(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(p.fg)
                                .child(weir_text!("版本回退", "Version rollback")),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .line_height(px(14.))
                                .text_color(p.muted)
                                .child(weir_text!(
                                    "SHA-256 整包快照一键恢复",
                                    "Restore via SHA-256 package snapshot"
                                )),
                        ),
                )
                .child(
                    Button::new("advanced-rollback-apply")
                        .small()
                        .outline()
                        .h(px(26.))
                        .px(px(9.))
                        .rounded(px(8.))
                        .label(label.clone())
                        .tooltip(label)
                        .on_click(move |_, window, cx| {
                            let _ = weak_button.update(cx, |app, cx| {
                                app.open_rollback_confirm_dialog(window, cx);
                            });
                        }),
                )
                .into_any_element(),
        )
    }
}
