use super::*;

impl WeirApp {
    pub(crate) fn start_update_download(&mut self, cx: &mut Context<Self>) {
        let Some(version) = self.update_ui.retry_version().map(str::to_string) else {
            return;
        };
        if self.mock_mode {
            self.update_status = weir_text!(
                "演示预览不会下载更新",
                "Demo preview does not download updates"
            )
            .to_string();
            cx.notify();
            return;
        }
        if !self.update_ui.begin_download(&version) {
            return;
        }
        self.update_ui.modal = None;
        self.update_status = download_status_line(&version, 0, 0, false);
        let home = crate::config::runtime_home();
        let exe = std::env::current_exe().unwrap_or_default();
        let live = self.supervisor.as_ref().map(|snapshot| {
            (
                snapshot.core_running && snapshot.healthy,
                snapshot.mixed_port,
            )
        });
        let proxy_port = crate::update::preferred_proxy_port(
            live.map(|(ready, _)| ready).unwrap_or(false),
            live.map(|(_, port)| port),
            &home,
        );
        let track = crate::update::resolved_update_track(&home);
        crate::update::spawn_update_download(
            home,
            exe,
            weir_contract::build_info::DISPLAY_VERSION,
            version,
            track,
            proxy_port,
            self.updater_tx.clone(),
        );
        cx.notify();
    }

    pub(crate) fn open_update_notes_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.update_ui.modal.is_none() {
            return;
        }
        let weak = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let weak_after = weak.clone();
            let weak_content = weak.clone();
            let dialog_w = 560.0_f32
                .min(window.viewport_size().width.as_f32() - 48.0)
                .max(320.0);
            dialog
                .close_button(false)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .keyboard(true)
                .on_close(move |_, _, cx| {
                    let _ = weak_after.update(cx, |app, cx| {
                        app.update_ui.close_modal();
                        cx.notify();
                    });
                })
                .content(move |content, _window, cx| {
                    let Some(entity) = weak_content.upgrade() else {
                        return content;
                    };
                    let app = entity.read(cx);
                    let p = palette(app.dark);
                    let Some(modal) = app.update_ui.modal.clone() else {
                        return content;
                    };
                    let rollback_version = app
                        .update_ui
                        .rollback
                        .as_ref()
                        .map(|candidate| candidate.version.clone());
                    let (title, icon) = match modal.kind {
                        UpdateModalKind::Installed => {
                            (weir_text!("新功能", "What's New"), IconName::Star)
                        }
                        UpdateModalKind::Available | UpdateModalKind::Ready => (
                            weir_text!("发现新版本", "Update available"),
                            IconName::Bell,
                        ),
                    };
                    let weak_close = weak_content.clone();
                    let header = h_flex()
                        .w_full()
                        .items_start()
                        .justify_between()
                        .gap(px(12.))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .items_center()
                                .gap(px(12.))
                                .child(icon_block(icon, p, 48., 14.))
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(5.))
                                        .child(
                                            div()
                                                .text_size(px(22.))
                                                .line_height(px(28.))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(p.fg)
                                                .child(title),
                                        )
                                        .child(
                                            h_flex()
                                                .items_center()
                                                .gap(px(6.))
                                                .child(version_badge(
                                                    &modal.version,
                                                    p,
                                                    p.surface,
                                                ))
                                                .child(
                                                    div()
                                                        .text_size(px(11.))
                                                        .text_color(p.muted)
                                                        .child(crate::update::update_notes_caption(
                                                            &modal.version,
                                                        )),
                                                ),
                                        ),
                                ),
                        )
                        .child(close_icon_button(
                            "update-modal-close",
                            weir_text!("关闭更新日志", "Close release notes"),
                            p,
                            move |_, window, cx| {
                                window.close_dialog(cx);
                                let _ = weak_close.update(cx, |app, cx| {
                                    app.update_ui.close_modal();
                                    cx.notify();
                                });
                            },
                        ));

                    let notes_body: AnyElement = if modal.notes.is_empty() {
                        v_flex()
                            .w_full()
                            .rounded(px(12.))
                            .border_1()
                            .border_color(p.border)
                            .bg(p.surface)
                            .p(px(14.))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .line_height(px(19.))
                                    .text_color(p.muted)
                                    .child(weir_text!(
                                        "此版本未附带结构化更新日志。",
                                        "No structured release notes were included for this version."
                                    )),
                            )
                            .into_any_element()
                    } else {
                        v_flex()
                            .id("update-notes-scroll")
                            .w_full()
                            .max_h(px(380.))
                            .overflow_y_scrollbar()
                            .gap(px(10.))
                            .pr(px(2.))
                            .children(modal.notes.iter().map(|section| {
                                v_flex()
                                    .w_full()
                                    .gap(px(7.))
                                    .rounded(px(12.))
                                    .border_1()
                                    .border_color(p.border)
                                    .bg(p.surface)
                                    .p(px(13.))
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(p.fg)
                                            .child(section.title.clone()),
                                    )
                                    .children(section.items.iter().map(|item| {
                                        h_flex()
                                            .w_full()
                                            .items_start()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .pt(px(7.))
                                                    .size(px(4.))
                                                    .rounded_full()
                                                    .bg(p.muted),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_size(px(12.5))
                                                    .line_height(px(19.))
                                                    .text_color(p.fg)
                                                    .child(item.clone()),
                                            )
                                    }))
                            }))
                            .into_any_element()
                    };

                    let weak_download = weak_content.clone();
                    let weak_restart = weak_content.clone();
                    let weak_rollback = weak_content.clone();
                    let footer: Option<AnyElement> = match modal.kind {
                        UpdateModalKind::Available => Some(
                            h_flex()
                                .w_full()
                                .justify_end()
                                .pt(px(2.))
                                .child(
                                    update_card_button(
                                        "update-modal-download",
                                        weir_text!("下载更新", "Download update").to_string(),
                                        p,
                                    )
                                    .outline()
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let _ = weak_download.update(cx, |app, cx| {
                                            app.update_ui.close_modal();
                                            app.start_update_download(cx);
                                        });
                                    })
                                    .into_any_element(),
                                )
                                .into_any_element(),
                        ),
                        UpdateModalKind::Ready => Some(
                            h_flex()
                                .w_full()
                                .justify_end()
                                .pt(px(2.))
                                .child(
                                    Button::new("update-modal-restart")
                                        .small()
                                        .primary()
                                        .h(px(28.))
                                        .px(px(12.))
                                        .rounded(px(8.))
                                        .label(weir_text!("重启更新", "Restart to update"))
                                        .on_click(move |_, window, cx| {
                                            window.close_dialog(cx);
                                            let _ = weak_restart.update(cx, |app, cx| {
                                                app.update_ui.close_modal();
                                                app.apply_ready_update_and_restart(cx);
                                            });
                                        })
                                        .into_any_element(),
                                )
                                .into_any_element(),
                        ),
                        UpdateModalKind::Installed => rollback_version.map(|rollback| {
                            let label = format!(
                                weir_text!(
                                    "遇到问题？回退到 v{}",
                                    "Having trouble? Roll back to v{}"
                                ),
                                rollback
                            );
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .pt(px(2.))
                                .child(
                                    div()
                                        .id("update-modal-rollback")
                                        .role(Role::Button)
                                        .aria_label(label.clone())
                                        .cursor_pointer()
                                        .rounded(px(7.))
                                        .px(px(4.))
                                        .py(px(4.))
                                        .text_size(px(11.5))
                                        .text_color(p.muted)
                                        .hover(move |style| style.text_color(p.fg).bg(p.hover))
                                        .on_click(move |_, window, cx| {
                                            window.close_dialog(cx);
                                            let weak = weak_rollback.clone();
                                            window.defer(cx, move |window, cx| {
                                                let _ = weak.update(cx, |app, cx| {
                                                    app.update_ui.close_modal();
                                                    app.open_rollback_confirm_dialog(window, cx);
                                                });
                                            });
                                        })
                                        .child(label),
                                )
                                .into_any_element()
                        }),
                    };

                    content.child(
                        v_flex()
                            .w_full()
                            .gap(px(14.))
                            .px(px(2.))
                            .pb(px(2.))
                            .child(header)
                            .child(notes_body)
                            .when_some(footer, |this, footer| {
                                this.child(div().w_full().h(px(1.)).bg(p.border)).child(footer)
                            }),
                    )
                })
        });
        cx.notify();
    }

    pub(crate) fn open_current_notes_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.update_ui.open_installed_modal() {
            self.open_update_notes_dialog(window, cx);
        }
    }

    pub(crate) fn open_update_notes_from_drawer(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let home = crate::config::runtime_home();
        if !self.update_ui.open_notes_modal(&home) {
            return;
        }
        window.close_sheet(cx);
        let weak = cx.weak_entity();
        window.defer(cx, move |window, cx| {
            let _ = weak.update(cx, |app, cx| {
                app.open_update_notes_dialog(window, cx);
            });
        });
        cx.notify();
    }

    pub(crate) fn open_rollback_confirm_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target_version) = self
            .update_ui
            .rollback
            .as_ref()
            .map(|candidate| candidate.version.clone())
        else {
            return;
        };
        let weak = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let weak_cancel = weak.clone();
            let weak_confirm = weak.clone();
            let target_for_confirm = target_version.clone();
            let dialog_w = 440.0_f32
                .min(window.viewport_size().width.as_f32() - 48.0)
                .max(320.0);
            dialog
                .close_button(true)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .content(move |content, _window, cx| {
                    let Some(entity) = weak_cancel.upgrade() else {
                        return content;
                    };
                    let app = entity.read(cx);
                    let p = palette(app.dark);
                    let weak_confirm_button = weak_confirm.clone();
                    let target_confirm_button = target_for_confirm.clone();
                    let title = format!(
                        weir_text!(
                            "回退到上一版本 (v{})",
                            "Roll back to the previous version (v{})"
                        ),
                        target_for_confirm
                    );
                    content.child(
                        v_flex()
                            .w_full()
                            .gap(px(12.))
                            .px(px(4.))
                            .child(
                                div()
                                    .text_size(px(19.))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(p.fg)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .line_height(px(19.))
                                    .text_color(p.muted)
                                    .child(weir_text!(
                                        "Weir 将使用已通过 SHA-256 校验的整包快照还原 Weir.exe 与整个 bin\\ 目录，清理更新缓存并把当前版本记为稍后提醒，然后重新启动上一版本。",
                                        "Weir will restore Weir.exe and the entire bin\\ folder from a SHA-256-verified package snapshot, clear update caches, remember the abandoned version as skipped, and relaunch the previous version."
                                    )),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .justify_end()
                                    .gap(px(8.))
                                    .pt(px(4.))
                                    .child(
                                        Button::new("rollback-confirm-cancel")
                                            .small()
                                            .ghost()
                                            .h(px(28.))
                                            .px(px(10.))
                                            .rounded(px(8.))
                                            .label(weir_text!("取消", "Cancel"))
                                            .on_click(|_, window, cx| window.close_dialog(cx)),
                                    )
                                    .child(
                                        Button::new("rollback-confirm-apply")
                                            .small()
                                            .primary()
                                            .h(px(28.))
                                            .px(px(12.))
                                            .rounded(px(8.))
                                            .label(weir_text!("确认回退", "Roll back"))
                                            .on_click(move |_, window, cx| {
                                                window.close_dialog(cx);
                                                let _ = weak_confirm_button.update(cx, |app, cx| {
                                                    app.confirm_manual_rollback(&target_confirm_button, cx);
                                                });
                                            }),
                                    ),
                            ),
                    )
                })
        });
        cx.notify();
    }

    pub(crate) fn confirm_manual_rollback(&mut self, target_version: &str, cx: &mut Context<Self>) {
        if self.mock_mode {
            self.update_status = weir_text!(
                "演示预览不会执行整包回退",
                "Demo preview does not roll back packages"
            )
            .to_string();
            cx.notify();
            return;
        }
        let home = crate::config::runtime_home();
        let exe = std::env::current_exe().unwrap_or_default();
        let from_version = weir_contract::build_info::DISPLAY_VERSION;
        match trigger_manual_rollback(&home, &exe, from_version, target_version) {
            Ok(()) => {
                tracing::info!(
                    target: "weir::updater",
                    target = %target_version,
                    "manual rollback handoff launched; closing shell for atomic restore"
                );
                self.update_status = format!(
                    weir_text!("正在回退到 v{}…", "Rolling back to v{}…"),
                    target_version
                );
                cx.notify();
                cx.quit();
            }
            Err(_) => {
                tracing::warn!(
                    target: "weir::updater",
                    "manual rollback handoff could not be launched"
                );
                self.update_status = weir_text!(
                    "无法开始整包回退，请检查回退快照与安装目录权限后重试",
                    "Could not start package rollback. Check the rollback snapshot and install folder permissions."
                )
                .to_string();
                cx.notify();
            }
        }
    }

    pub(crate) fn on_update_available_event(&mut self, version: String, cx: &mut Context<Self>) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        if self.update_ui.on_available(&home, version, notes) {
            self.update_available = self
                .update_ui
                .current_available_version()
                .map(str::to_string);
            cx.notify();
        }
    }

    pub(crate) fn on_update_ready_event(&mut self, version: String, cx: &mut Context<Self>) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        self.update_ready = Some(version.clone());
        if self.update_ui.on_ready(version, notes) {
            cx.notify();
        }
    }

    fn sync_update_slots_from_offer(&mut self) {
        let Some(entry) = self.update_ui.drawer_entry() else {
            return;
        };
        match entry.stage {
            UpdateDrawerStage::Available | UpdateDrawerStage::Failed => {
                self.update_available = Some(entry.version);
                self.update_ready = None;
            }
            UpdateDrawerStage::Ready => {
                self.update_ready = Some(entry.version);
                self.update_available = None;
            }
            UpdateDrawerStage::Downloading => {}
        }
    }

    pub(crate) fn on_manual_update_available_event(
        &mut self,
        version: String,
        cx: &mut Context<Self>,
    ) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        self.update_ui.clear_dismissed_for_manual_check(&home);
        self.update_ui.on_manual_available(&home, version, notes);
        self.sync_update_slots_from_offer();
        cx.notify();
    }

    pub(crate) fn on_manual_update_ready_event(&mut self, version: String, cx: &mut Context<Self>) {
        let home = crate::config::runtime_home();
        let notes = pending_notes(&home, &version);
        self.update_ui.clear_dismissed_for_manual_check(&home);
        self.update_ui.on_manual_ready(version, notes);
        self.sync_update_slots_from_offer();
        cx.notify();
    }

    pub(crate) fn on_update_download_progress(
        &mut self,
        version: String,
        downloaded: u64,
        total: u64,
        cx: &mut Context<Self>,
    ) {
        if self
            .update_ui
            .on_download_progress(&version, downloaded, total)
        {
            self.update_status = download_status_line(&version, downloaded, total, false);
            cx.notify();
        }
    }

    pub(crate) fn on_update_verifying(&mut self, version: String, cx: &mut Context<Self>) {
        if self.update_ui.on_verifying(&version) {
            self.update_status = download_status_line(&version, 0, 0, true);
            cx.notify();
        }
    }

    pub(crate) fn on_update_download_failed(
        &mut self,
        version: String,
        kind: CheckErrorKind,
        detail: String,
        cx: &mut Context<Self>,
    ) {
        let home = crate::config::runtime_home();
        let reason = crate::update::update_failure_reason(kind, &detail);
        if self.update_ui.on_download_failed(&home, &version, reason) {
            self.update_available = Some(version);
            self.update_ready = None;
            self.update_status = crate::update::update_failure_status(kind).to_string();
            cx.notify();
        }
    }

    pub(crate) fn dismiss_update_failure(&mut self, cx: &mut Context<Self>) {
        if self.update_ui.dismiss_failed() {
            self.update_available = None;
            self.update_ready = None;
            self.update_status = String::new();
            cx.notify();
        }
    }
}
