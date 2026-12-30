use gpui_kit::component::{ActiveTheme as _, chart::AreaChart, h_flex, v_flex};
use gpui_kit::*;
use weir_contract::weir_text;

use crate::app::{Page, WeirApp};
use crate::mock::{HISTORY_POINTS, TrafficPoint, format_rate};
use crate::theme::{MONO_FAMILY, Palette, SANS_FAMILY, palette, tnum};
use crate::widgets::tip;

/// Isolated live-rate readout for the overview stage. High-frequency traffic
/// updates notify only this entity, never the surrounding static cards/nav.
pub(crate) struct RateReadout {
    down: String,
    up: String,
    compact: bool,
    weak_app: WeakEntity<WeirApp>,
}

impl RateReadout {
    pub(crate) fn new(compact: bool, weak_app: WeakEntity<WeirApp>) -> Self {
        Self {
            down: format_rate(0.0),
            up: format_rate(0.0),
            compact,
            weak_app,
        }
    }

    pub(crate) fn set_compact(&mut self, compact: bool, cx: &mut Context<Self>) {
        if self.compact != compact {
            self.compact = compact;
            cx.notify();
        }
    }

    pub(crate) fn set_rates(&mut self, down: f64, up: f64, cx: &mut Context<Self>) {
        let down = format_rate(down.max(0.0));
        let up = format_rate(up.max(0.0));
        if self.down != down || self.up != up {
            self.down = down;
            self.up = up;
            cx.notify();
        }
    }
}

impl Render for RateReadout {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(cx.theme().is_dark());
        let compact = self.compact;
        let rate_size = if compact { 17. } else { 20. };
        let rate_value_w = if compact { 92. } else { 112. };
        let weak = self.weak_app.clone();
        let rate_block = h_flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .w(px(40.))
                    .flex_shrink_0()
                    .text_left()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(weir_text!("下行", "Down")),
            )
            .child(
                div()
                    .w(px(rate_value_w))
                    .text_right()
                    .whitespace_nowrap()
                    .font_family(MONO_FAMILY)
                    .font_features(tnum())
                    .text_size(px(rate_size))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.fg)
                    .child(self.down.clone()),
            );
        let up_block = h_flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .w(px(40.))
                    .flex_shrink_0()
                    .text_left()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(weir_text!("上行", "Up")),
            )
            .child(
                div()
                    .w(px(rate_value_w))
                    .text_right()
                    .whitespace_nowrap()
                    .font_family(MONO_FAMILY)
                    .font_features(tnum())
                    .text_size(px(rate_size))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted)
                    .child(self.up.clone()),
            );
        v_flex()
            .id("overview-rate-link")
            .role(Role::Button)
            .aria_label(weir_text!("查看流量", "View traffic"))
            .cursor_pointer()
            .tooltip(tip(weir_text!("查看流量", "View traffic")))
            .items_end()
            .gap(px(1.))
            .mt(px(1.))
            .on_click(move |_, window, cx| {
                let _ = weak.update(cx, |app, cx| app.go_to_page(Page::Traffic, window, cx));
            })
            .child(rate_block)
            .child(up_block)
    }
}

fn metric_block(
    label: &'static str,
    value: String,
    dot: Hsla,
    p: Palette,
    compact: bool,
) -> impl IntoElement {
    v_flex()
        .gap(px(3.))
        .child(
            h_flex()
                .items_center()
                .gap(px(6.))
                .child(crate::widgets::status_dot(dot, 5.5))
                .child(crate::widgets::caps_label(label, p)),
        )
        .child(
            div()
                .font_family(SANS_FAMILY)
                .font_features(tnum())
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(if compact { 22. } else { 26. }))
                .text_color(p.fg)
                .child(value),
        )
}

// Both the mock feed and the bridge emit one traffic sample every 200 ms.
const SAMPLE_INTERVAL_MS: u64 = 200;

fn tooltip_series_labels() -> (&'static str, &'static str) {
    (weir_text!("下载", "Down"), weir_text!("上传", "Up"))
}

fn parse_sample_tick(label: &str) -> Option<u64> {
    label.strip_prefix('t')?.parse().ok()
}

fn sample_time_label(label: &str, latest_tick: Option<u64>) -> String {
    let Some(tick) = parse_sample_tick(label) else {
        return weir_text!("暂无采样", "No samples yet").to_string();
    };
    let Some(latest) = latest_tick else {
        return weir_text!("暂无采样", "No samples yet").to_string();
    };
    let elapsed_ms = latest
        .saturating_sub(tick)
        .saturating_mul(SAMPLE_INTERVAL_MS);
    if elapsed_ms == 0 {
        return weir_text!("现在", "Now").to_string();
    }
    let seconds = if elapsed_ms % 1000 == 0 {
        format!("{}", elapsed_ms / 1000)
    } else {
        format!("{:.1}", elapsed_ms as f64 / 1000.0)
    };
    format!(weir_text!("{} 秒前", "{}s ago"), seconds)
}

/// Fixed-capacity ring buffer for traffic samples with a monotonic revision.
/// Mutations replace only the touched slot, and the ordered shared snapshot is
/// rebuilt lazily so the chart renderer can reuse one allocation across paints.
pub(crate) struct RateHistory {
    capacity: usize,
    slots: Vec<Option<std::sync::Arc<TrafficPoint>>>,
    start: usize,
    len: usize,
    revision: u64,
    source_revision: Option<u64>,
    snapshot: Option<std::sync::Arc<[std::sync::Arc<TrafficPoint>]>>,
}

impl RateHistory {
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let mut slots = Vec::with_capacity(capacity);
        slots.resize_with(capacity, || None);
        Self {
            capacity,
            slots,
            start: 0,
            len: 0,
            revision: 0,
            source_revision: None,
            snapshot: None,
        }
    }

    pub(crate) fn with_blank_points(capacity: usize) -> Self {
        let mut history = Self::new(capacity);
        for _ in 0..history.capacity {
            history.push(TrafficPoint {
                label: String::new(),
                down: 0.0,
                up: 0.0,
            });
        }
        history
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn push(&mut self, point: TrafficPoint) {
        let slot = if self.len < self.capacity {
            let index = (self.start + self.len) % self.capacity;
            self.len += 1;
            index
        } else {
            let index = self.start;
            self.start = (self.start + 1) % self.capacity;
            index
        };
        self.slots[slot] = Some(std::sync::Arc::new(point));
        self.revision = self.revision.wrapping_add(1);
        self.source_revision = None;
        self.snapshot = None;
    }

    pub(crate) fn get(&self, index: usize) -> Option<&TrafficPoint> {
        if index >= self.len {
            return None;
        }
        let slot = (self.start + index) % self.capacity;
        self.slots[slot].as_deref()
    }

    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &TrafficPoint> + '_ {
        (0..self.len).filter_map(move |index| self.get(index))
    }

    pub(crate) fn snapshot(&mut self) -> std::sync::Arc<[std::sync::Arc<TrafficPoint>]> {
        if let Some(snapshot) = self.snapshot.as_ref() {
            return std::sync::Arc::clone(snapshot);
        }
        let points: Vec<std::sync::Arc<TrafficPoint>> = (0..self.len)
            .map(|index| {
                let slot = (self.start + index) % self.capacity;
                self.slots[slot]
                    .as_ref()
                    .expect("ring index inside length must hold a sample")
                    .clone()
            })
            .collect();
        let shared: std::sync::Arc<[std::sync::Arc<TrafficPoint>]> = points.into();
        self.snapshot = Some(std::sync::Arc::clone(&shared));
        shared
    }

    fn matches_slice(&self, incoming: &[TrafficPoint]) -> bool {
        self.len == incoming.len()
            && (0..self.len).all(|index| self.get(index) == Some(&incoming[index]))
    }

    fn replace_from_slice(&mut self, revision: u64, incoming: &[TrafficPoint]) {
        self.slots.fill(None);
        self.start = 0;
        self.len = 0;
        for point in incoming {
            let slot = (self.start + self.len) % self.capacity;
            self.slots[slot] = Some(std::sync::Arc::new(TrafficPoint {
                label: point.label.clone(),
                down: point.down,
                up: point.up,
            }));
            self.len += 1;
        }
        self.revision = revision;
        self.source_revision = Some(revision);
        self.snapshot = None;
    }

    /// Synchronizes against the application-owned history cursor. Unchanged
    /// revisions are a no-op, a one-step sliding window only appends the tail
    /// sample, and any other mutation falls back to a full slot refresh.
    pub(crate) fn sync_from_slice(&mut self, revision: u64, history: &[TrafficPoint]) -> bool {
        let incoming = if history.len() > self.capacity {
            &history[history.len() - self.capacity..]
        } else {
            history
        };
        if self.source_revision == Some(revision) && self.len == incoming.len() {
            return false;
        }
        if self.matches_slice(incoming) {
            self.source_revision = Some(revision);
            self.revision = revision;
            return false;
        }
        let slid_by_one = self.len == self.capacity
            && incoming.len() == self.capacity
            && (0..self.capacity.saturating_sub(1))
                .all(|index| self.get(index + 1) == Some(&incoming[index]));
        if slid_by_one {
            let last = incoming
                .last()
                .expect("capacity is at least one sample")
                .clone();
            self.push(last);
            self.revision = revision;
            self.source_revision = Some(revision);
            return true;
        }
        self.replace_from_slice(revision, incoming);
        true
    }
}

/// Isolated traffic chart + live rate metric card. The traffic page shell and
/// virtualized connection table stay untouched while samples stream at 5 Hz.
pub(crate) struct TrafficChart {
    history: RateHistory,
    down: String,
    up: String,
    total_count: usize,
    compact: bool,
}

impl TrafficChart {
    pub(crate) fn new(compact: bool) -> Self {
        Self {
            history: RateHistory::with_blank_points(HISTORY_POINTS),
            down: format_rate(0.0),
            up: format_rate(0.0),
            total_count: 0,
            compact,
        }
    }

    pub(crate) fn set_compact(&mut self, compact: bool, cx: &mut Context<Self>) {
        if self.compact != compact {
            self.compact = compact;
            cx.notify();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_live(
        &mut self,
        down: f64,
        up: f64,
        total_count: usize,
        history_rev: u64,
        history: &[TrafficPoint],
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;
        let down = format_rate(down.max(0.0));
        if self.down != down {
            self.down = down;
            changed = true;
        }
        let up = format_rate(up.max(0.0));
        if self.up != up {
            self.up = up;
            changed = true;
        }
        if self.total_count != total_count {
            self.total_count = total_count;
            changed = true;
        }
        if self.history.sync_from_slice(history_rev, history) {
            changed = true;
        }
        if changed {
            cx.notify();
        }
    }
}

impl Render for TrafficChart {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(cx.theme().is_dark());
        let compact = self.compact;
        let history = self.history.snapshot();
        let latest_tick = history
            .last()
            .and_then(|point| parse_sample_tick(&point.label));
        let (down_name, up_name) = tooltip_series_labels();
        let chart = AreaChart::from_shared(history)
            .id("traffic-rate-chart")
            .x(|d| d.label.clone())
            .y(|d| d.down.max(0.0))
            .stroke(p.fg)
            .fill(p.fg.opacity(if cx.theme().is_dark() { 0.18 } else { 0.11 }))
            .linear()
            .name(down_name)
            .y(|d| d.up.max(0.0))
            .stroke(p.muted)
            .fill(
                p.muted
                    .opacity(if cx.theme().is_dark() { 0.10 } else { 0.07 }),
            )
            .linear()
            .name(up_name)
            .tooltip_title(move |d| SharedString::from(sample_time_label(&d.label, latest_tick)))
            .tooltip_value(|_d, _series, value| SharedString::from(format_rate(value.max(0.0))))
            .x_axis(false)
            .grid(false)
            .y_axis(false)
            .appear(false)
            .tick_margin(1);
        v_flex()
            .w_full()
            .h(px(if compact { 152. } else { 176. }))
            .flex_shrink_0()
            .mt(if compact { px(10.) } else { px(14.) })
            .px(px(18.))
            .pt(px(12.))
            .pb(px(8.))
            .bg(p.surface)
            .border_1()
            .border_color(p.border)
            .rounded(px(16.))
            .gap(px(4.))
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .items_start()
                    .justify_between()
                    .child(
                        h_flex()
                            .items_start()
                            .gap(px(30.))
                            .child(metric_block(
                                weir_text!("下载", "Download"),
                                self.down.clone(),
                                p.fg,
                                p,
                                compact,
                            ))
                            .child(metric_block(
                                weir_text!("上传", "Upload"),
                                self.up.clone(),
                                p.muted,
                                p,
                                compact,
                            )),
                    )
                    .child(
                        div()
                            .pt(px(2.))
                            .text_size(px(10.5))
                            .text_color(p.muted)
                            .child(format!(
                                weir_text!("{} 条连接", "{} connections"),
                                self.total_count
                            )),
                    ),
            )
            .child(div().flex_1().min_h_0().w_full().child(chart))
    }
}

#[cfg(test)]
mod tests {
    use super::{RateHistory, format_rate, sample_time_label, tooltip_series_labels};
    use crate::mock::TrafficPoint;
    use std::collections::VecDeque;
    use std::sync::Arc;

    fn point(label: &str, down: f64, up: f64) -> TrafficPoint {
        TrafficPoint {
            label: label.to_string(),
            down,
            up,
        }
    }

    #[test]
    fn rate_history_matches_vec_deque_before_full_and_after_wrap() {
        let capacity = 4;
        let mut ring = RateHistory::new(capacity);
        let mut reference: VecDeque<TrafficPoint> = VecDeque::new();
        for index in 0..10u64 {
            let sample = point(&format!("t{index}"), index as f64, index as f64 + 0.5);
            ring.push(sample.clone());
            reference.push_back(sample);
            if reference.len() > capacity {
                reference.pop_front();
            }
            let expected: Vec<(String, f64, f64)> = reference
                .iter()
                .map(|point| (point.label.clone(), point.down, point.up))
                .collect();
            let actual: Vec<(String, f64, f64)> = ring
                .iter()
                .map(|point| (point.label.clone(), point.down, point.up))
                .collect();
            assert_eq!(actual, expected, "ring order must match at sample {index}");
        }
        assert_eq!(ring.len(), capacity);
        assert_eq!(
            ring.get(0).map(|point| point.label.as_str()),
            Some("t6"),
            "wrapped ring index zero must expose the oldest retained sample"
        );
    }

    #[test]
    fn rate_history_snapshot_is_shared_until_revision_changes() {
        let mut ring = RateHistory::new(3);
        ring.push(point("t1", 1.0, 1.0));
        ring.push(point("t2", 2.0, 2.0));
        let revision = ring.revision();
        assert!(revision > 0);
        let snapshot = ring.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].label, "t1");
        assert_eq!(snapshot[1].label, "t2");
        let again = ring.snapshot();
        assert!(Arc::ptr_eq(&snapshot, &again));
        assert_eq!(ring.revision(), revision);

        ring.push(point("t3", 3.0, 3.0));
        assert_eq!(ring.revision(), revision.wrapping_add(1));
        let next = ring.snapshot();
        assert!(!Arc::ptr_eq(&snapshot, &next));
        assert_eq!(
            next.iter()
                .map(|point| point.label.as_str())
                .collect::<Vec<_>>(),
            vec!["t1", "t2", "t3"]
        );

        ring.push(point("t4", 4.0, 4.0));
        let wrapped = ring.snapshot();
        assert_eq!(
            wrapped
                .iter()
                .map(|point| point.label.as_str())
                .collect::<Vec<_>>(),
            vec!["t2", "t3", "t4"]
        );
    }

    #[test]
    fn rate_history_sync_skips_unchanged_revision_and_slide_appends_tail() {
        let mut ring = RateHistory::new(4);
        let initial = vec![
            point("t1", 1.0, 1.0),
            point("t2", 2.0, 2.0),
            point("t3", 3.0, 3.0),
            point("t4", 4.0, 4.0),
        ];
        assert!(ring.sync_from_slice(7, &initial));
        assert_eq!(ring.revision(), 7);
        assert!(!ring.sync_from_slice(7, &initial));
        assert_eq!(ring.revision(), 7);
        let before = ring.snapshot();

        let slid = vec![
            point("t2", 2.0, 2.0),
            point("t3", 3.0, 3.0),
            point("t4", 4.0, 4.0),
            point("t5", 5.0, 5.0),
        ];
        assert!(ring.sync_from_slice(8, &slid));
        assert_eq!(ring.revision(), 8);
        assert!(!Arc::ptr_eq(&before, &ring.snapshot()));
        assert_eq!(
            ring.snapshot()
                .iter()
                .map(|point| point.label.as_str())
                .collect::<Vec<_>>(),
            vec!["t2", "t3", "t4", "t5"]
        );
    }

    #[test]
    fn tooltip_rate_formatting_covers_boundaries_without_raw_floats() {
        assert_eq!(format_rate(-10.0), "0 B/s");
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(1023.0), "1023 B/s");
        assert_eq!(format_rate(1024.0), "1 KB/s");
        assert_eq!(format_rate(2_048.0), "2 KB/s");
        assert_eq!(format_rate(1_048_576.0), "1.00 MB/s");
        assert_eq!(format_rate(2_097_152.0), "2.00 MB/s");
        assert_eq!(format_rate(3_097_795.301_705_024), "2.95 MB/s");
        assert_eq!(format_rate(599_139.228_117_931), "585 KB/s");

        let down = format_rate(3_097_795.301_705_024);
        assert!(!down.contains("3097795.301705024"));
        assert!(!down.contains("3097795"));
        assert!(!down.contains("301705"));
        let up = format_rate(599_139.228_117_931);
        assert!(!up.contains("599139.228117931"));
        assert!(!up.contains("599139"));
        assert!(!up.contains("228117931"));
    }

    #[test]
    fn tooltip_series_labels_are_localized() {
        let (down, up) = tooltip_series_labels();
        #[cfg(feature = "lang-zh")]
        {
            assert_eq!(down, "下载");
            assert_eq!(up, "上传");
        }
        #[cfg(feature = "lang-en")]
        {
            assert_eq!(down, "Down");
            assert_eq!(up, "Up");
        }
    }

    #[test]
    fn sample_time_label_replaces_internal_tick_with_relative_time() {
        let label = sample_time_label("t109", Some(120));
        assert!(!label.contains("t109"));
        assert!(!label.contains("109"));
        #[cfg(feature = "lang-zh")]
        {
            assert_eq!(label, "2.2 秒前");
            assert_eq!(sample_time_label("t120", Some(120)), "现在");
            assert_eq!(sample_time_label("t60", Some(120)), "12 秒前");
            assert_eq!(sample_time_label("t0", Some(120)), "24 秒前");
            assert_eq!(sample_time_label("", None), "暂无采样");
            assert_eq!(sample_time_label("", Some(120)), "暂无采样");
        }
        #[cfg(feature = "lang-en")]
        {
            assert_eq!(label, "2.2s ago");
            assert_eq!(sample_time_label("t120", Some(120)), "Now");
            assert_eq!(sample_time_label("t60", Some(120)), "12s ago");
            assert_eq!(sample_time_label("t0", Some(120)), "24s ago");
            assert_eq!(sample_time_label("", None), "No samples yet");
            assert_eq!(sample_time_label("", Some(120)), "No samples yet");
        }
    }
}
