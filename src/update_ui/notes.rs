use std::path::Path;

use weir_updater::{ReleaseNoteSection, load_pending_release, version_differs, version_is_newer};

const BUNDLED_RELEASE_NOTES_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/release-notes/RELEASE_NOTES_v",
    env!("CARGO_PKG_VERSION"),
    ".md"
));

fn localized_note_title(raw: &str, lang: &str) -> String {
    let parts: Vec<_> = raw.split(" / ").collect();
    if parts.len() >= 2 {
        if lang == "zh" {
            parts[1].trim().to_string()
        } else {
            parts[0].trim().to_string()
        }
    } else {
        raw.trim().to_string()
    }
}

fn parse_bundled_release_notes(markdown: &str, lang: &str) -> Vec<ReleaseNoteSection> {
    let mut sections = Vec::new();
    let mut current_title: Option<String> = None;
    let mut current_items: Vec<String> = Vec::new();
    let mut current_lang: Option<&str> = None;

    let push_section = |sections: &mut Vec<ReleaseNoteSection>,
                        title: &mut Option<String>,
                        items: &mut Vec<String>| {
        if let Some(title) = title.take()
            && !items.is_empty()
        {
            sections.push(ReleaseNoteSection {
                title,
                items: std::mem::take(items),
            });
        }
        items.clear();
    };

    for raw_line in markdown.lines() {
        let line = raw_line.trim();
        if let Some(raw_title) = line.strip_prefix("## ") {
            push_section(&mut sections, &mut current_title, &mut current_items);
            current_title = Some(localized_note_title(raw_title, lang));
            current_lang = None;
            continue;
        }
        if current_title.is_none() || line.is_empty() {
            continue;
        }
        if line.starts_with("**") {
            let marker = line
                .trim_matches('*')
                .trim_end_matches(':')
                .trim()
                .to_ascii_lowercase();
            if marker == "english" {
                current_lang = Some("en");
                continue;
            }
            if line.contains("\u{4e2d}\u{6587}") || marker == "chinese" {
                current_lang = Some("zh");
                continue;
            }
        }
        if let Some(raw_item) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            let item = raw_item.trim().replace("**", "").replace('`', "");
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if current_lang.is_none() || current_lang == Some(lang) {
                current_items.push(item.to_string());
            }
        }
    }
    push_section(&mut sections, &mut current_title, &mut current_items);
    sections
}

pub(super) fn bundled_current_release_notes() -> Vec<ReleaseNoteSection> {
    parse_bundled_release_notes(
        BUNDLED_RELEASE_NOTES_MD,
        weir_contract::build_info::LANG_CODE,
    )
}

pub(super) fn pending_notes(home: &Path, version: &str) -> Vec<ReleaseNoteSection> {
    load_pending_release(home)
        .filter(|record| record.version == version)
        .map(|record| record.release_notes)
        .unwrap_or_default()
}

pub(super) fn cached_release_is_relevant(candidate: &str, current: &str) -> bool {
    version_is_newer(candidate, current)
        || (version_differs(candidate, current)
            && crate::update::release_channel_is_dev(candidate)
                != crate::update::release_channel_is_dev(current))
}
