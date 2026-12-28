//! Shared Windows interactive user SID policy for TUN service ownership checks.

pub(crate) fn is_interactive_user_sid_text(sid: &str) -> bool {
    let Some(body) = sid.strip_prefix("S-1-") else {
        return false;
    };
    if sid.len() > 128
        || body.is_empty()
        || body
            .split('-')
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return false;
    }
    if let Some(rest) = sid.strip_prefix("S-1-12-1-") {
        return !rest.is_empty() && rest.split('-').all(|part| !part.is_empty());
    }
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 4 {
        return false;
    }
    let Some(rid) = parts.last().and_then(|part| part.parse::<u64>().ok()) else {
        return false;
    };
    rid >= 500 && !(501..=504).contains(&rid)
}

#[cfg(test)]
mod tests {
    use super::is_interactive_user_sid_text;

    #[test]
    fn accepts_builtin_administrator_domain_and_entra_interactive_users() {
        for sid in [
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-123456789-123456789-123456789-1002",
            "S-1-12-1-1149615907-1436706399-1653414123-2242089501",
        ] {
            assert!(is_interactive_user_sid_text(sid), "{sid}");
        }
    }

    #[test]
    fn rejects_system_group_non_interactive_builtin_and_malformed_sids() {
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-544",
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-21-1-2-3-0",
            "S-1-5-21-1-2-3-499",
            "S-1-5-21-1-2-3-501",
            "S-1-5-21-1-2-3-502",
            "S-1-5-21-1-2-3-503",
            "S-1-5-21-1-2-3-504",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-x",
            "S-1-5-21-1-2-3-1001;D",
            "S-1-12-1-",
            "S-1-12-1-x",
            "S-1-12-2-1001",
        ] {
            assert!(!is_interactive_user_sid_text(sid), "{sid}");
        }
    }
}
