use std::ffi::OsString;

const SAFE_OS_ENV: &[&str] = &[
    "SystemRoot",
    "WINDIR",
    "PATH",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "COMSPEC",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_COLLATE",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NUMERIC",
    "LC_TIME",
    "TZ",
    "HOME",
    "USER",
    "LOGNAME",
];

const CONTROLLED_WEIR_ENV: &[&str] = &[
    "WEIR_HOME",
    "WEIR_BIN_DIR",
    "WEIR_UPDATE_MODE",
    "WEIR_UPDATE_TRACK",
    "WEIR_CONTROL_PORT",
    "WEIR_UI_TOKEN",
    "WEIR_DELAY_URL",
    "WEIR_NO_TRAY",
    "WEIR_CONSOLE_SANDBOX",
];

pub fn child_process_env_pairs(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Vec<(OsString, OsString)> {
    let mut env = Vec::with_capacity(SAFE_OS_ENV.len() + CONTROLLED_WEIR_ENV.len());
    for key in SAFE_OS_ENV.iter().chain(CONTROLLED_WEIR_ENV.iter()) {
        if let Some(value) = lookup(key).filter(|value| !value.is_empty()) {
            env.push((OsString::from(key), value));
        }
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn child_process_env_keeps_safe_system_and_weir_variables_only() {
        let host = HashMap::from([
            ("SystemRoot".to_string(), OsString::from(r"C:\Windows")),
            ("PATH".to_string(), OsString::from(r"C:\Windows\System32")),
            ("TEMP".to_string(), OsString::from(r"C:\Temp")),
            ("LANG".to_string(), OsString::from("C.UTF-8")),
            ("LC_ALL".to_string(), OsString::from("C.UTF-8")),
            ("TZ".to_string(), OsString::from("UTC")),
            ("WEIR_HOME".to_string(), OsString::from(r"C:\WeirData")),
            ("WEIR_BIN_DIR".to_string(), OsString::from(r"C:\WeirBin")),
            ("WEIR_CONTROL_PORT".to_string(), OsString::from("54134")),
            ("WEIR_UI_TOKEN".to_string(), OsString::from("sample-value")),
            ("GH_TOKEN".to_string(), OsString::from("sample-value")),
            ("OPENAI_API_KEY".to_string(), OsString::from("sample-value")),
            (
                "AWS_SECRET_ACCESS_KEY".to_string(),
                OsString::from("sample-value"),
            ),
            (
                "HTTP_PROXY".to_string(),
                OsString::from("http://proxy.invalid"),
            ),
            (
                "HTTPS_PROXY".to_string(),
                OsString::from("http://proxy.invalid"),
            ),
            (
                "ALL_PROXY".to_string(),
                OsString::from("socks5://proxy.invalid"),
            ),
        ]);
        let env = child_process_env_pairs(|key| host.get(key).cloned());
        let names: Vec<String> = env
            .iter()
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect();
        for allowed in [
            "SystemRoot",
            "PATH",
            "TEMP",
            "LANG",
            "LC_ALL",
            "TZ",
            "WEIR_HOME",
            "WEIR_BIN_DIR",
            "WEIR_CONTROL_PORT",
            "WEIR_UI_TOKEN",
        ] {
            assert!(
                names.iter().any(|name| name == allowed),
                "missing {allowed}"
            );
        }
        for blocked in [
            "GH_TOKEN",
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            assert!(
                !names.iter().any(|name| name == blocked),
                "sensitive host variable leaked: {blocked}"
            );
        }
    }
}
