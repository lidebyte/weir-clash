use super::parser::*;
use super::*;

pub(super) const REMOTE_TOP_LEVEL_KEYS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "rules",
    "sub-rules",
    "rule-providers",
    "proxy-providers",
];

pub(super) const YAML_MAX_FLOW_DEPTH: usize = 32;

pub(super) const YAML_MAX_INDENT: usize = 128;

pub(super) const YAML_MAX_LINES: usize = 100_000;

pub(super) const YAML_MAX_NODES: usize = 200_000;

pub(super) const YAML_MAX_EXPANDED_BYTES: usize = SUBSCRIPTION_MAX_BYTES;

pub(super) const YAML_BUDGET_NODES: &str = "weir-yaml-budget:nodes";

pub(super) const YAML_BUDGET_BYTES: &str = "weir-yaml-budget:bytes";

pub(super) const YAML_BUDGET_DEPTH: &str = "weir-yaml-budget:depth";

#[derive(Clone, Copy)]
pub(super) struct YamlBudgetLimits {
    pub(super) max_nodes: usize,
    pub(super) max_bytes: usize,
    pub(super) max_depth: usize,
}

pub(super) const YAML_BUDGET_LIMITS: YamlBudgetLimits = YamlBudgetLimits {
    max_nodes: YAML_MAX_NODES,
    max_bytes: YAML_MAX_EXPANDED_BYTES,
    max_depth: YAML_MAX_FLOW_DEPTH,
};

#[derive(Clone, Copy, Default)]
pub(super) struct YamlBudget {
    nodes: usize,
    bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BoundedYamlError {
    Invalid,
    Limit,
    Depth,
    Merge,
}

pub(super) fn yaml_expansion_limit_error() -> String {
    weir_text!(
        "订阅 YAML 锚点展开超过安全上限（节点数或展开体积）；已保留上一份可用配置",
        "Subscription YAML anchor expansion exceeded the safety limit (node count or expanded size); the last-good profile was kept"
    )
    .to_string()
}

pub(super) fn yaml_depth_limit_error() -> String {
    weir_text!(
        "订阅 YAML 嵌套过深或存在循环引用；已保留上一份可用配置",
        "Subscription YAML nesting is too deep or contains a cyclic reference; the last-good profile was kept"
    )
    .to_string()
}

pub(super) fn yaml_merge_error() -> String {
    weir_text!(
        "订阅 YAML 合并键（<<）格式无效；已保留上一份可用配置",
        "Subscription YAML merge key (`<<`) is invalid; the last-good profile was kept"
    )
    .to_string()
}

pub(super) fn yaml_output_limit_error() -> String {
    weir_text!(
        "清洗后的订阅 YAML 超过 4 MiB 上限；已保留上一份可用配置",
        "Cleaned subscription YAML exceeded the 4 MiB limit; the last-good profile was kept"
    )
    .to_string()
}

pub(super) fn bounded_yaml_error_message(err: BoundedYamlError) -> String {
    match err {
        BoundedYamlError::Limit => yaml_expansion_limit_error(),
        BoundedYamlError::Depth => yaml_depth_limit_error(),
        BoundedYamlError::Merge => yaml_merge_error(),
        BoundedYamlError::Invalid => weir_text!(
            "订阅内容不是有效的 YAML；已保留上一份可用配置",
            "Subscription content is not valid YAML; the last-good profile was kept"
        )
        .to_string(),
    }
}

pub(super) fn classify_bounded_yaml_error(message: &str) -> BoundedYamlError {
    if message.contains(YAML_BUDGET_DEPTH) {
        BoundedYamlError::Depth
    } else if message.contains(YAML_BUDGET_NODES)
        || message.contains(YAML_BUDGET_BYTES)
        || message.contains("repetition limit exceeded")
    {
        BoundedYamlError::Limit
    } else if message.contains("recursion limit exceeded") {
        BoundedYamlError::Depth
    } else {
        BoundedYamlError::Invalid
    }
}

pub(super) fn budget_error<E: DeError>(marker: &'static str) -> E {
    E::custom(marker)
}

pub(super) struct BoundedYamlSeed<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedYamlSeed<'_> {
    type Value = YamlValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: SerdeDeserializer<'de>,
    {
        if self.depth > self.limits.max_depth {
            return Err(budget_error(YAML_BUDGET_DEPTH));
        }
        let mut budget = self.budget.get();
        budget.nodes = budget.nodes.saturating_add(1);
        if budget.nodes > self.limits.max_nodes {
            return Err(budget_error(YAML_BUDGET_NODES));
        }
        self.budget.set(budget);
        deserializer.deserialize_any(BoundedYamlVisitor {
            budget: self.budget,
            limits: self.limits,
            depth: self.depth,
        })
    }
}

pub(super) struct BoundedYamlVisitor<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
    depth: usize,
}

impl BoundedYamlVisitor<'_> {
    fn add_bytes<E: DeError>(&self, bytes: usize) -> Result<(), E> {
        let mut budget = self.budget.get();
        budget.bytes = budget.bytes.saturating_add(bytes);
        if budget.bytes > self.limits.max_bytes {
            return Err(budget_error(YAML_BUDGET_BYTES));
        }
        self.budget.set(budget);
        Ok(())
    }

    fn child_seed(&self) -> BoundedYamlSeed<'_> {
        BoundedYamlSeed {
            budget: self.budget,
            limits: self.limits,
            depth: self.depth + 1,
        }
    }
}

impl<'de> Visitor<'de> for BoundedYamlVisitor<'_> {
    type Value = YamlValue;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_bool<E: DeError>(self, value: bool) -> Result<Self::Value, E> {
        Ok(YamlValue::Bool(value))
    }

    fn visit_i64<E: DeError>(self, value: i64) -> Result<Self::Value, E> {
        Ok(YamlValue::Number(value.into()))
    }

    fn visit_u64<E: DeError>(self, value: u64) -> Result<Self::Value, E> {
        Ok(YamlValue::Number(value.into()))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> Result<Self::Value, E> {
        Ok(YamlValue::Number(value.into()))
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Self::Value, E> {
        self.add_bytes(value.len())?;
        Ok(YamlValue::String(value.to_owned()))
    }

    fn visit_string<E: DeError>(self, value: String) -> Result<Self::Value, E> {
        self.add_bytes(value.len())?;
        Ok(YamlValue::String(value))
    }

    fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(YamlValue::Null)
    }

    fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(YamlValue::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: SerdeDeserializer<'de>,
    {
        self.child_seed().deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element_seed(self.child_seed())? {
            items.push(item);
        }
        Ok(YamlValue::Sequence(items))
    }

    fn visit_map<A>(self, mut mapping: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = serde_yaml::Mapping::new();
        while let Some(key) = mapping.next_key_seed(self.child_seed())? {
            let value = mapping.next_value_seed(self.child_seed())?;
            if out.insert(key, value).is_some() {
                return Err(<A::Error as DeError>::custom("duplicate entry"));
            }
        }
        Ok(YamlValue::Mapping(out))
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        let (tag, variant) = data.variant_seed(BoundedTagSeed {
            budget: self.budget,
            limits: self.limits,
        })?;
        let value = variant.newtype_variant_seed(self.child_seed())?;
        Ok(YamlValue::Tagged(Box::new(TaggedValue { tag, value })))
    }
}

pub(super) struct BoundedTagSeed<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
}

impl<'de> DeserializeSeed<'de> for BoundedTagSeed<'_> {
    type Value = Tag;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: SerdeDeserializer<'de>,
    {
        deserializer.deserialize_string(BoundedTagVisitor {
            budget: self.budget,
            limits: self.limits,
        })
    }
}

pub(super) struct BoundedTagVisitor<'a> {
    budget: &'a Cell<YamlBudget>,
    limits: YamlBudgetLimits,
}

impl BoundedTagVisitor<'_> {
    fn add_bytes<E: DeError>(&self, bytes: usize) -> Result<(), E> {
        let mut budget = self.budget.get();
        budget.bytes = budget.bytes.saturating_add(bytes);
        if budget.bytes > self.limits.max_bytes {
            return Err(budget_error(YAML_BUDGET_BYTES));
        }
        self.budget.set(budget);
        Ok(())
    }
}

impl<'de> Visitor<'de> for BoundedTagVisitor<'_> {
    type Value = Tag;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a YAML tag string")
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Self::Value, E> {
        self.visit_string(value.to_owned())
    }

    fn visit_string<E: DeError>(self, value: String) -> Result<Self::Value, E> {
        if value.is_empty() {
            return Err(E::custom("empty YAML tag is not allowed"));
        }
        self.add_bytes(value.len())?;
        Ok(Tag::new(value))
    }
}

pub(super) fn parse_bounded_yaml_value(
    raw: &str,
    limits: YamlBudgetLimits,
) -> Result<YamlValue, BoundedYamlError> {
    let budget = Cell::new(YamlBudget::default());
    let deserializer = serde_yaml::Deserializer::from_str(raw);
    let seed = BoundedYamlSeed {
        budget: &budget,
        limits,
        depth: 0,
    };
    match seed.deserialize(deserializer) {
        Ok(value) => Ok(value),
        Err(err) => Err(classify_bounded_yaml_error(&err.to_string())),
    }
}

pub(super) const YAML_MAX_MERGE_ROUNDS: usize = YAML_MAX_FLOW_DEPTH;

pub(super) fn yaml_contains_merge_key(value: &YamlValue) -> bool {
    match value {
        YamlValue::Mapping(map) => map.iter().any(|(key, value)| {
            key.as_str() == Some("<<")
                || yaml_contains_merge_key(key)
                || yaml_contains_merge_key(value)
        }),
        YamlValue::Sequence(items) => items.iter().any(yaml_contains_merge_key),
        YamlValue::Tagged(tagged) => yaml_contains_merge_key(&tagged.value),
        _ => false,
    }
}

pub(super) fn parse_bounded_yaml_document(
    raw: &str,
    limits: YamlBudgetLimits,
) -> Result<YamlValue, BoundedYamlError> {
    let mut doc = parse_bounded_yaml_value(raw, limits)?;
    for _ in 0..YAML_MAX_MERGE_ROUNDS {
        if !yaml_contains_merge_key(&doc) {
            return Ok(doc);
        }
        doc.apply_merge().map_err(|_| BoundedYamlError::Merge)?;
    }
    if yaml_contains_merge_key(&doc) {
        return Err(BoundedYamlError::Merge);
    }
    Ok(doc)
}

pub(super) fn yaml_precheck(raw: &str) -> Result<(), String> {
    if raw.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(weir_text!(
            "订阅文件超过 4 MiB 上限",
            "Subscription document exceeded the 4 MiB limit"
        )
        .to_string());
    }
    let mut lines = 0usize;
    let mut flow_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut line_start = true;
    let mut prev_nonspace: Option<char> = None;
    let mut prev_was_space = false;
    let mut indent = 0usize;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\n' {
            lines += 1;
            if lines > YAML_MAX_LINES {
                return Err(weir_text!(
                    "订阅 YAML 行数超过上限",
                    "Subscription YAML exceeded the line limit"
                )
                .to_string());
            }
            in_single = false;
            in_double = false;
            line_start = true;
            prev_nonspace = None;
            prev_was_space = false;
            indent = 0;
            continue;
        }
        if line_start && ch != ' ' && ch != '\t' && ch != '\r' {
            line_start = false;
        }
        if line_start {
            if ch == ' ' {
                indent += 1;
                if indent > YAML_MAX_INDENT {
                    return Err(weir_text!(
                        "订阅 YAML 嵌套过深",
                        "Subscription YAML nesting is too deep"
                    )
                    .to_string());
                }
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
            prev_was_space = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '"' {
                in_double = false;
            }
            prev_was_space = false;
            continue;
        }
        if ch == '#' && (prev_was_space || prev_nonspace.is_none()) {
            for next in chars.by_ref() {
                if next == '\n' {
                    lines += 1;
                    if lines > YAML_MAX_LINES {
                        return Err(weir_text!(
                            "订阅 YAML 行数超过上限",
                            "Subscription YAML exceeded the line limit"
                        )
                        .to_string());
                    }
                    break;
                }
            }
            line_start = true;
            prev_nonspace = None;
            prev_was_space = false;
            indent = 0;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            prev_nonspace = Some(ch);
            prev_was_space = false;
            continue;
        }
        if ch == '"' {
            in_double = true;
            prev_nonspace = Some(ch);
            prev_was_space = false;
            continue;
        }
        match ch {
            '[' | '{' => {
                flow_depth += 1;
                if flow_depth > YAML_MAX_FLOW_DEPTH {
                    return Err(weir_text!(
                        "订阅 YAML 嵌套过深",
                        "Subscription YAML nesting is too deep"
                    )
                    .to_string());
                }
                prev_nonspace = Some(ch);
                prev_was_space = false;
            }
            ']' | '}' => {
                flow_depth = flow_depth.saturating_sub(1);
                prev_nonspace = Some(ch);
                prev_was_space = false;
            }
            ' ' | '\t' | '\r' => {
                prev_was_space = true;
            }
            _ => {
                prev_nonspace = Some(ch);
                prev_was_space = false;
            }
        }
    }
    if in_single || in_double {
        return Err(weir_text!(
            "订阅 YAML 存在未闭合的引号",
            "Subscription YAML has an unterminated quote"
        )
        .to_string());
    }
    Ok(())
}

pub(super) fn yaml_node_count(value: &YamlValue, depth: usize, count: &mut usize) -> bool {
    if depth > YAML_MAX_FLOW_DEPTH {
        return false;
    }
    *count = count.saturating_add(1);
    if *count > YAML_MAX_NODES {
        return false;
    }
    match value {
        YamlValue::Sequence(items) => items
            .iter()
            .all(|item| yaml_node_count(item, depth + 1, count)),
        YamlValue::Mapping(map) => map
            .iter()
            .all(|(_, value)| yaml_node_count(value, depth + 1, count)),
        YamlValue::Tagged(tagged) => yaml_node_count(&tagged.value, depth + 1, count),
        _ => true,
    }
}

pub(super) fn provider_url_is_safe(raw: &str) -> bool {
    let Ok(url) = validate_subscription_url(raw) else {
        return false;
    };
    let host = url_host(&url);
    !host.is_empty() && !probe::static_host_forbidden(&host)
}

pub(super) fn provider_type_is_http(kind: &str) -> bool {
    kind.trim().eq_ignore_ascii_case("http")
}

pub(super) const PROVIDER_PATH_MAX_LEN: usize = 160;

pub(super) const PROVIDER_PATH_SEGMENT_MAX_LEN: usize = 64;

/// Normalizes an optional provider cache path into a safe relative path below
/// the core `-d` directory. Accepts `./ruleset/foo.yaml` and
/// `ruleset/foo.yaml` (both become `ruleset/foo.yaml`); rejects absolute paths,
/// drive prefixes, UNC paths, `..` traversal, colons, control characters,
/// backslashes and overly long or unusual segments.
pub(crate) fn normalize_provider_relative_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > PROVIDER_PATH_MAX_LEN {
        return None;
    }
    if trimmed.starts_with('/')
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch == '\\' || ch == ':')
    {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." || segment.starts_with('.') {
            return None;
        }
        if segment.len() > PROVIDER_PATH_SEGMENT_MAX_LEN
            || segment.ends_with('.')
            || !segment
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return None;
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        return None;
    }
    let normalized = segments.join("/");
    (normalized.len() <= PROVIDER_PATH_MAX_LEN).then_some(normalized)
}

/// Sanitizes provider cache paths inside a composed JSON provider section:
/// safe relative paths are normalized in place and unsafe paths are removed
/// while the provider entry itself stays.
pub(crate) fn sanitize_composed_provider_paths(root: &mut serde_json::Map<String, JsonValue>) {
    for section in ["rule-providers", "proxy-providers"] {
        let Some(providers) = root.get_mut(section).and_then(JsonValue::as_object_mut) else {
            continue;
        };
        for entry in providers.values_mut() {
            let Some(map) = entry.as_object_mut() else {
                continue;
            };
            let normalized = map
                .get("path")
                .and_then(JsonValue::as_str)
                .and_then(normalize_provider_relative_path);
            match normalized {
                Some(path) => {
                    map.insert("path".to_string(), JsonValue::String(path));
                }
                None => {
                    map.remove("path");
                }
            }
        }
    }
}

/// Validates a `rule-providers` or `proxy-providers` object from a local
/// profile/override document with the same host policy as subscription
/// cleaning: only `type: http` entries with public URLs are allowed.
pub(crate) fn validate_provider_section_json(
    section: &str,
    value: &JsonValue,
) -> Result<(), String> {
    let Some(providers) = value.as_object() else {
        return Err(format!("`{section}` must be an object of providers"));
    };
    for (name, entry) in providers {
        let Some(map) = entry.as_object() else {
            return Err(format!("provider `{section}.{name}` must be an object"));
        };
        let kind_ok = map
            .get("type")
            .and_then(JsonValue::as_str)
            .is_some_and(provider_type_is_http);
        let url_ok = map
            .get("url")
            .and_then(JsonValue::as_str)
            .is_some_and(provider_url_is_safe);
        if !kind_ok || !url_ok {
            return Err(format!(
                "provider `{section}.{name}` must be an http provider with a public URL"
            ));
        }
    }
    Ok(())
}

/// Validates every provider section present in a local profile root.
pub(crate) fn validate_provider_sections_json(
    root: &serde_json::Map<String, JsonValue>,
) -> Result<(), (&'static str, String)> {
    for section in ["rule-providers", "proxy-providers"] {
        if let Some(value) = root.get(section)
            && let Err(detail) = validate_provider_section_json(section, value)
        {
            return Err((section, detail));
        }
    }
    Ok(())
}

pub(super) fn sanitize_provider_section(
    root: &mut serde_yaml::Mapping,
    key: &str,
    warnings: &mut Vec<String>,
) {
    let Some(value) = root.get_mut(yaml_key(key)) else {
        return;
    };
    let Some(providers) = value.as_mapping_mut() else {
        warnings.push(format!("removed non-mapping `{key}` section"));
        root.remove(yaml_key(key));
        return;
    };
    let names: Vec<YamlValue> = providers.keys().cloned().collect();
    for name in names {
        let valid = providers
            .get(&name)
            .and_then(YamlValue::as_mapping)
            .is_some_and(|map| {
                let kind_ok = map
                    .get(yaml_key("type"))
                    .and_then(YamlValue::as_str)
                    .is_some_and(provider_type_is_http);
                let url_ok = map
                    .get(yaml_key("url"))
                    .and_then(YamlValue::as_str)
                    .is_some_and(provider_url_is_safe);
                kind_ok && url_ok
            });
        if !valid {
            providers.remove(&name);
            warnings.push(format!(
                "removed unsafe `{key}` provider entry (only http providers with public URLs are allowed)"
            ));
            continue;
        }
        if let Some(map) = providers.get_mut(&name).and_then(YamlValue::as_mapping_mut) {
            let normalized = map
                .get(yaml_key("path"))
                .and_then(YamlValue::as_str)
                .and_then(normalize_provider_relative_path);
            match normalized {
                Some(path) => {
                    map.insert(yaml_key("path"), YamlValue::String(path));
                }
                None => {
                    if map.remove(yaml_key("path")).is_some() {
                        warnings.push(format!(
                            "removed unsafe `{key}` provider path (only relative paths inside the core sandbox are allowed)"
                        ));
                    }
                }
            }
        }
    }
}

pub(super) fn sanitize_dns_yaml_section(
    root: &mut serde_yaml::Mapping,
    warnings: &mut Vec<String>,
) {
    let is_mapping = root.get(yaml_key("dns")).is_some_and(YamlValue::is_mapping);
    if !is_mapping {
        if root.remove(yaml_key("dns")).is_some() {
            warnings.push("removed non-mapping `dns` section".to_string());
        }
        return;
    }
    if let Some(map) = root
        .get_mut(yaml_key("dns"))
        .and_then(YamlValue::as_mapping_mut)
        && map.remove(yaml_key("listen")).is_some()
    {
        warnings.push("stripped `dns.listen` from local profile".to_string());
    }
}
