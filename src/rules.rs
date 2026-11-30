//! Proxy rules and the checks on every proxied request (R7 to R9). Pure functions, no I/O.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::VaultError;

/// The rule saved with an API key. Its host and port can't be edited; delete the key and add it
/// again (R7). Where the key goes (its header, or its query parameter) can be changed with the
/// recovery key (`vault rule`, #8940). Its methods, path and limits can only be narrowed, with
/// no recovery key (`narrow_rule`, `check_narrower`, #9841).
///
/// The key goes into one header (`header_name`, between `header_prefix` and `header_suffix`) or,
/// when `query_param` is set, into one query parameter (the header fields are then empty).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProxyRule {
    /// One exact host name, lower-case. No wildcards, no IP addresses.
    pub host: String,
    pub port: u16,
    /// Allowed methods, upper-case. Never TRACE or CONNECT.
    pub methods: Vec<String>,
    /// Path prefix, matched on whole segments.
    pub path_prefix: String,
    /// The one header the key goes into, lower-case. Empty for a query rule.
    pub header_name: String,
    /// Text before and after the key in that header, e.g. "Bearer " and "".
    pub header_prefix: String,
    pub header_suffix: String,
    /// The one query parameter the key goes into, as typed (case kept), e.g. `ApiKey` (#8940).
    /// An older build reads a query rule as a header rule with no header name, and refuses to
    /// use it (and format 10 stops it reading the vault at all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_param: Option<String>,
    /// Rule limits (#9841): when set, a request's path must be at or under one of these, on
    /// whole segments, compared ASCII case-insensitively on the path as decoded once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_paths: Vec<String>,
    /// A request whose path is at or under any of these is refused. Deny wins over allow.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_paths: Vec<String>,
    /// Query parameters a request must carry exactly once, each with one of the listed values
    /// (names and values compared ASCII case-insensitively), e.g. Namecheap's `Command`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query_values: BTreeMap<String, Vec<String>>,
}

/// A rule's limits as typed (#9841), checked by `parse_rule`.
#[derive(Clone, Copy, Debug)]
pub struct LimitsInput<'a> {
    pub allow_paths: &'a [String],
    pub deny_paths: &'a [String],
    pub query_values: &'a BTreeMap<String, Vec<String>>,
}

/// At most this many paths in `allow_paths`, and in `deny_paths`.
pub const MAX_LIMIT_PATHS: usize = 64;
/// The longest path in either list, in bytes.
pub const MAX_LIMIT_PATH_LEN: usize = 200;
/// At most this many names in `query_values`.
pub const MAX_QUERY_NAMES: usize = 8;
/// At most this many values for one name.
pub const MAX_QUERY_VALUES: usize = 64;
/// The longest value, in bytes.
pub const MAX_QUERY_VALUE_LEN: usize = 128;

/// Where a rule puts the key, as typed: a header and its format (`Authorization: Bearer {key}`),
/// or a query parameter's name (`ApiKey`).
#[derive(Clone, Copy, Debug)]
pub enum KeySpec<'a> {
    Header(&'a str),
    Query(&'a str),
}

/// Where a rule puts the key, checked: the fields of `ProxyRule` that say so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub header_name: String,
    pub header_prefix: String,
    pub header_suffix: String,
    pub query_param: Option<String>,
}

impl Placement {
    /// As a person reads it: `key in header `x-api-key: {key}`` or `key in query parameter
    /// `ApiKey={key}``.
    pub fn describe(&self) -> String {
        match &self.query_param {
            Some(param) => format!("key in query parameter `{param}={{key}}`"),
            None => format!("key in header `{}: {}{{key}}{}`", self.header_name, self.header_prefix, self.header_suffix),
        }
    }
}

impl ProxyRule {
    /// The rule as a person reads it, e.g. `GET https://api.openai.com/v1/models  (and below),
    /// key in header `authorization: Bearer {key}``.
    pub fn describe(&self) -> String {
        let port = if self.port == 443 { String::new() } else { format!(":{}", self.port) };
        let mut text = format!(
            "{} https://{}{}{}  (and below), {}",
            self.methods.join(","),
            self.host,
            port,
            self.path_prefix,
            self.describe_placement()
        );
        if !self.allow_paths.is_empty() {
            text.push_str(&format!(", only under {}", self.allow_paths.join(" ")));
        }
        if !self.deny_paths.is_empty() {
            text.push_str(&format!(", never under {}", self.deny_paths.join(" ")));
        }
        for (name, values) in &self.query_values {
            text.push_str(&format!(", query {name} one of {}", values.join(" ")));
        }
        text
    }

    /// Whether the rule has any of the limits of #9841: `allow_paths`, `deny_paths`,
    /// `query_values`.
    pub fn has_limits(&self) -> bool {
        !self.allow_paths.is_empty() || !self.deny_paths.is_empty() || !self.query_values.is_empty()
    }

    /// Where the key goes, as a person reads it: `key in header `x: {key}`` or `key in query
    /// parameter `ApiKey=``.
    pub fn describe_placement(&self) -> String {
        self.placement().describe()
    }

    pub fn placement(&self) -> Placement {
        Placement {
            header_name: self.header_name.clone(),
            header_prefix: self.header_prefix.clone(),
            header_suffix: self.header_suffix.clone(),
            query_param: self.query_param.clone(),
        }
    }

    /// The rule with the key put somewhere else; host, port, methods and path unchanged.
    pub fn with_placement(&self, placement: Placement) -> ProxyRule {
        ProxyRule {
            header_name: placement.header_name,
            header_prefix: placement.header_prefix,
            header_suffix: placement.header_suffix,
            query_param: placement.query_param,
            ..self.clone()
        }
    }

    /// The headers the vault sets for this rule, which a caller may not send: the key's header,
    /// or none for a query rule.
    fn set_headers(&self) -> Vec<&str> {
        if self.query_param.is_some() || self.header_name.is_empty() { Vec::new() } else { vec![self.header_name.as_str()] }
    }
}

const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Headers an agent may never send through the proxy (R9), besides the rule's own header.
pub const REFUSED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "proxy-connection",
    "host",
    "forwarded",
    "accept-encoding",
    "content-length",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Headers that ask a server or a gateway in front of it to use another method, path or host than
/// the request line's (Rack, Symfony, Laravel, IIS, Google's front end, Envoy). The vault checks
/// the request line against the key's rule, so a caller may never send one of these: an upstream
/// that honours it would act outside the rule (security audit run 1, lead 1). `x-forwarded-*`
/// (`x-forwarded-path`, `x-forwarded-prefix`, `x-forwarded-host`) is refused by its prefix.
pub const OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-method",
    "x-original-url",
    "x-original-uri",
    "x-original-path",
    "x-rewrite-url",
    "x-rewrite-uri",
    "x-override-url",
    "x-envoy-original-path",
    "x-original-host",
    "x-host",
];

/// Builds and checks a rule from what the person typed into `vault add`.
pub fn parse_rule(
    host: &str,
    port: Option<u16>,
    methods: &[String],
    path_prefix: &str,
    key: KeySpec<'_>,
    limits: LimitsInput<'_>,
) -> Result<ProxyRule, VaultError> {
    let host = validate_host(host)?;
    let port = port.unwrap_or(443);
    if port == 0 {
        return Err(VaultError::InvalidRule("port 0".into()));
    }
    if methods.is_empty() {
        return Err(VaultError::InvalidRule("name at least one method".into()));
    }
    let mut checked = Vec::new();
    for method in methods {
        for one in method.split(',') {
            let upper = one.trim().to_ascii_uppercase();
            if !ALLOWED_METHODS.contains(&upper.as_str()) {
                return Err(VaultError::InvalidRule(format!(
                    "method {upper:?} isn't allowed (allowed: {})",
                    ALLOWED_METHODS.join(", ")
                )));
            }
            if !checked.contains(&upper) {
                checked.push(upper);
            }
        }
    }
    if path_prefix.contains('?') {
        return Err(VaultError::InvalidRule("the path prefix can't have a query".into()));
    }
    check_path(path_prefix).map_err(|_| {
        VaultError::InvalidRule("the path prefix must be a clean absolute path like /v1".into())
    })?;
    let path_prefix = if path_prefix.len() > 1 { path_prefix.trim_end_matches('/') } else { path_prefix };

    let placement = parse_placement(key)?;
    let allow_paths = parse_limit_paths("allow_paths", limits.allow_paths, path_prefix)?;
    let deny_paths = parse_limit_paths("deny_paths", limits.deny_paths, path_prefix)?;
    let query_values = parse_query_values(limits.query_values, placement.query_param.as_deref())?;
    Ok(ProxyRule {
        host,
        port,
        methods: checked,
        path_prefix: path_prefix.to_string(),
        header_name: placement.header_name,
        header_prefix: placement.header_prefix,
        header_suffix: placement.header_suffix,
        query_param: placement.query_param,
        allow_paths,
        deny_paths,
        query_values,
    })
}

/// Checks `allow_paths` or `deny_paths` (#9841): at most `MAX_LIMIT_PATHS` plain, clean absolute
/// paths (no `%` escapes, no query), each at most `MAX_LIMIT_PATH_LEN` bytes and at or under the
/// rule's path prefix on whole segments. A trailing `/` is dropped; repeats (ignoring case) are
/// kept once, in the order given.
fn parse_limit_paths(field: &str, paths: &[String], path_prefix: &str) -> Result<Vec<String>, VaultError> {
    if paths.len() > MAX_LIMIT_PATHS {
        return Err(VaultError::InvalidRule(format!("{field}: at most {MAX_LIMIT_PATHS} paths")));
    }
    let mut checked: Vec<String> = Vec::with_capacity(paths.len());
    for path in paths {
        let bad = |why: &str| Err(VaultError::InvalidRule(format!("{field}: {path:?} {why}")));
        if path.len() > MAX_LIMIT_PATH_LEN {
            return bad(&format!("is over {MAX_LIMIT_PATH_LEN} bytes"));
        }
        if path.contains('?') || path.contains('%') || check_path(path).is_err() {
            return bad("isn't a clean absolute path like /v1/emails (no query, no % escapes)");
        }
        let path = if path.len() > 1 { path.trim_end_matches('/') } else { path.as_str() };
        if path != path_prefix && !path_within(path_prefix, path) {
            return bad(&format!("isn't at or under the rule's path {path_prefix}"));
        }
        if !checked.iter().any(|seen| seen.eq_ignore_ascii_case(path)) {
            checked.push(path.to_string());
        }
    }
    Ok(checked)
}

/// Checks `query_values` (#9841): at most `MAX_QUERY_NAMES` names, each a query parameter name
/// as `validate_query_param` takes it, none the same as another or as the key's own parameter
/// once normalized (`normalized_param_name`); each with 1 to `MAX_QUERY_VALUES` values of 1 to
/// `MAX_QUERY_VALUE_LEN` bytes of printable ASCII without `% + & ; = # ?`, so one decoding is
/// what any server sees. Repeated values (ignoring case) are kept once.
fn parse_query_values(
    query_values: &BTreeMap<String, Vec<String>>,
    key_param: Option<&str>,
) -> Result<BTreeMap<String, Vec<String>>, VaultError> {
    if query_values.len() > MAX_QUERY_NAMES {
        return Err(VaultError::InvalidRule(format!("query_values: at most {MAX_QUERY_NAMES} names")));
    }
    let key_normalized = key_param.map(normalized_param_name);
    let mut seen_names: Vec<String> = Vec::new();
    let mut checked = BTreeMap::new();
    for (name, values) in query_values {
        let name = validate_query_param(name)?;
        let normalized = normalized_param_name(&name);
        if key_normalized.as_deref() == Some(normalized.as_str()) {
            return Err(VaultError::InvalidRule(format!("query_values: {name:?} is the key's own parameter")));
        }
        if seen_names.contains(&normalized) {
            return Err(VaultError::InvalidRule(format!("query_values: {name:?} is named twice (in some spelling)")));
        }
        seen_names.push(normalized);
        if values.is_empty() || values.len() > MAX_QUERY_VALUES {
            return Err(VaultError::InvalidRule(format!("query_values: {name:?} needs 1 to {MAX_QUERY_VALUES} values")));
        }
        let mut kept: Vec<String> = Vec::with_capacity(values.len());
        for value in values {
            let ok = !value.is_empty()
                && value.len() <= MAX_QUERY_VALUE_LEN
                && value.bytes().all(|b| b.is_ascii_graphic() && !b"%+&;=#?".contains(&b));
            if !ok {
                return Err(VaultError::InvalidRule(format!(
                    "query_values: a value of {name:?} must be 1 to {MAX_QUERY_VALUE_LEN} printable ASCII characters without spaces or % + & ; = # ?"
                )));
            }
            if !kept.iter().any(|seen| seen.eq_ignore_ascii_case(value)) {
                kept.push(value.clone());
            }
        }
        checked.insert(name, kept);
    }
    Ok(checked)
}

/// Checks where a rule puts the key: one header and its format, or one query parameter.
pub fn parse_placement(key: KeySpec<'_>) -> Result<Placement, VaultError> {
    let header_spec = match key {
        KeySpec::Query(param) => {
            return Ok(Placement {
                header_name: String::new(),
                header_prefix: String::new(),
                header_suffix: String::new(),
                query_param: Some(validate_query_param(param)?),
            });
        }
        KeySpec::Header(spec) => spec,
    };
    let (name, format) = header_spec
        .split_once(':')
        .ok_or_else(|| VaultError::InvalidRule("the header looks like `Authorization: Bearer {key}`".into()))?;
    let header_name = name.trim().to_ascii_lowercase();
    if !is_token(&header_name) {
        return Err(VaultError::InvalidRule(format!("{header_name:?} isn't a valid header name")));
    }
    if REFUSED_HEADERS.contains(&header_name.as_str()) && header_name != "authorization" {
        return Err(VaultError::InvalidRule(format!("the key can't go into {header_name}")));
    }
    let format = format.trim();
    if format.matches("{key}").count() != 1 {
        return Err(VaultError::InvalidRule("the header format must contain {key} exactly once".into()));
    }
    let (prefix, suffix) = format.split_once("{key}").unwrap_or(("", ""));
    if !(prefix.chars().chain(suffix.chars())).all(|c| c.is_ascii() && !c.is_ascii_control()) {
        return Err(VaultError::InvalidRule("the header format must be plain ASCII".into()));
    }
    Ok(Placement {
        header_name,
        header_prefix: prefix.to_string(),
        header_suffix: suffix.to_string(),
        query_param: None,
    })
}

/// A query parameter's name for the key: letters, digits, `_`, `-` and `.`, at most 64, at least
/// one letter or digit (so it has a normalized form to refuse a caller's copy by). Kept as typed:
/// a server may read `ApiKey` and not `apikey`.
pub fn validate_query_param(param: &str) -> Result<String, VaultError> {
    let param = param.trim();
    let ok = !param.is_empty()
        && param.len() <= 64
        && param.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && param.bytes().any(|b| b.is_ascii_alphanumeric());
    if !ok {
        return Err(VaultError::InvalidRule(format!(
            "{param:?} isn't a query parameter name the vault takes (letters, digits, _ - . only, like ApiKey)"
        )));
    }
    Ok(param.to_string())
}

/// One exact DNS host name: lower-case labels, at least one dot, no IP addresses (R7).
pub fn validate_host(host: &str) -> Result<String, VaultError> {
    let host = host.trim().to_ascii_lowercase();
    let bad = |why: &str| Err(VaultError::InvalidRule(format!("host {host:?}: {why}")));
    if host.is_empty() || host.len() > 253 {
        return bad("empty or too long");
    }
    if host.ends_with('.') || !host.contains('.') {
        return bad("give the full host name, like api.example.com");
    }
    for label in host.split('.') {
        let ok_chars = label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if label.is_empty() || label.len() > 63 || !ok_chars || label.starts_with('-') || label.ends_with('-') {
            return bad("only letters, digits and dashes between dots; no wildcards");
        }
    }
    let last = host.rsplit('.').next().unwrap_or("");
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return bad("IP addresses aren't allowed; use the host name");
    }
    Ok(host)
}

/// Splits what the agent sent into a checked path and query (R8).
pub fn check_path_and_query(path_and_query: &str) -> Result<(String, Option<String>), VaultError> {
    if path_and_query.len() > 8192 {
        return Err(VaultError::BadRequest("path too long".into()));
    }
    if path_and_query.contains('#') {
        return Err(VaultError::BadRequest("no fragments".into()));
    }
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    check_path(path)?;
    if let Some(query) = query {
        if !query.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(VaultError::BadRequest("the query must be printable ASCII with no spaces".into()));
        }
    }
    Ok((path.to_string(), query.map(str::to_string)))
}

fn check_path(path: &str) -> Result<(), VaultError> {
    let bad = |why: &str| Err(VaultError::BadRequest(format!("path refused: {why}")));
    if !path.starts_with('/') {
        return bad("it must start with /");
    }
    if !path.bytes().all(|b| b.is_ascii_graphic()) {
        return bad("only printable ASCII, no spaces");
    }
    if path.contains('\\') {
        return bad("no backslashes");
    }
    if path.contains("//") {
        return bad("no empty segments");
    }
    // Security audit run 1, lead 2: an upstream that decodes twice, or drops `;` parameters
    // before resolving dot segments (`/v1/public/..;/admin`), would route outside the rule's
    // prefix. The rule is matched on the vault's view of the path, so these forms are refused.
    if path.contains(';') {
        return bad("no ; path parameters (a server may drop them and resolve what's left, like ..;)");
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%25") {
        return bad("no %25 (an encoded %, which double-encodes what follows)");
    }
    for encoded in ["%2f", "%5c", "%2e", "%00", "%3b"] {
        if lower.contains(encoded) {
            return bad("no encoded slash, backslash, dot, semicolon or NUL");
        }
    }
    // IIS's `%u002e` is another way to write a dot (or anything else); no API path needs it.
    if lower.contains("%u") {
        return bad("no %u escapes (IIS's other encoding, like %u002e for a dot)");
    }
    // Overlong UTF-8 (`%c0%ae` is a dot to a lenient decoder) and any other bytes that aren't
    // UTF-8 once decoded: a legitimate path's escapes always decode to valid UTF-8.
    let Ok(decoded) = String::from_utf8(percent_decode(path)) else {
        return bad("its escapes must decode to valid UTF-8 (no overlong forms like %c0%ae)");
    };
    if decoded.split('/').any(is_dot_segment) {
        return bad("no . or .. segments, in any encoding");
    }
    Ok(())
}

/// Whether a decoded path segment is `.` or `..`, or becomes one for a server that folds Unicode
/// (NFKC). Every character whose NFKC form is only dots: `.`, fullwidth `．` (U+FF0E), one dot
/// leader `․` (U+2024) and small `﹒` (U+FE52) fold to one; two dot leader `‥` (U+2025) and the
/// vertical `︰` (U+FE30) to two. The segment is refused when it is made only of these and folds
/// to one or two dots. There is no `%25` by now, so one decoding is what any server sees,
/// however many times it decodes.
fn is_dot_segment(segment: &str) -> bool {
    let mut dots = 0usize;
    for c in segment.chars() {
        dots += match c {
            '.' | '\u{FF0E}' | '\u{2024}' | '\u{FE52}' => 1,
            '\u{2025}' | '\u{FE30}' => 2,
            _ => return false,
        };
        if dots > 2 {
            return false;
        }
    }
    (1..=2).contains(&dots)
}

/// `%XX` decoded once; a `%` not followed by two hex digits stays as it is.
fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((high * 16 + low) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// A query parameter's name as a server reading it might: percent-decoded until nothing changes
/// (a few rounds at most), lower-case, with everything but letters and digits dropped, so
/// `userProject`, `user_project`, `$userProject` and `user%50roject` are all `userproject`.
pub fn normalized_param_name(name: &str) -> String {
    let mut current = name.to_string();
    for _ in 0..4 {
        let decoded = String::from_utf8_lossy(&percent_decode(&current)).into_owned();
        if decoded == current {
            break;
        }
        current = decoded;
    }
    current.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

/// Refuses a query that names a parameter in `refused` (normalized names, as
/// `normalized_param_name` gives): another credential or billed project the upstream would read
/// from the query, the way it reads a refused header (security audit run 1, lead 3). Parameters
/// are split on `&` and `;`. The refusal names the parameter, never its value.
pub fn check_query_params(query: Option<&str>, refused: &[&str], whose: &str) -> Result<(), VaultError> {
    match query.and_then(|query| first_named(query, refused)) {
        Some(normalized) => Err(VaultError::RuleMismatch(format!(
            "query parameter {normalized:?} isn't allowed for {whose}: it names another credential or billed project"
        ))),
        None => Ok(()),
    }
}

/// The first parameter of `text` (a query or a form body, split on `&` and `;`) whose normalized
/// name is in `refused`, normalized.
fn first_named(text: &str, refused: &[&str]) -> Option<String> {
    text.split(['&', ';'])
        .map(|param| normalized_param_name(param.split_once('=').map_or(param, |(name, _)| name)))
        .find(|normalized| refused.contains(&normalized.as_str()))
}

/// For a query rule (#8940): refuses a request that already names the key's parameter, in any
/// spelling or encoding (`normalized_param_name`), in its query or its body read as form fields
/// (a server such as Namecheap's reads a POST's form fields as it reads the query), and a
/// multipart form body, whose field names this doesn't read. The vault adds the parameter
/// itself; a caller's copy could take its place on a server that reads the first or the last.
/// Refusals name the parameter, never a value.
/// For a header rule, nothing to check.
pub fn check_key_param(
    rule: &ProxyRule,
    query: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), VaultError> {
    let Some(param) = &rule.query_param else { return Ok(()) };
    let normalized = normalized_param_name(param);
    let refused = [normalized.as_str()];
    let taken = |place: &str| {
        VaultError::RuleMismatch(format!(
            "{place} names {normalized:?}, the key's own parameter (in some spelling); the vault adds it"
        ))
    };
    if query.is_some_and(|query| first_named(query, &refused).is_some()) {
        return Err(taken("the query"));
    }
    let multipart = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && value.trim_start().to_ascii_lowercase().starts_with("multipart/")
    });
    if multipart {
        return Err(VaultError::RuleMismatch(
            "a multipart body isn't allowed with a key that goes in the query; send form fields url-encoded".into(),
        ));
    }
    // Whatever its content type says (a server may not look), and lossily: a server may read
    // a form in another character set.
    if first_named(&String::from_utf8_lossy(body), &refused).is_some() {
        return Err(taken("the body, read as form fields,"));
    }
    Ok(())
}

/// Whether `path` is under `prefix`, on whole segments: `/v1` covers `/v1` and `/v1/x`,
/// never `/v1evil`. A prefix ending in `:` names a resource's custom methods (Google's
/// `/v1internal:loadCodeAssist`): it covers one more name in the same segment, never another
/// segment (`/v1internal:x/y`) and never the bare prefix.
pub fn path_within(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if prefix.ends_with(':') {
        return path.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty() && !rest.contains('/') && !rest.contains(':'));
    }
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

/// Checks the host and port a caller named, if any, against the rule's. The rule alone decides
/// where a request goes; a caller who names a destination (core's relay passes on the URL it was
/// given) is refused when that isn't the rule's, rather than sent to the rule's host unasked.
/// The host compares case-insensitively; a port left out is 443 once either is named.
pub fn check_destination(rule: &ProxyRule, host: Option<&str>, port: Option<u16>) -> Result<(), VaultError> {
    if host.is_some_and(|host| !host.eq_ignore_ascii_case(&rule.host)) {
        return Err(VaultError::RuleMismatch("the host isn't the key's rule's host".into()));
    }
    if host.is_some() || port.is_some() {
        let port = port.unwrap_or(443);
        if port != rule.port {
            return Err(VaultError::RuleMismatch(format!("port {port} isn't the key's rule's port")));
        }
    }
    Ok(())
}

/// Checks the method and path against the rule.
pub fn check_against_rule(rule: &ProxyRule, method: &str, path: &str) -> Result<(), VaultError> {
    let method = method.to_ascii_uppercase();
    if !rule.methods.contains(&method) {
        return Err(VaultError::RuleMismatch(format!("method {method} isn't allowed for this key")));
    }
    if !path_within(&rule.path_prefix, path) {
        return Err(VaultError::RuleMismatch(format!(
            "path {path} isn't under {}",
            rule.path_prefix
        )));
    }
    Ok(())
}

/// Whether `path` is at or under `limit`, on whole segments, both already lower-case.
fn under(limit: &str, path: &str) -> bool {
    limit == "/" || path == limit || path.strip_prefix(limit).is_some_and(|rest| rest.starts_with('/'))
}

/// Checks a request against its rule's limits (#9841), after `check_path_and_query`,
/// `check_against_rule` and `check_key_param`: `path` is the checked path (no query) and
/// `query` the caller's query (without the key). Refusals are `rule_mismatch` and name the
/// limit, never a value the caller sent beyond the path.
///
/// - Paths compare on the path decoded once (the vault has refused `%25`, encoded slashes and
///   dots, and escapes that aren't UTF-8), ASCII case-insensitively, so `/API-KEYS` and
///   `/%61pi-keys` are `/api-keys`. With `deny_paths`, a path that, once decoded, has anything
///   but printable ASCII (a space, a tab, a control byte, non-ASCII) or a segment ending in `.`
///   is refused, since a server that folds Unicode, trims whitespace or strips trailing dots
///   could read it as a denied one.
/// - Each `query_values` name must be in the query exactly once, in any spelling or encoding
///   (`normalized_param_name`), spelled as the rule has it (case aside), with a value that,
///   decoded once (`+` as a space), is one of the listed ones. A body that names it, read as
///   form fields whatever its content type, and a multipart body, are refused.
pub fn check_limits(
    rule: &ProxyRule,
    path: &str,
    query: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), VaultError> {
    if !rule.has_limits() {
        return Ok(());
    }
    let mismatch = |why: String| Err(VaultError::RuleMismatch(why));
    let decoded = String::from_utf8_lossy(&percent_decode(path)).to_ascii_lowercase();
    if !rule.deny_paths.is_empty() {
        // A server may fold Unicode, trim whitespace or control bytes, or strip a trailing dot
        // before it routes, and read the path as a denied one (#9841 review: `/api-keys%20`).
        if !decoded.bytes().all(|b| b.is_ascii_graphic()) {
            return mismatch(format!(
                "path {path} has a space, a control character or non-ASCII once decoded, which this key's rule refuses"
            ));
        }
        if decoded.split('/').any(|segment| segment.ends_with('.')) {
            return mismatch(format!("path {path} has a segment ending in a dot, which this key's rule refuses"));
        }
    }
    if let Some(denied) = rule.deny_paths.iter().find(|deny| under(&deny.to_ascii_lowercase(), &decoded)) {
        return mismatch(format!("path {path} is under {denied}, which this key's rule refuses"));
    }
    if !rule.allow_paths.is_empty() && !rule.allow_paths.iter().any(|allow| under(&allow.to_ascii_lowercase(), &decoded)) {
        return mismatch(format!("path {path} isn't under any of the paths this key's rule allows"));
    }
    if rule.query_values.is_empty() {
        return Ok(());
    }
    let multipart = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && value.trim_start().to_ascii_lowercase().starts_with("multipart/")
    });
    if multipart {
        return mismatch("a multipart body isn't allowed with this key's rule; send form fields url-encoded".into());
    }
    let form = String::from_utf8_lossy(body);
    for (name, values) in &rule.query_values {
        let normalized = normalized_param_name(name);
        let refused = [normalized.as_str()];
        if first_named(&form, &refused).is_some() {
            return mismatch(format!("the body, read as form fields, names {name}; send it in the query"));
        }
        let found: Vec<(&str, &str)> = query
            .unwrap_or("")
            .split(['&', ';'])
            .filter(|param| !param.is_empty())
            .map(|param| param.split_once('=').unwrap_or((param, "")))
            .filter(|(given, _)| normalized_param_name(given) == normalized)
            .collect();
        let [(given, raw)] = found.as_slice() else {
            return mismatch(format!("the query must name {name} exactly once, with one of the values this key's rule allows"));
        };
        if !given.eq_ignore_ascii_case(name) {
            return mismatch(format!("spell the query parameter {name} as {name}, with no escapes"));
        }
        let value = String::from_utf8_lossy(&percent_decode(&raw.replace('+', " "))).into_owned();
        if !values.iter().any(|allowed| allowed.eq_ignore_ascii_case(&value)) {
            return mismatch(format!("the query's {name} isn't one of the values this key's rule allows"));
        }
    }
    Ok(())
}

/// Whether `new` lies inside `stored` (#9841, `narrow_rule`): it can only take authority away.
/// Same host, port and key placement; methods a subset; path prefix at or under the stored one;
/// every request `new`'s path limits let through, the stored ones let through too; every stored
/// `query_values` name kept with a subset of its values. Refuses with `not_narrower`, saying why.
pub fn check_narrower(stored: &ProxyRule, new: &ProxyRule) -> Result<(), VaultError> {
    let wider = |why: String| Err(VaultError::NotNarrower(why));
    if new.host != stored.host || new.port != stored.port {
        return wider("the host and port must stay the same".into());
    }
    if new.placement() != stored.placement() {
        return wider(format!("the key must go where it goes now ({})", stored.describe_placement()));
    }
    if let Some(method) = new.methods.iter().find(|method| !stored.methods.contains(method)) {
        return wider(format!("method {method} isn't allowed now"));
    }
    // A prefix ending in `:` covers one more name in its segment (`path_within`); a longer one
    // without the colon would reach below it, so such a prefix stays as it is.
    let prefix_inside = if stored.path_prefix.ends_with(':') {
        new.path_prefix == stored.path_prefix
    } else {
        new.path_prefix == stored.path_prefix || path_within(&stored.path_prefix, &new.path_prefix)
    };
    if !prefix_inside {
        return wider(format!("the path {} isn't at or under {}", new.path_prefix, stored.path_prefix));
    }
    let lower = |paths: &[String]| paths.iter().map(|path| path.to_ascii_lowercase()).collect::<Vec<_>>();
    let (stored_allow, new_allow) = (lower(&stored.allow_paths), lower(&new.allow_paths));
    if !stored_allow.is_empty() {
        if new_allow.is_empty() {
            return wider("the rule allows only some paths now; keep allow_paths".into());
        }
        if let Some(path) = new_allow.iter().find(|path| !stored_allow.iter().any(|allow| under(allow, path))) {
            return wider(format!("allow_paths: {path} isn't under a path the rule allows now"));
        }
    }
    // A stored deny entry still holds when every path under it that the new prefix reaches is
    // denied: the entry itself (when it is under the prefix), or the whole prefix (when the
    // prefix is under it), is under a new deny entry. One apart from the prefix needs nothing.
    let new_deny = lower(&new.deny_paths);
    let new_prefix = new.path_prefix.to_ascii_lowercase();
    for denied in lower(&stored.deny_paths) {
        let reached = if path_within(&new_prefix, &denied) {
            Some(denied.as_str())
        } else if under(&denied, &new_prefix) {
            Some(new_prefix.as_str())
        } else {
            None
        };
        if let Some(reached) = reached {
            if !new_deny.iter().any(|deny| under(deny, reached)) {
                return wider(format!("deny_paths: {denied} must stay denied"));
            }
        }
    }
    for (name, values) in &stored.query_values {
        let Some((_, kept)) = new.query_values.iter().find(|(given, _)| given.eq_ignore_ascii_case(name)) else {
            return wider(format!("query_values: keep {name}"));
        };
        if let Some(value) = kept.iter().find(|value| !values.iter().any(|allowed| allowed.eq_ignore_ascii_case(value))) {
            return wider(format!("query_values: {value:?} isn't a value {name} may have now"));
        }
    }
    Ok(())
}

/// Checks the agent's headers: valid names and values, and none that could clash with the key
/// or with how the vault sends the request (R9).
pub fn check_agent_headers(
    rule: &ProxyRule,
    headers: &[(String, String)],
) -> Result<Vec<(String, String)>, VaultError> {
    check_caller_headers(&rule.set_headers(), &[], headers)
}

/// Checks a caller's headers for a request the vault sends with a credential (R9, R39): valid
/// names and values, none of the headers the vault sets (`set`), none of `extra_refused`, and
/// none that could change how the request is sent or routed. Names come back lower-case, in the
/// caller's order; a name may repeat.
pub fn check_caller_headers(
    set: &[&str],
    extra_refused: &[&str],
    headers: &[(String, String)],
) -> Result<Vec<(String, String)>, VaultError> {
    if headers.len() > 64 {
        return Err(VaultError::BadRequest("too many headers".into()));
    }
    let mut checked = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if !is_token(&lower) {
            return Err(VaultError::BadRequest(format!("bad header name {name:?}")));
        }
        if set.contains(&lower.as_str())
            || extra_refused.contains(&lower.as_str())
            || REFUSED_HEADERS.contains(&lower.as_str())
            || lower.starts_with("x-forwarded-")
            || lower.starts_with("proxy-")
        {
            return Err(VaultError::HeaderNotAllowed(lower));
        }
        if OVERRIDE_HEADERS.contains(&lower.as_str()) {
            return Err(VaultError::HeaderNotAllowed(format!(
                "{lower} (a method, URL or host override, which could take the call outside the rule)"
            )));
        }
        if value.len() > 8192 || value.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(VaultError::BadRequest(format!("bad value for header {lower}")));
        }
        checked.push((lower, value.clone()));
    }
    Ok(checked)
}

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
