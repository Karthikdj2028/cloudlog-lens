use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DESKTOP_TOKEN_BYTES: usize = 32;
#[allow(dead_code)]
pub const DESKTOP_TOKEN_HEADER: &str = "X-CloudLog-Token";
pub const MAX_JOBS_LIMIT: u16 = 200;
pub const MAX_FINDINGS_OR_EVENTS_LIMIT: u16 = 500;
pub const MAX_OFFSET: u32 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    RngFailure(String),
    Validation(String),
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngFailure(msg) => write!(f, "entropy generation failed: {msg}"),
            Self::Validation(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for SecurityError {}

/// Ephemeral per-launch secret held exclusively in Rust-managed state.
///
/// Intentionally does not implement `Serialize` or `Deserialize` and redacts
/// its value in `Debug` output so it cannot leak through IPC or logs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DesktopToken {
    value: String,
}

impl fmt::Debug for DesktopToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DesktopToken([REDACTED])")
    }
}

impl DesktopToken {
    /// Generate a 32-byte (256-bit) cryptographically random hex token using OS entropy.
    pub fn generate() -> Result<Self, SecurityError> {
        let mut raw = [0u8; DESKTOP_TOKEN_BYTES];
        getrandom::fill(&mut raw).map_err(|err| SecurityError::RngFailure(err.to_string()))?;
        let mut encoded = String::with_capacity(DESKTOP_TOKEN_BYTES * 2);
        for byte in raw {
            encoded.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
            encoded.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
        }
        raw.zeroize();
        Ok(Self { value: encoded })
    }

    #[allow(dead_code)]
    pub fn byte_len(&self) -> usize {
        self.value.len() / 2
    }

    /// Constant-time comparison against a candidate token.
    #[allow(dead_code)]
    pub fn verify(&self, candidate: &str) -> bool {
        let expected = self.value.as_bytes();
        let provided = candidate.as_bytes();
        expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
    }

    #[allow(dead_code)]
    pub(crate) fn as_header_value(&self) -> &str {
        &self.value
    }
}

pub struct DesktopSecurityState {
    token: DesktopToken,
}

impl fmt::Debug for DesktopSecurityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopSecurityState")
            .field("token", &self.token)
            .finish()
    }
}

impl DesktopSecurityState {
    pub fn new() -> Result<Self, SecurityError> {
        Ok(Self {
            token: DesktopToken::generate()?,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn token(&self) -> &DesktopToken {
        &self.token
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadFormat {
    Apache,
    Nginx,
    Jsonl,
}

impl UploadFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apache => "apache",
            Self::Nginx => "nginx",
            Self::Jsonl => "jsonl",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedApiRequest {
    pub method: HttpMethod,
    pub path: String,
    pub query: Option<String>,
}

impl ValidatedApiRequest {
    #[allow(dead_code)]
    pub fn relative_uri(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.path, q),
            None => self.path.clone(),
        }
    }
}

pub fn is_valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Validate and normalize an API request against the strict M6 allowlist.
pub fn validate_api_request(
    method: HttpMethod,
    raw_path: &str,
) -> Result<ValidatedApiRequest, SecurityError> {
    if raw_path.is_empty() {
        return Err(SecurityError::Validation(
            "request path cannot be empty".into(),
        ));
    }
    if raw_path
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SecurityError::Validation(
            "request path contains invalid whitespace or control characters".into(),
        ));
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("://")
        || raw_path.starts_with("//")
        || lower.starts_with("http:")
        || lower.starts_with("https:")
    {
        return Err(SecurityError::Validation(
            "absolute URLs and arbitrary hosts are forbidden".into(),
        ));
    }
    if raw_path.contains('#') {
        return Err(SecurityError::Validation(
            "URL fragments are not permitted".into(),
        ));
    }
    if raw_path.contains("..")
        || raw_path.contains('\\')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return Err(SecurityError::Validation(
            "path traversal sequences are forbidden".into(),
        ));
    }
    if !raw_path.starts_with("/api/v1/") {
        return Err(SecurityError::Validation(
            "request path must target /api/v1/".into(),
        ));
    }

    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => {
            if q.is_empty() || q.contains('?') {
                return Err(SecurityError::Validation("malformed query string".into()));
            }
            (p, Some(q))
        }
        None => (raw_path, None),
    };

    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        (HttpMethod::Get, ["api", "v1", "dashboard", "summary"]) => {
            if query.is_some() {
                return Err(SecurityError::Validation(
                    "unexpected query parameters on /api/v1/dashboard/summary".into(),
                ));
            }
            Ok(ValidatedApiRequest {
                method,
                path: path.to_string(),
                query: None,
            })
        }
        (HttpMethod::Get, ["api", "v1", "jobs"]) => {
            let normalized = validate_pagination_query(query, MAX_JOBS_LIMIT, false)?;
            Ok(ValidatedApiRequest {
                method,
                path: path.to_string(),
                query: normalized,
            })
        }
        (HttpMethod::Get, ["api", "v1", "findings"]) => {
            let normalized = validate_pagination_query(query, MAX_FINDINGS_OR_EVENTS_LIMIT, false)?;
            Ok(ValidatedApiRequest {
                method,
                path: path.to_string(),
                query: normalized,
            })
        }
        (HttpMethod::Get, ["api", "v1", "jobs", job_id, "events"])
        | (HttpMethod::Get, ["api", "v1", "jobs", job_id, "findings"]) => {
            if !is_valid_uuid(job_id) {
                return Err(SecurityError::Validation("invalid job_id UUID".into()));
            }
            let normalized = validate_pagination_query(query, MAX_FINDINGS_OR_EVENTS_LIMIT, true)?;
            Ok(ValidatedApiRequest {
                method,
                path: path.to_string(),
                query: normalized,
            })
        }
        (HttpMethod::Post, ["api", "v1", "jobs", "upload"]) => {
            let normalized = validate_upload_query(query)?;
            Ok(ValidatedApiRequest {
                method,
                path: path.to_string(),
                query: Some(normalized),
            })
        }
        _ => Err(SecurityError::Validation(
            "method or route is not in the desktop allowlist".into(),
        )),
    }
}

fn validate_pagination_query(
    query: Option<&str>,
    max_limit: u16,
    allow_offset: bool,
) -> Result<Option<String>, SecurityError> {
    let Some(raw) = query else {
        return Ok(None);
    };
    let mut seen = HashSet::new();
    let mut pairs = Vec::new();
    for part in raw.split('&') {
        let (key, val) = part
            .split_once('=')
            .ok_or_else(|| SecurityError::Validation("malformed query parameter".into()))?;
        if !seen.insert(key) {
            return Err(SecurityError::Validation(
                "duplicate query parameter".into(),
            ));
        }
        match key {
            "limit" => {
                let limit: u16 = val
                    .parse()
                    .map_err(|_| SecurityError::Validation("invalid limit parameter".into()))?;
                if limit < 1 || limit > max_limit {
                    return Err(SecurityError::Validation(format!(
                        "limit must be between 1 and {max_limit}"
                    )));
                }
                pairs.push(format!("limit={limit}"));
            }
            "offset" if allow_offset => {
                let offset: u32 = val
                    .parse()
                    .map_err(|_| SecurityError::Validation("invalid offset parameter".into()))?;
                if offset > MAX_OFFSET {
                    return Err(SecurityError::Validation(format!(
                        "offset must not exceed {MAX_OFFSET}"
                    )));
                }
                pairs.push(format!("offset={offset}"));
            }
            _ => {
                return Err(SecurityError::Validation(format!(
                    "unexpected query parameter: {key}"
                )));
            }
        }
    }
    Ok(Some(pairs.join("&")))
}

fn validate_upload_query(query: Option<&str>) -> Result<String, SecurityError> {
    let raw = query.ok_or_else(|| {
        SecurityError::Validation("upload requires format query parameter".into())
    })?;
    let (key, val) = raw
        .split_once('=')
        .ok_or_else(|| SecurityError::Validation("malformed upload query".into()))?;
    if key != "format" || raw.contains('&') {
        return Err(SecurityError::Validation(
            "upload accepts only the format query parameter".into(),
        ));
    }
    match val {
        "apache" | "nginx" | "jsonl" => Ok(format!("format={val}")),
        _ => Err(SecurityError::Validation(
            "unsupported upload format; expected apache, nginx, or jsonl".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_UUID: &str = "11111111-1111-4111-8111-111111111111";

    #[test]
    fn token_generation_has_minimum_32_random_bytes_and_debug_is_redacted() {
        let t1 = DesktopToken::generate().expect("token generation");
        let t2 = DesktopToken::generate().expect("token generation");
        assert!(t1.byte_len() >= DESKTOP_TOKEN_BYTES);
        assert_eq!(t1.as_header_value().len(), 64);
        assert_ne!(t1.as_header_value(), t2.as_header_value());

        let dbg = format!("{t1:?}");
        assert_eq!(dbg, "DesktopToken([REDACTED])");
        assert!(!dbg.contains(t1.as_header_value()));

        let state = DesktopSecurityState::new().expect("state init");
        assert!(!format!("{state:?}").contains(state.token().as_header_value()));
    }

    #[test]
    fn token_constant_time_verification_accepts_exact_and_rejects_mismatches() {
        let token = DesktopToken::generate().expect("token");
        let secret = token.as_header_value().to_string();
        assert!(token.verify(&secret));
        assert!(!token.verify("wrong-token"));
        let mut tampered = secret.clone();
        tampered.pop();
        tampered.push(if secret.ends_with('0') { '1' } else { '0' });
        assert!(!token.verify(&tampered));
    }

    #[test]
    fn valid_allowlisted_routes_pass() {
        let summary = validate_api_request(HttpMethod::Get, "/api/v1/dashboard/summary").unwrap();
        assert_eq!(summary.relative_uri(), "/api/v1/dashboard/summary");

        let jobs = validate_api_request(HttpMethod::Get, "/api/v1/jobs?limit=100").unwrap();
        assert_eq!(jobs.relative_uri(), "/api/v1/jobs?limit=100");

        let findings = validate_api_request(HttpMethod::Get, "/api/v1/findings?limit=200").unwrap();
        assert_eq!(findings.relative_uri(), "/api/v1/findings?limit=200");

        let events = validate_api_request(
            HttpMethod::Get,
            &format!("/api/v1/jobs/{VALID_UUID}/events?limit=200&offset=0"),
        )
        .unwrap();
        assert_eq!(
            events.relative_uri(),
            format!("/api/v1/jobs/{VALID_UUID}/events?limit=200&offset=0")
        );

        let job_findings = validate_api_request(
            HttpMethod::Get,
            &format!("/api/v1/jobs/{VALID_UUID}/findings?limit=200"),
        )
        .unwrap();
        assert_eq!(
            job_findings.relative_uri(),
            format!("/api/v1/jobs/{VALID_UUID}/findings?limit=200")
        );

        for fmt in ["apache", "nginx", "jsonl"] {
            let up = validate_api_request(
                HttpMethod::Post,
                &format!("/api/v1/jobs/upload?format={fmt}"),
            )
            .unwrap();
            assert_eq!(
                up.relative_uri(),
                format!("/api/v1/jobs/upload?format={fmt}")
            );
        }
    }

    #[test]
    fn unsupported_methods_and_routes_are_rejected() {
        assert!(validate_api_request(HttpMethod::Post, "/api/v1/dashboard/summary").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/jobs/upload?format=jsonl").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/health").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/admin/secret").is_err());
    }

    #[test]
    fn absolute_urls_and_arbitrary_hosts_are_rejected() {
        for bad in [
            "http://127.0.0.1:8001/api/v1/jobs",
            "https://example.com/api/v1/jobs",
            "//evil.example/api/v1/jobs",
        ] {
            assert!(validate_api_request(HttpMethod::Get, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn traversal_and_malformed_paths_are_rejected() {
        for bad in [
            "/api/v1/jobs/../findings",
            "/api/v1/jobs/%2e%2e/findings",
            "/api/v1/jobs/%2E%2E/findings",
            "/api/v1/jobs/..\\findings",
            "/api/v1/jobs#fragment",
            "/api/v1/jobs?limit=10?extra=1",
            "",
        ] {
            assert!(validate_api_request(HttpMethod::Get, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unexpected_query_params_and_pagination_bounds_are_enforced() {
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/dashboard/summary?a=1").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/jobs?foo=bar").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/jobs?limit=0").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/jobs?limit=201").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/findings?limit=501").is_err());
        assert!(validate_api_request(HttpMethod::Get, "/api/v1/jobs?limit=10&limit=20").is_err());
        assert!(validate_api_request(HttpMethod::Post, "/api/v1/jobs/upload?format=xml").is_err());
        assert!(
            validate_api_request(HttpMethod::Post, "/api/v1/jobs/upload?format=jsonl&extra=1")
                .is_err()
        );
    }

    #[test]
    fn job_id_validation_rejects_non_uuid_values() {
        for bad_id in [
            "not-a-uuid",
            "../etc",
            "11111111-1111-4111-8111-11111111111z",
        ] {
            assert!(validate_api_request(
                HttpMethod::Get,
                &format!("/api/v1/jobs/{bad_id}/events?limit=10")
            )
            .is_err());
        }
    }

    #[test]
    fn token_zeroize_clears_backing_storage_bytes() {
        let mut token = DesktopToken::generate().expect("token");
        let original = token.as_header_value().to_string();
        assert_eq!(token.byte_len(), DESKTOP_TOKEN_BYTES);
        assert!(token.verify(&original));

        token.zeroize();
        assert_eq!(token.byte_len(), 0);
        assert!(!token.verify(&original));
    }

    #[test]
    fn tauri_config_separates_production_and_development_csp() {
        let raw = include_str!("../tauri.conf.json");
        let parsed: serde_json::Value = serde_json::from_str(raw).expect("valid tauri.conf.json");
        let security = &parsed["app"]["security"];
        let prod_csp = security["csp"].as_str().expect("prod csp");
        let dev_csp = security["devCsp"].as_str().expect("devCsp");

        assert!(prod_csp.contains("ipc:"));
        assert!(prod_csp.contains("http://ipc.localhost"));
        assert!(!prod_csp.contains("ipc://localhost"));
        assert!(!prod_csp.contains("127.0.0.1:5173"));
        assert!(!prod_csp.contains("ws://"));
        assert!(!prod_csp.contains('*'));

        assert!(dev_csp.contains("ipc:"));
        assert!(dev_csp.contains("http://ipc.localhost"));
        assert!(!dev_csp.contains("ipc://localhost"));
        assert!(dev_csp.contains("http://127.0.0.1:5173"));
        assert!(dev_csp.contains("ws://127.0.0.1:5173"));
        assert!(!dev_csp.contains('*'));
    }
}
