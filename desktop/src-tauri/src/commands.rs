use std::sync::Arc;

use serde::Serialize;
use tauri::http::HeaderMap;
use tauri::ipc::{InvokeBody, Request};
use tauri::State;

use crate::security::{validate_api_request, DesktopSecurityState, HttpMethod, UploadFormat};
use crate::sidecar::{SidecarError, SidecarManager, MAX_UPLOAD_BYTES};

const UPLOAD_FORMAT_HEADER: &str = "x-cloudlog-format";
const UPLOAD_FILENAME_HEADER: &str = "x-cloudlog-filename";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IpcError {
    pub code: &'static str,
    pub message: String,
}

fn validation_error(message: impl ToString) -> IpcError {
    IpcError {
        code: "validation_error",
        message: message.to_string(),
    }
}

fn map_sidecar_error(err: SidecarError) -> IpcError {
    match err {
        SidecarError::NotReady(message) => IpcError {
            code: "backend_not_connected",
            message,
        },
        SidecarError::HttpError { message, .. } => IpcError {
            code: "backend_request_failed",
            message,
        },
        other => IpcError {
            code: "backend_unavailable",
            message: other.to_string(),
        },
    }
}

#[tauri::command]
pub async fn get_dashboard_summary(
    security: State<'_, DesktopSecurityState>,
    sidecar: State<'_, Arc<SidecarManager>>,
) -> Result<serde_json::Value, IpcError> {
    sidecar
        .forward_get(&security, "/api/v1/dashboard/summary")
        .await
        .map_err(map_sidecar_error)
}

#[tauri::command]
pub async fn list_jobs(
    security: State<'_, DesktopSecurityState>,
    sidecar: State<'_, Arc<SidecarManager>>,
    limit: Option<u16>,
) -> Result<serde_json::Value, IpcError> {
    let path = match limit {
        Some(value) => format!("/api/v1/jobs?limit={value}"),
        None => "/api/v1/jobs".to_string(),
    };
    validate_api_request(HttpMethod::Get, &path).map_err(validation_error)?;
    sidecar
        .forward_get(&security, &path)
        .await
        .map_err(map_sidecar_error)
}

#[tauri::command]
pub async fn list_findings(
    security: State<'_, DesktopSecurityState>,
    sidecar: State<'_, Arc<SidecarManager>>,
    limit: Option<u16>,
) -> Result<serde_json::Value, IpcError> {
    let path = match limit {
        Some(value) => format!("/api/v1/findings?limit={value}"),
        None => "/api/v1/findings".to_string(),
    };
    validate_api_request(HttpMethod::Get, &path).map_err(validation_error)?;
    sidecar
        .forward_get(&security, &path)
        .await
        .map_err(map_sidecar_error)
}

#[tauri::command]
pub async fn list_job_events(
    security: State<'_, DesktopSecurityState>,
    sidecar: State<'_, Arc<SidecarManager>>,
    job_id: String,
    limit: Option<u16>,
    offset: Option<u32>,
) -> Result<serde_json::Value, IpcError> {
    let path = build_job_subresource_path(&job_id, "events", limit, offset);
    validate_api_request(HttpMethod::Get, &path).map_err(validation_error)?;
    sidecar
        .forward_get(&security, &path)
        .await
        .map_err(map_sidecar_error)
}

#[tauri::command]
pub async fn list_job_findings(
    security: State<'_, DesktopSecurityState>,
    sidecar: State<'_, Arc<SidecarManager>>,
    job_id: String,
    limit: Option<u16>,
    offset: Option<u32>,
) -> Result<serde_json::Value, IpcError> {
    let path = build_job_subresource_path(&job_id, "findings", limit, offset);
    validate_api_request(HttpMethod::Get, &path).map_err(validation_error)?;
    sidecar
        .forward_get(&security, &path)
        .await
        .map_err(map_sidecar_error)
}

#[tauri::command]
pub async fn upload_log(
    security: State<'_, DesktopSecurityState>,
    sidecar: State<'_, Arc<SidecarManager>>,
    request: Request<'_>,
) -> Result<serde_json::Value, IpcError> {
    let (format, filename, bytes) = parse_upload_request(request.headers(), request.body())?;
    let path = format!("/api/v1/jobs/upload?format={}", format.as_str());
    validate_api_request(HttpMethod::Post, &path).map_err(validation_error)?;
    sidecar
        .forward_upload(&security, &path, filename, bytes)
        .await
        .map_err(map_sidecar_error)
}

fn parse_upload_request(
    headers: &HeaderMap,
    body: &InvokeBody,
) -> Result<(UploadFormat, String, Vec<u8>), IpcError> {
    if let Some(ct) = headers.get("content-type") {
        let ct_str = ct
            .to_str()
            .map_err(|_| validation_error("Invalid upload content-type header"))?;
        if !ct_str.eq_ignore_ascii_case("application/octet-stream") {
            return Err(validation_error(
                "Upload request must use application/octet-stream binary IPC",
            ));
        }
    }

    for name in headers.keys() {
        let lower = name.as_str();
        if lower.starts_with("x-cloudlog-")
            && lower != UPLOAD_FORMAT_HEADER
            && lower != UPLOAD_FILENAME_HEADER
        {
            return Err(validation_error("Unexpected upload metadata header"));
        }
    }

    let format = parse_single_header(headers, UPLOAD_FORMAT_HEADER)?;
    let format = match format.as_str() {
        "apache" => UploadFormat::Apache,
        "nginx" => UploadFormat::Nginx,
        "jsonl" => UploadFormat::Jsonl,
        _ => {
            return Err(validation_error(
                "Upload format must be one of: apache, nginx, jsonl",
            ))
        }
    };

    let raw_filename = parse_single_header(headers, UPLOAD_FILENAME_HEADER)?;
    let filename = sanitize_upload_filename(&raw_filename)?;

    let bytes = match body {
        InvokeBody::Raw(raw) => raw,
        InvokeBody::Json(_) => {
            return Err(validation_error(
                "Upload body must be raw binary bytes, not JSON",
            ))
        }
    };

    if bytes.is_empty() {
        return Err(validation_error("The uploaded file is empty"));
    }
    if bytes.len() > MAX_UPLOAD_BYTES {
        return Err(validation_error("Upload exceeds the 100 MiB size limit"));
    }

    Ok((format, filename, bytes.clone()))
}

fn parse_single_header(headers: &HeaderMap, name: &str) -> Result<String, IpcError> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .ok_or_else(|| validation_error(format!("Missing required metadata header: {name}")))?;
    if values.next().is_some() {
        return Err(validation_error(format!(
            "Duplicate metadata header: {name}"
        )));
    }
    first
        .to_str()
        .map(str::to_string)
        .map_err(|_| validation_error(format!("Invalid metadata header encoding: {name}")))
}

fn percent_decode_utf8(input: &str) -> Result<String, IpcError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(validation_error("Malformed percent-encoded filename"));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| validation_error("Malformed percent-encoded filename"))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| validation_error("Malformed percent-encoded filename"))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| validation_error("Filename is not valid UTF-8"))
}

fn sanitize_upload_filename(raw: &str) -> Result<String, IpcError> {
    let decoded = percent_decode_utf8(raw)?;
    let basename = decoded.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if basename.is_empty()
        || basename == "."
        || basename == ".."
        || basename.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(validation_error("A valid filename is required"));
    }
    if basename.len() > 255 {
        return Err(validation_error("Filename is too long"));
    }
    Ok(basename.to_string())
}

fn build_job_subresource_path(
    job_id: &str,
    subresource: &str,
    limit: Option<u16>,
    offset: Option<u32>,
) -> String {
    let mut query = Vec::new();
    if let Some(value) = limit {
        query.push(format!("limit={value}"));
    }
    if let Some(value) = offset {
        query.push(format!("offset={value}"));
    }
    if query.is_empty() {
        format!("/api/v1/jobs/{job_id}/{subresource}")
    } else {
        format!("/api/v1/jobs/{job_id}/{subresource}?{}", query.join("&"))
    }
}

#[cfg(test)]
mod tests {
    use tauri::http::HeaderValue;

    use super::*;

    fn upload_headers(format: &str, filename: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            UPLOAD_FORMAT_HEADER,
            HeaderValue::from_str(format).expect("header"),
        );
        headers.insert(
            UPLOAD_FILENAME_HEADER,
            HeaderValue::from_str(filename).expect("header"),
        );
        headers
    }

    #[test]
    fn parse_upload_request_rejects_json_body_and_unexpected_metadata() {
        let headers = upload_headers("jsonl", "events.jsonl");
        let err = parse_upload_request(&headers, &InvokeBody::Json(serde_json::json!({"a": 1})))
            .unwrap_err();
        assert_eq!(err.code, "validation_error");

        let mut bad_headers = upload_headers("jsonl", "events.jsonl");
        bad_headers.insert("x-cloudlog-token", HeaderValue::from_static("leak"));
        let err = parse_upload_request(&bad_headers, &InvokeBody::Raw(vec![1, 2, 3])).unwrap_err();
        assert_eq!(err.code, "validation_error");

        let mut bad_ct = upload_headers("jsonl", "events.jsonl");
        bad_ct.insert("content-type", HeaderValue::from_static("application/json"));
        let err = parse_upload_request(&bad_ct, &InvokeBody::Raw(vec![1, 2, 3])).unwrap_err();
        assert_eq!(err.code, "validation_error");
    }

    #[test]
    fn parse_upload_request_validates_format_filename_and_size_limit() {
        let err = parse_upload_request(
            &upload_headers("yaml", "events.yaml"),
            &InvokeBody::Raw(vec![1]),
        )
        .unwrap_err();
        assert_eq!(err.code, "validation_error");

        let err = parse_upload_request(&upload_headers("jsonl", ".."), &InvokeBody::Raw(vec![1]))
            .unwrap_err();
        assert_eq!(err.code, "validation_error");

        let err = parse_upload_request(
            &upload_headers("jsonl", "events.jsonl"),
            &InvokeBody::Raw(Vec::new()),
        )
        .unwrap_err();
        assert_eq!(err.code, "validation_error");

        let oversized = vec![b'a'; MAX_UPLOAD_BYTES + 1];
        let err = parse_upload_request(
            &upload_headers("jsonl", "events.jsonl"),
            &InvokeBody::Raw(oversized),
        )
        .unwrap_err();
        assert_eq!(err.code, "validation_error");

        let (fmt, name, bytes) = parse_upload_request(
            &upload_headers("apache", "..%2F..%2Fvar%2Flog%2Faccess%20log.txt"),
            &InvokeBody::Raw(b"hello".to_vec()),
        )
        .expect("valid upload");
        assert_eq!(fmt, UploadFormat::Apache);
        assert_eq!(name, "access log.txt");
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn ipc_error_serializes_cleanly_without_secrets() {
        let state = DesktopSecurityState::new().expect("state");
        let err = validation_error("invalid job_id UUID");
        let json = serde_json::to_string(&err).expect("serialize");
        assert!(!json.contains(state.token().as_header_value()));
    }

    #[test]
    fn desktop_token_is_not_exposed_and_command_paths_validate() {
        assert!(validate_api_request(
            HttpMethod::Get,
            &build_job_subresource_path("bad", "events", Some(10), None)
        )
        .is_err());
        assert!(validate_api_request(
            HttpMethod::Get,
            &build_job_subresource_path(
                "11111111-1111-4111-8111-111111111111",
                "events",
                Some(10),
                Some(0)
            )
        )
        .is_ok());
    }
}
