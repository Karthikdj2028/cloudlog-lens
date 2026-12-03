use std::fmt;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(test)]
use std::sync::Arc;
use std::sync::{mpsc, Condvar, Mutex};
use std::time::{Duration, Instant};

use reqwest::redirect::Policy;
use zeroize::{Zeroize, Zeroizing};

use crate::security::{
    validate_api_request, DesktopSecurityState, HttpMethod, DESKTOP_TOKEN_HEADER,
};

pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
pub const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(3);
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_UPLOAD_BYTES: usize = 100 * 1024 * 1024;
const MAX_DIAGNOSTIC_LINE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarPhase {
    Stopped,
    Starting,
    Ready { port: u16 },
    Stopping,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarError {
    ExecutableNotFound(String),
    SpawnFailed(String),
    ProtocolError(String),
    StartupExitedEarly(String),
    StartupTimeout,
    NotReady(String),
    HttpError { status: u16, message: String },
    TransportError(String),
    ResponseTooLarge,
}

impl fmt::Display for SidecarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExecutableNotFound(msg)
            | Self::SpawnFailed(msg)
            | Self::ProtocolError(msg)
            | Self::StartupExitedEarly(msg)
            | Self::NotReady(msg)
            | Self::TransportError(msg) => f.write_str(msg),
            Self::StartupTimeout => f.write_str("Desktop backend sidecar timed out during startup"),
            Self::HttpError { status, message } => write!(f, "{message} ({status})"),
            Self::ResponseTooLarge => f.write_str("Backend response exceeded size limit"),
        }
    }
}

impl std::error::Error for SidecarError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarLaunchSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub pythonpath: Option<String>,
    pub path_env: Option<String>,
}

fn venv_python_path(root: &Path) -> PathBuf {
    if cfg!(windows) {
        root.join(".venv").join("Scripts").join("python.exe")
    } else {
        root.join(".venv").join("bin").join("python")
    }
}

fn bundled_sidecar_binary_name() -> &'static str {
    if cfg!(windows) {
        "cloudlog-backend.exe"
    } else {
        "cloudlog-backend"
    }
}

fn join_pythonpath(paths: &[&Path]) -> Result<String, SidecarError> {
    std::env::join_paths(paths)
        .map(|os| os.to_string_lossy().into_owned())
        .map_err(|_| SidecarError::ExecutableNotFound("Could not construct PYTHONPATH".into()))
}

/// Resolve the sidecar executable without relying on the current working directory.
pub fn resolve_sidecar_command() -> Result<SidecarLaunchSpec, SidecarError> {
    if cfg!(debug_assertions) {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| {
                SidecarError::ExecutableNotFound("Could not resolve repository root".into())
            })?;
        let backend_dir = repo_root.join("backend");
        let engine_src = repo_root.join("engine").join("src");
        let pythonpath = join_pythonpath(&[&backend_dir, &engine_src])?;

        let program = if let Some(explicit) = std::env::var_os("CLOUDLOG_PYTHON") {
            let candidate = PathBuf::from(explicit);
            if !candidate.is_file() {
                return Err(SidecarError::ExecutableNotFound(
                    "Configured Python executable was not found".into(),
                ));
            }
            candidate
        } else {
            let local_venv = venv_python_path(repo_root);
            let sibling_venv = repo_root
                .parent()
                .map(|p| venv_python_path(&p.join("cloudlog-lens")));
            if local_venv.is_file() {
                local_venv
            } else if let Some(sib) = sibling_venv.filter(|p| p.is_file()) {
                sib
            } else if cfg!(windows) {
                PathBuf::from("python")
            } else {
                PathBuf::from("python3")
            }
        };

        Ok(SidecarLaunchSpec {
            program,
            args: vec!["-m".into(), "app.sidecar".into()],
            pythonpath: Some(pythonpath),
            path_env: std::env::var("PATH").ok(),
        })
    } else {
        let exe = std::env::current_exe().map_err(|_| {
            SidecarError::ExecutableNotFound("Could not locate desktop executable".into())
        })?;
        let sidecar_bin = exe
            .parent()
            .ok_or_else(|| {
                SidecarError::ExecutableNotFound("Could not locate application bundle dir".into())
            })?
            .join(bundled_sidecar_binary_name());
        if !sidecar_bin.is_file() {
            return Err(SidecarError::ExecutableNotFound(
                "Bundled backend sidecar executable is not present".into(),
            ));
        }
        Ok(SidecarLaunchSpec {
            program: sidecar_bin,
            args: Vec::new(),
            pythonpath: None,
            path_env: None,
        })
    }
}

/// Build a strictly allowlisted environment for the child process.
pub fn build_sanitized_env(
    security: &DesktopSecurityState,
    data_dir: &Path,
    spec: &SidecarLaunchSpec,
) -> Vec<(String, String)> {
    let default_temp = std::env::temp_dir().to_string_lossy().into_owned();
    let mut env = vec![
        (
            "CLOUDLOG_DESKTOP_TOKEN".to_string(),
            security.token().as_header_value().to_string(),
        ),
        ("CLOUDLOG_HOST".to_string(), "127.0.0.1".to_string()),
        ("CLOUDLOG_PORT".to_string(), "0".to_string()),
        (
            "CLOUDLOG_DATA_DIR".to_string(),
            data_dir.to_string_lossy().into_owned(),
        ),
        ("PYTHONUNBUFFERED".to_string(), "1".to_string()),
    ];
    if cfg!(windows) {
        let temp_val = std::env::var("TEMP")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default_temp.clone());
        let tmp_val = std::env::var("TMP")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or(default_temp);
        env.push(("TEMP".to_string(), temp_val));
        env.push(("TMP".to_string(), tmp_val));
        for key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"] {
            if let Ok(val) = std::env::var(key) {
                if !val.is_empty() {
                    env.push((key.to_string(), val));
                }
            }
        }
    } else {
        let tmpdir = std::env::var("TMPDIR")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or(default_temp);
        env.push(("TMPDIR".to_string(), tmpdir));
    }
    if let Some(pp) = &spec.pythonpath {
        env.push(("PYTHONPATH".to_string(), pp.clone()));
    }
    if let Some(path) = &spec.path_env {
        env.push(("PATH".to_string(), path.clone()));
    }
    env
}

/// Strictly parse `CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=<1..=65535>`.
pub fn parse_readiness_line(line: &str) -> Result<u16, SidecarError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let rest = trimmed
        .strip_prefix("CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=")
        .ok_or_else(|| SidecarError::ProtocolError("Unexpected sidecar readiness format".into()))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SidecarError::ProtocolError(
            "Invalid sidecar readiness port".into(),
        ));
    }
    let port: u16 = rest
        .parse()
        .map_err(|_| SidecarError::ProtocolError("Invalid sidecar readiness port".into()))?;
    if port == 0 {
        return Err(SidecarError::ProtocolError(
            "Sidecar readiness port cannot be 0".into(),
        ));
    }
    Ok(port)
}

/// Redact any secret occurrence and truncate safely on a UTF-8 character boundary.
pub fn sanitize_diagnostic_line(line: &str, secret: &str) -> String {
    let redacted = Zeroizing::new(if secret.is_empty() {
        line.to_string()
    } else {
        line.replace(secret, "[REDACTED]")
    });
    let trimmed = redacted.trim_end_matches(['\r', '\n']);
    if trimmed.len() > MAX_DIAGNOSTIC_LINE_BYTES {
        let mut end = MAX_DIAGNOSTIC_LINE_BYTES;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    } else {
        trimmed.to_string()
    }
}

/// Continuously drain a pipe into a reusable `Zeroizing<Vec<u8>>` buffer,
/// redacting and zeroizing each line immediately after processing.
fn drain_stream_with_zeroizing<R: BufRead, F>(
    mut reader: R,
    secret: &str,
    raw_bytes: &mut Zeroizing<Vec<u8>>,
    mut on_sanitized_line: F,
) where
    F: FnMut(&str),
{
    loop {
        raw_bytes.zeroize();
        match reader.read_until(b'\n', raw_bytes) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let text = String::from_utf8_lossy(raw_bytes);
                let sanitized = Zeroizing::new(sanitize_diagnostic_line(&text, secret));
                on_sanitized_line(&sanitized);
            }
        }
    }
    raw_bytes.zeroize();
}

async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, SidecarError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(SidecarError::ResponseTooLarge);
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| SidecarError::TransportError("Failed reading backend response".into()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(SidecarError::ResponseTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownState {
    Idle,
    InProgress,
    Completed,
}

#[cfg(test)]
#[derive(Default, Clone)]
pub(crate) struct StartupHooks {
    pub on_before_spawn: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_after_spawn_before_register: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_before_health_poll: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_before_ready: Option<Arc<dyn Fn() + Send + Sync>>,
}

struct SidecarRuntime {
    phase: SidecarPhase,
    child: Option<Child>,
    shutdown_requested: bool,
    spawning: bool,
    shutdown_state: ShutdownState,
}

pub struct SidecarManager {
    runtime: Mutex<SidecarRuntime>,
    shutdown_cv: Condvar,
    http: reqwest::Client,
    #[cfg(test)]
    terminate_invocations: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    on_terminate_child: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl SidecarManager {
    pub fn new() -> Result<Self, SidecarError> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(10))
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .map_err(|err| SidecarError::TransportError(err.to_string()))?;

        Ok(Self {
            runtime: Mutex::new(SidecarRuntime {
                phase: SidecarPhase::Stopped,
                child: None,
                shutdown_requested: false,
                spawning: false,
                shutdown_state: ShutdownState::Idle,
            }),
            shutdown_cv: Condvar::new(),
            http,
            #[cfg(test)]
            terminate_invocations: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            on_terminate_child: Mutex::new(None),
        })
    }

    #[allow(dead_code)]
    pub fn phase(&self) -> SidecarPhase {
        self.runtime
            .lock()
            .map(|rt| rt.phase.clone())
            .unwrap_or_else(|_| SidecarPhase::Failed("Sidecar state lock poisoned".into()))
    }

    pub fn needs_shutdown(&self) -> bool {
        self.runtime
            .lock()
            .map(|rt| {
                rt.spawning
                    || rt.child.is_some()
                    || rt.shutdown_state == ShutdownState::InProgress
                    || matches!(
                        rt.phase,
                        SidecarPhase::Starting
                            | SidecarPhase::Ready { .. }
                            | SidecarPhase::Stopping
                    )
            })
            .unwrap_or(false)
    }

    /// Synchronously register startup intent before spawning a background startup worker.
    ///
    /// Prevents the race where `ExitRequested` runs before the worker thread starts and
    /// erroneously concludes no sidecar startup is active.
    pub fn reserve_startup(&self) -> Result<(), SidecarError> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| SidecarError::NotReady("Sidecar state lock poisoned".into()))?;
        if rt.shutdown_requested || rt.shutdown_state != ShutdownState::Idle {
            return Err(SidecarError::NotReady(
                "Sidecar startup cancelled by shutdown".into(),
            ));
        }
        match &rt.phase {
            SidecarPhase::Ready { .. } => Ok(()),
            SidecarPhase::Starting | SidecarPhase::Stopping => Err(SidecarError::NotReady(
                "Sidecar is currently transitioning state".into(),
            )),
            SidecarPhase::Stopped | SidecarPhase::Failed(_) => {
                rt.phase = SidecarPhase::Starting;
                Ok(())
            }
        }
    }

    #[allow(dead_code)]
    pub fn start(
        &self,
        security: &DesktopSecurityState,
        data_dir: &Path,
        timeout: Duration,
    ) -> Result<u16, SidecarError> {
        self.reserve_startup()?;
        self.start_reserved(security, data_dir, timeout)
    }

    fn existing_ready_port(&self) -> Option<u16> {
        self.runtime.lock().ok().and_then(|rt| {
            if !rt.shutdown_requested {
                if let SidecarPhase::Ready { port } = rt.phase {
                    return Some(port);
                }
            }
            None
        })
    }

    pub fn start_reserved(
        &self,
        security: &DesktopSecurityState,
        data_dir: &Path,
        timeout: Duration,
    ) -> Result<u16, SidecarError> {
        if let Some(port) = self.existing_ready_port() {
            return Ok(port);
        }
        if self.is_shutdown_requested() {
            self.shutdown();
            return Err(SidecarError::NotReady(
                "Sidecar startup cancelled by shutdown".into(),
            ));
        }
        let spec = match resolve_sidecar_command() {
            Ok(spec) => spec,
            Err(err) => {
                if self.is_shutdown_requested() {
                    self.shutdown();
                } else {
                    self.set_failed(&err.to_string());
                }
                return Err(err);
            }
        };
        self.start_reserved_with_spec(security, data_dir, spec, timeout)
    }

    #[cfg(test)]
    pub fn start_with_spec(
        &self,
        security: &DesktopSecurityState,
        data_dir: &Path,
        spec: SidecarLaunchSpec,
        timeout: Duration,
    ) -> Result<u16, SidecarError> {
        self.reserve_startup()?;
        self.start_reserved_with_spec(security, data_dir, spec, timeout)
    }

    pub fn start_reserved_with_spec(
        &self,
        security: &DesktopSecurityState,
        data_dir: &Path,
        spec: SidecarLaunchSpec,
        timeout: Duration,
    ) -> Result<u16, SidecarError> {
        #[cfg(test)]
        {
            self.start_reserved_with_spec_inner(
                security,
                data_dir,
                spec,
                timeout,
                &StartupHooks::default(),
            )
        }
        #[cfg(not(test))]
        {
            self.start_reserved_with_spec_inner(security, data_dir, spec, timeout)
        }
    }

    fn start_reserved_with_spec_inner(
        &self,
        security: &DesktopSecurityState,
        data_dir: &Path,
        spec: SidecarLaunchSpec,
        timeout: Duration,
        #[cfg(test)] hooks: &StartupHooks,
    ) -> Result<u16, SidecarError> {
        if let Some(port) = self.existing_ready_port() {
            return Ok(port);
        }
        if self.is_shutdown_requested() {
            self.shutdown();
            return Err(SidecarError::NotReady(
                "Sidecar startup cancelled by shutdown".into(),
            ));
        }

        if let Err(err) = std::fs::create_dir_all(data_dir) {
            let msg = format!("Could not prepare application data directory: {err}");
            if self.is_shutdown_requested() {
                self.shutdown();
            } else {
                self.set_failed(&msg);
            }
            return Err(SidecarError::SpawnFailed(msg));
        }

        #[cfg(test)]
        if let Some(hook) = &hooks.on_before_spawn {
            hook();
        }

        // Re-check after directory prep / pre-spawn hook and mark `spawning` so any
        // concurrent `shutdown()` waits for `cmd.spawn()` to settle before completing.
        {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|_| SidecarError::NotReady("Sidecar state lock poisoned".into()))?;
            if !rt.shutdown_requested {
                if let SidecarPhase::Ready { port } = rt.phase {
                    return Ok(port);
                }
            }
            if rt.shutdown_requested || !matches!(rt.phase, SidecarPhase::Starting) {
                drop(rt);
                self.shutdown();
                return Err(SidecarError::NotReady(
                    "Sidecar startup cancelled by shutdown".into(),
                ));
            }
            rt.spawning = true;
        }

        // Note: `std::process::Command::envs` copies environment strings into the OS
        // process spawn structures (`posix_spawn` / `execve`), so Rust cannot zeroize
        // copies inside `Command` or the child process's own environment memory.
        let mut env_vars = build_sanitized_env(security, data_dir, &spec);
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .envs(env_vars.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let spawn_result = cmd.spawn();
        for (k, v) in &mut env_vars {
            if k == "CLOUDLOG_DESKTOP_TOKEN" {
                v.zeroize();
            }
        }
        drop(env_vars);

        #[cfg(test)]
        if let Some(hook) = &hooks.on_after_spawn_before_register {
            hook();
        }

        let mut child = match spawn_result {
            Ok(c) => c,
            Err(err) => {
                if let Ok(mut rt) = self.runtime.lock() {
                    rt.spawning = false;
                    self.shutdown_cv.notify_all();
                }
                let msg = if err.kind() == std::io::ErrorKind::NotFound {
                    "Backend sidecar executable could not be found".to_string()
                } else {
                    "Failed to launch backend sidecar process".to_string()
                };
                if self.is_shutdown_requested() {
                    self.shutdown();
                } else {
                    self.set_failed(&msg);
                }
                return Err(SidecarError::SpawnFailed(msg));
            }
        };

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|_| SidecarError::NotReady("Sidecar state lock poisoned".into()))?;
            rt.spawning = false;
            if rt.shutdown_requested || !matches!(rt.phase, SidecarPhase::Starting) {
                rt.child = Some(child);
                self.shutdown_cv.notify_all();
                drop(rt);
                self.shutdown();
                return Err(SidecarError::NotReady(
                    "Sidecar startup cancelled by shutdown".into(),
                ));
            }
            rt.child = Some(child);
            self.shutdown_cv.notify_all();
        }

        // Continuously drain stdout and stderr until EOF so pipe buffers never
        // fill and block the child. Raw line buffers are wrapped in `Zeroizing`
        // and scrubbed immediately after readiness parsing so secrets are never retained.
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<u16, SidecarError>>(1);
        let secret_for_out = Zeroizing::new(security.token().as_header_value().to_string());
        let secret_for_err = Zeroizing::new(security.token().as_header_value().to_string());

        if let Some(out) = stdout {
            let tx = ready_tx.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(out);
                let mut raw_bytes = Zeroizing::new(Vec::new());
                let mut sent = false;
                drain_stream_with_zeroizing(reader, &secret_for_out, &mut raw_bytes, |clean| {
                    if !sent && clean.starts_with("CLOUDLOG_SIDECAR_READY") {
                        let _ = tx.send(parse_readiness_line(clean));
                        sent = true;
                    }
                });
                if !sent {
                    let _ = tx.send(Err(SidecarError::StartupExitedEarly(
                        "Sidecar closed stdout before reporting readiness".into(),
                    )));
                }
            });
        }

        if let Some(err_pipe) = stderr {
            std::thread::spawn(move || {
                let reader = BufReader::new(err_pipe);
                let mut raw_bytes = Zeroizing::new(Vec::new());
                drain_stream_with_zeroizing(reader, &secret_for_err, &mut raw_bytes, |_| {});
            });
        }

        let deadline = Instant::now() + timeout;
        let port = loop {
            if self.is_shutdown_requested() {
                self.shutdown();
                return Err(SidecarError::NotReady(
                    "Sidecar startup cancelled by shutdown".into(),
                ));
            }
            if let Some(status) = self.check_child_exited()? {
                if self.is_shutdown_requested() {
                    self.shutdown();
                    return Err(SidecarError::NotReady(
                        "Sidecar startup cancelled by shutdown".into(),
                    ));
                }
                let msg = format!("Backend sidecar exited during startup ({status})");
                self.cleanup_failed(&msg);
                return Err(SidecarError::StartupExitedEarly(msg));
            }
            match ready_rx.try_recv() {
                Ok(Ok(port)) => break port,
                Ok(Err(err)) => {
                    if self.is_shutdown_requested() {
                        self.shutdown();
                        return Err(SidecarError::NotReady(
                            "Sidecar startup cancelled by shutdown".into(),
                        ));
                    }
                    let msg = err.to_string();
                    self.cleanup_failed(&msg);
                    return Err(err);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    if self.is_shutdown_requested() {
                        self.shutdown();
                        return Err(SidecarError::NotReady(
                            "Sidecar startup cancelled by shutdown".into(),
                        ));
                    }
                    let msg = "Sidecar readiness channel disconnected".to_string();
                    self.cleanup_failed(&msg);
                    return Err(SidecarError::StartupExitedEarly(msg));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    if Instant::now() >= deadline {
                        if self.is_shutdown_requested() {
                            self.shutdown();
                            return Err(SidecarError::NotReady(
                                "Sidecar startup cancelled by shutdown".into(),
                            ));
                        }
                        self.cleanup_failed("Desktop backend sidecar timed out during startup");
                        return Err(SidecarError::StartupTimeout);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        };

        #[cfg(test)]
        if let Some(hook) = &hooks.on_before_health_poll {
            hook();
        }

        // Poll /api/v1/health until FastAPI lifespan completes or deadline expires.
        if let Err(err) = self.poll_health_until_deadline(port, deadline) {
            if self.is_shutdown_requested() {
                self.shutdown();
            } else {
                self.cleanup_failed(&err.to_string());
            }
            return Err(err);
        }

        #[cfg(test)]
        if let Some(hook) = &hooks.on_before_ready {
            hook();
        }

        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| SidecarError::NotReady("Sidecar state lock poisoned".into()))?;
        if rt.shutdown_requested || !matches!(rt.phase, SidecarPhase::Starting) {
            drop(rt);
            self.shutdown();
            return Err(SidecarError::NotReady(
                "Sidecar startup cancelled by shutdown".into(),
            ));
        }
        rt.phase = SidecarPhase::Ready { port };
        Ok(port)
    }

    fn is_shutdown_requested(&self) -> bool {
        self.runtime
            .lock()
            .map(|rt| rt.shutdown_requested || !matches!(rt.phase, SidecarPhase::Starting))
            .unwrap_or(true)
    }

    fn poll_health_until_deadline(&self, port: u16, deadline: Instant) -> Result<(), SidecarError> {
        let health_url = format!("http://127.0.0.1:{port}/api/v1/health");

        loop {
            if self.is_shutdown_requested() {
                return Err(SidecarError::NotReady(
                    "Sidecar startup cancelled by shutdown".into(),
                ));
            }
            if let Some(status) = self.check_child_exited()? {
                return Err(SidecarError::StartupExitedEarly(format!(
                    "Backend sidecar exited before health check passed ({status})"
                )));
            }
            let ok = tauri::async_runtime::block_on(async {
                match self
                    .http
                    .get(&health_url)
                    .timeout(Duration::from_secs(1))
                    .send()
                    .await
                {
                    Ok(resp) => resp.status().is_success(),
                    Err(_) => false,
                }
            });
            if ok {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(SidecarError::StartupTimeout);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn check_child_exited(&self) -> Result<Option<std::process::ExitStatus>, SidecarError> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| SidecarError::NotReady("Sidecar state lock poisoned".into()))?;
        if let Some(child) = rt.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    rt.child = None;
                    return Ok(Some(status));
                }
                Ok(None) => return Ok(None),
                Err(err) => return Err(SidecarError::TransportError(err.to_string())),
            }
        }
        Ok(None)
    }

    pub fn ready_port(&self) -> Result<u16, SidecarError> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| SidecarError::NotReady("Sidecar state lock poisoned".into()))?;
        let port = match &rt.phase {
            SidecarPhase::Ready { port } => *port,
            SidecarPhase::Starting => {
                return Err(SidecarError::NotReady(
                    "Desktop backend sidecar is still starting".into(),
                ));
            }
            SidecarPhase::Stopping => {
                return Err(SidecarError::NotReady(
                    "Desktop backend sidecar is shutting down".into(),
                ));
            }
            SidecarPhase::Stopped | SidecarPhase::Failed(_) => {
                return Err(SidecarError::NotReady(
                    "Desktop backend sidecar is not running".into(),
                ));
            }
        };

        if let Some(child) = rt.child.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => {
                    rt.child = None;
                    rt.phase = SidecarPhase::Failed("Backend sidecar exited unexpectedly".into());
                    return Err(SidecarError::NotReady(
                        "Desktop backend sidecar exited unexpectedly".into(),
                    ));
                }
                Ok(None) => {}
                Err(_) => {}
            }
        }
        Ok(port)
    }

    /// Forward an allowlisted GET request to the loopback sidecar with `X-CloudLog-Token`.
    pub async fn forward_get(
        &self,
        security: &DesktopSecurityState,
        raw_path: &str,
    ) -> Result<serde_json::Value, SidecarError> {
        self.forward_get_with_limit(security, raw_path, MAX_RESPONSE_BYTES)
            .await
    }

    pub async fn forward_get_with_limit(
        &self,
        security: &DesktopSecurityState,
        raw_path: &str,
        max_bytes: usize,
    ) -> Result<serde_json::Value, SidecarError> {
        let validated = validate_api_request(HttpMethod::Get, raw_path)
            .map_err(|err| SidecarError::TransportError(err.to_string()))?;
        let port = self.ready_port()?;
        let url = format!("http://127.0.0.1:{port}{}", validated.relative_uri());

        let resp = self
            .http
            .get(&url)
            .header(DESKTOP_TOKEN_HEADER, security.token().as_header_value())
            .send()
            .await
            .map_err(|_| {
                SidecarError::NotReady("Failed to reach desktop backend sidecar".into())
            })?;

        let status = resp.status();
        let bytes = read_bounded_response(resp, max_bytes).await?;

        if !status.is_success() {
            let detail = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_string))
                .unwrap_or_else(|| format!("Request failed ({})", status.as_u16()));
            return Err(SidecarError::HttpError {
                status: status.as_u16(),
                message: sanitize_diagnostic_line(&detail, security.token().as_header_value()),
            });
        }

        serde_json::from_slice(&bytes)
            .map_err(|_| SidecarError::TransportError("Backend returned invalid JSON".into()))
    }

    /// Forward a validated binary log upload as `multipart/form-data` with `X-CloudLog-Token`.
    pub async fn forward_upload(
        &self,
        security: &DesktopSecurityState,
        raw_path: &str,
        filename: String,
        bytes: Vec<u8>,
    ) -> Result<serde_json::Value, SidecarError> {
        if bytes.is_empty() {
            return Err(SidecarError::TransportError(
                "The uploaded file is empty".into(),
            ));
        }
        if bytes.len() > MAX_UPLOAD_BYTES {
            return Err(SidecarError::TransportError(
                "Upload exceeds the 100 MiB size limit".into(),
            ));
        }
        let validated = validate_api_request(HttpMethod::Post, raw_path)
            .map_err(|err| SidecarError::TransportError(err.to_string()))?;
        let port = self.ready_port()?;
        let url = format!("http://127.0.0.1:{port}{}", validated.relative_uri());

        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(filename)
            .mime_str("application/octet-stream")
            .map_err(|_| SidecarError::TransportError("Invalid upload content type".into()))?;
        let form = reqwest::multipart::Form::new().part("file", part);

        let resp = self
            .http
            .post(&url)
            .header(DESKTOP_TOKEN_HEADER, security.token().as_header_value())
            .timeout(Duration::from_secs(60))
            .multipart(form)
            .send()
            .await
            .map_err(|_| {
                SidecarError::NotReady("Failed to reach desktop backend sidecar".into())
            })?;

        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_RESPONSE_BYTES).await?;

        if !status.is_success() {
            let detail = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                .ok()
                .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_string))
                .unwrap_or_else(|| format!("Request failed ({})", status.as_u16()));
            return Err(SidecarError::HttpError {
                status: status.as_u16(),
                message: sanitize_diagnostic_line(&detail, security.token().as_header_value()),
            });
        }

        serde_json::from_slice(&resp_bytes)
            .map_err(|_| SidecarError::TransportError("Backend returned invalid JSON".into()))
    }

    fn set_failed(&self, reason: &str) {
        if let Ok(mut rt) = self.runtime.lock() {
            if !rt.shutdown_requested {
                rt.phase = SidecarPhase::Failed(reason.to_string());
            }
        }
    }

    fn cleanup_failed(&self, reason: &str) {
        self.shutdown_internal(true, Some(reason));
    }

    /// Idempotent, coordinated graceful shutdown: SIGTERM -> 3s wait -> SIGKILL -> reap.
    ///
    /// Exactly one caller owns child termination outside the runtime mutex while any
    /// concurrent callers wait on `shutdown_cv` until cleanup completes.
    pub fn shutdown(&self) {
        self.shutdown_internal(false, None);
    }

    fn shutdown_internal(&self, mark_failed: bool, reason: Option<&str>) {
        let mut rt = match self.runtime.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        rt.shutdown_requested = true;

        // Wait for any in-flight `cmd.spawn()` to register its child before taking ownership.
        while rt.spawning {
            rt = match self.shutdown_cv.wait(rt) {
                Ok(guard) => guard,
                Err(_) => return,
            };
        }

        // Wait for any concurrent shutdown owner to finish terminating and reaping the child.
        while rt.shutdown_state == ShutdownState::InProgress {
            rt = match self.shutdown_cv.wait(rt) {
                Ok(guard) => guard,
                Err(_) => return,
            };
        }

        if rt.shutdown_state == ShutdownState::Completed && rt.child.is_none() && !mark_failed {
            if !matches!(rt.phase, SidecarPhase::Stopped) {
                rt.phase = SidecarPhase::Stopped;
            }
            return;
        }

        if matches!(rt.phase, SidecarPhase::Stopped) && rt.child.is_none() && !mark_failed {
            rt.shutdown_state = ShutdownState::Completed;
            self.shutdown_cv.notify_all();
            return;
        }

        rt.shutdown_state = ShutdownState::InProgress;
        rt.phase = SidecarPhase::Stopping;
        let child_opt = rt.child.take();
        drop(rt);

        if let Some(mut child) = child_opt {
            #[cfg(test)]
            {
                self.terminate_invocations
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Ok(guard) = self.on_terminate_child.lock() {
                    if let Some(cb) = guard.as_ref() {
                        cb();
                    }
                }
            }
            terminate_child_gracefully(&mut child, SHUTDOWN_GRACE_PERIOD);
        }

        if let Ok(mut rt) = self.runtime.lock() {
            rt.phase = if mark_failed {
                SidecarPhase::Failed(reason.unwrap_or("Sidecar startup failed").to_string())
            } else {
                SidecarPhase::Stopped
            };
            rt.shutdown_state = ShutdownState::Completed;
            self.shutdown_cv.notify_all();
        }
    }
}

fn terminate_child_gracefully(child: &mut Child, grace: Duration) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }

    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }

        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
    }

    #[cfg(not(unix))]
    let _ = grace;

    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;

    use super::*;

    #[test]
    fn readiness_parser_accepts_only_strict_loopback_format() {
        assert_eq!(
            parse_readiness_line("CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=54321\n").unwrap(),
            54321
        );
        for bad in [
            "CLOUDLOG_SIDECAR_READY host=0.0.0.0 port=8001",
            "CLOUDLOG_SIDECAR_READY host=localhost port=8001",
            "CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=0",
            "CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=99999",
            "CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=8001 extra=1",
            "http://127.0.0.1:8001",
            "",
        ] {
            assert!(parse_readiness_line(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sanitize_diagnostic_line_truncates_multibyte_utf8_without_panicking() {
        let two_byte = "a".repeat(MAX_DIAGNOSTIC_LINE_BYTES - 1) + "éextra";
        let res2 = sanitize_diagnostic_line(&two_byte, "");
        assert!(res2.ends_with("..."));
        assert!(res2.len() <= MAX_DIAGNOSTIC_LINE_BYTES + 3);

        let three_byte = "a".repeat(MAX_DIAGNOSTIC_LINE_BYTES - 1) + "€extra";
        let res3 = sanitize_diagnostic_line(&three_byte, "");
        assert!(res3.ends_with("..."));

        let four_byte = "a".repeat(MAX_DIAGNOSTIC_LINE_BYTES - 2) + "🚀extra";
        let res4 = sanitize_diagnostic_line(&four_byte, "secret");
        assert!(res4.ends_with("..."));
    }

    #[test]
    fn sanitized_env_excludes_unrelated_parent_secrets() {
        std::env::set_var("CLOUDLOG_TEST_PARENT_SECRET", "should-not-leak");
        let security = DesktopSecurityState::new().expect("security");
        let spec = SidecarLaunchSpec {
            program: PathBuf::from("python3"),
            args: vec!["-m".into(), "app.sidecar".into()],
            pythonpath: Some("/tmp/backend:/tmp/engine/src".into()),
            path_env: Some("/usr/bin".into()),
        };
        let env = build_sanitized_env(&security, Path::new("/tmp/data"), &spec);
        assert!(env.iter().all(|(k, _)| k != "CLOUDLOG_TEST_PARENT_SECRET"));
        assert!(env
            .iter()
            .any(|(k, v)| k == "CLOUDLOG_HOST" && v == "127.0.0.1"));
        assert!(env.iter().any(|(k, v)| k == "CLOUDLOG_PORT" && v == "0"));
        assert!(
            env.iter()
                .any(|(k, v)| k == "CLOUDLOG_DESKTOP_TOKEN"
                    && v == security.token().as_header_value())
        );
    }

    #[test]
    fn sidecar_handles_early_exit_and_timeout_cleanly() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-sidecar-unit-{}",
            &security.token().as_header_value()[..8]
        ));

        let mgr = SidecarManager::new().expect("mgr");
        let early_spec = py_spec("import sys; sys.exit(1)", &[]);
        let err = mgr
            .start_with_spec(&security, &tmp, early_spec, Duration::from_secs(2))
            .unwrap_err();
        assert!(matches!(err, SidecarError::StartupExitedEarly(_)));
        assert!(matches!(mgr.phase(), SidecarPhase::Failed(_)));

        let mgr2 = SidecarManager::new().expect("mgr2");
        let slow_spec = py_spec("import time; time.sleep(5)", &[]);
        let err2 = mgr2
            .start_with_spec(&security, &tmp, slow_spec, Duration::from_millis(200))
            .unwrap_err();
        assert_eq!(err2, SidecarError::StartupTimeout);
        assert!(matches!(mgr2.phase(), SidecarPhase::Failed(_)));

        mgr2.shutdown();
        mgr2.shutdown();
        assert_eq!(mgr2.phase(), SidecarPhase::Stopped);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn shutdown_during_readiness_wait_cancels_startup_cleanly() {
        let security = Arc::new(DesktopSecurityState::new().expect("security"));
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-sidecar-race-ready-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = Arc::new(SidecarManager::new().expect("mgr"));
        let mgr_shutdown = Arc::clone(&mgr);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            mgr_shutdown.shutdown();
        });

        let spec = py_spec("import time; time.sleep(5)", &[]);
        let err = mgr
            .start_with_spec(&security, &tmp, spec, Duration::from_secs(5))
            .unwrap_err();
        assert!(matches!(err, SidecarError::NotReady(_)));
        handle.join().unwrap();
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn shutdown_during_health_polling_cancels_startup_cleanly() {
        let unused_listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let unused_port = unused_listener.local_addr().unwrap().port();
        drop(unused_listener);

        let security = Arc::new(DesktopSecurityState::new().expect("security"));
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-sidecar-race-health-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = Arc::new(SidecarManager::new().expect("mgr"));
        let mgr_shutdown = Arc::clone(&mgr);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            mgr_shutdown.shutdown();
        });

        let spec = py_spec(
            &format!(
                "import time; print('CLOUDLOG_SIDECAR_READY host=127.0.0.1 port={unused_port}', flush=True); time.sleep(5)"
            ),
            &[],
        );
        let err = mgr
            .start_with_spec(&security, &tmp, spec, Duration::from_secs(5))
            .unwrap_err();
        assert!(matches!(err, SidecarError::NotReady(_)));
        handle.join().unwrap();
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bounded_streaming_response_enforces_limit_with_and_without_content_length() {
        let limit = 64usize;

        let spawn_mock_http = |response_bytes: Vec<u8>| -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 512];
                    let _ = std::io::Read::read(&mut stream, &mut req_buf);
                    let _ = stream.write_all(&response_bytes);
                    let _ = stream.flush();
                }
            });
            port
        };

        let client = reqwest::Client::new();

        // 1. Below limit
        let body_below = format!("{{\"ok\":true,\"pad\":\"{}\"}}", "x".repeat(20));
        assert!(body_below.len() < limit);
        let p1 = spawn_mock_http(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_below.len(),
                body_below
            )
            .into_bytes(),
        );
        let r1 = tauri::async_runtime::block_on(async {
            let resp = client
                .get(format!("http://127.0.0.1:{p1}/"))
                .send()
                .await
                .unwrap();
            read_bounded_response(resp, limit).await
        });
        assert_eq!(r1.unwrap().len(), body_below.len());

        // 2. Exactly at limit
        let body_exact = "x".repeat(limit);
        let p2 = spawn_mock_http(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_exact.len(),
                body_exact
            )
            .into_bytes(),
        );
        let r2 = tauri::async_runtime::block_on(async {
            let resp = client
                .get(format!("http://127.0.0.1:{p2}/"))
                .send()
                .await
                .unwrap();
            read_bounded_response(resp, limit).await
        });
        assert_eq!(r2.unwrap().len(), limit);

        // 3. Above limit with Content-Length
        let body_over = "x".repeat(limit + 1);
        let p3 = spawn_mock_http(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_over.len(),
                body_over
            )
            .into_bytes(),
        );
        let r3 = tauri::async_runtime::block_on(async {
            let resp = client
                .get(format!("http://127.0.0.1:{p3}/"))
                .send()
                .await
                .unwrap();
            read_bounded_response(resp, limit).await
        });
        assert_eq!(r3.unwrap_err(), SidecarError::ResponseTooLarge);

        // 4. Above limit without Content-Length (chunked)
        let chunk_payload = "y".repeat(limit + 10);
        let chunk_hex = format!("{:x}", chunk_payload.len());
        let p4 = spawn_mock_http(
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk_hex}\r\n{chunk_payload}\r\n0\r\n\r\n"
            )
            .into_bytes(),
        );
        let r4 = tauri::async_runtime::block_on(async {
            let resp = client
                .get(format!("http://127.0.0.1:{p4}/"))
                .send()
                .await
                .unwrap();
            read_bounded_response(resp, limit).await
        });
        assert_eq!(r4.unwrap_err(), SidecarError::ResponseTooLarge);
    }

    #[test]
    fn real_python_sidecar_lifecycle_auth_and_graceful_shutdown() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-sidecar-e2e-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = SidecarManager::new().expect("mgr");
        let port = mgr
            .start(&security, &tmp, Duration::from_secs(10))
            .expect("real python sidecar should start");
        assert_eq!(mgr.phase(), SidecarPhase::Ready { port });

        let summary =
            tauri::async_runtime::block_on(mgr.forward_get(&security, "/api/v1/dashboard/summary"))
                .expect("authenticated summary");
        assert_eq!(summary["total_jobs"], 0);

        let unauth_status = tauri::async_runtime::block_on(async {
            reqwest::Client::new()
                .get(format!("http://127.0.0.1:{port}/api/v1/dashboard/summary"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
        assert_eq!(unauth_status, 401);

        mgr.shutdown();
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert!(mgr.ready_port().is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn py_spec(script: &str, extra_args: &[&str]) -> SidecarLaunchSpec {
        let base = resolve_sidecar_command().expect("python executable for tests");
        let mut args = vec!["-c".to_string(), script.to_string()];
        args.extend(extra_args.iter().map(|s| (*s).to_string()));
        SidecarLaunchSpec {
            program: base.program,
            args,
            pythonpath: None,
            path_env: base.path_env,
        }
    }

    #[test]
    fn platform_sidecar_helpers_use_os_conventions() {
        let root = Path::new("repo_root");
        let venv = venv_python_path(root);
        if cfg!(windows) {
            assert!(venv.ends_with(Path::new(".venv").join("Scripts").join("python.exe")));
            assert_eq!(bundled_sidecar_binary_name(), "cloudlog-backend.exe");
        } else {
            assert!(venv.ends_with(Path::new(".venv").join("bin").join("python")));
            assert_eq!(bundled_sidecar_binary_name(), "cloudlog-backend");
        }
        let joined = join_pythonpath(&[Path::new("backend"), Path::new("engine/src")]).unwrap();
        let expected_sep = if cfg!(windows) { ';' } else { ':' };
        assert!(joined.contains(expected_sep));
    }

    #[test]
    fn exit_after_reserve_startup_prevents_child_spawn() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-race-1-{}",
            &security.token().as_header_value()[..8]
        ));
        let marker = tmp.join("spawned.marker");
        let marker_str = marker.to_string_lossy().into_owned();
        let spec = py_spec(
            "import pathlib, sys, time; pathlib.Path(sys.argv[1]).touch(); time.sleep(5)",
            &[&marker_str],
        );

        let mgr = SidecarManager::new().expect("mgr");
        mgr.reserve_startup().expect("reserve_startup");
        assert!(mgr.needs_shutdown());

        // Simulate ExitRequested arriving before the background startup worker runs.
        mgr.shutdown();
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert!(!mgr.needs_shutdown());

        let res = mgr.start_reserved_with_spec(&security, &tmp, spec, Duration::from_secs(5));
        assert!(matches!(res, Err(SidecarError::NotReady(_))));
        assert!(!marker.exists(), "child process must never be spawned");
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert!(matches!(
            mgr.reserve_startup(),
            Err(SidecarError::NotReady(_))
        ));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn exit_during_spawn_before_registration_terminates_child_and_never_becomes_ready() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-race-2-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = Arc::new(SidecarManager::new().expect("mgr"));
        mgr.reserve_startup().expect("reserve");

        let (spawned_tx, spawned_rx) = mpsc::sync_channel(1);
        let (proceed_tx, proceed_rx) = mpsc::sync_channel(1);
        let proceed_rx = Arc::new(Mutex::new(Some(proceed_rx)));

        let hooks = StartupHooks {
            on_after_spawn_before_register: Some(Arc::new(move || {
                let _ = spawned_tx.send(());
                if let Some(rx) = proceed_rx.lock().unwrap().take() {
                    let _ = rx.recv();
                }
            })),
            ..Default::default()
        };

        let mgr_start = Arc::clone(&mgr);
        let tmp_start = tmp.clone();
        let startup_handle = std::thread::spawn(move || {
            mgr_start.start_reserved_with_spec_inner(
                &security,
                &tmp_start,
                py_spec("import time; time.sleep(30)", &[]),
                Duration::from_secs(5),
                &hooks,
            )
        });

        spawned_rx.recv().unwrap();
        let mgr_shut = Arc::clone(&mgr);
        let shutdown_handle = std::thread::spawn(move || {
            mgr_shut.shutdown();
        });
        proceed_tx.send(()).unwrap();

        let startup_res = startup_handle.join().unwrap();
        shutdown_handle.join().unwrap();

        assert!(matches!(startup_res, Err(SidecarError::NotReady(_))));
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert_eq!(
            mgr.terminate_invocations
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn exit_during_readiness_wait_cancels_startup_and_cleans_up() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-race-3-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = Arc::new(SidecarManager::new().expect("mgr"));
        mgr.reserve_startup().expect("reserve");

        let (spawned_tx, spawned_rx) = mpsc::sync_channel(1);
        let hooks = StartupHooks {
            on_after_spawn_before_register: Some(Arc::new(move || {
                let _ = spawned_tx.send(());
            })),
            ..Default::default()
        };

        let mgr_start = Arc::clone(&mgr);
        let tmp_start = tmp.clone();
        let startup_handle = std::thread::spawn(move || {
            mgr_start.start_reserved_with_spec_inner(
                &security,
                &tmp_start,
                py_spec("import time; time.sleep(30)", &[]),
                Duration::from_secs(5),
                &hooks,
            )
        });

        spawned_rx.recv().unwrap();
        mgr.shutdown();

        let startup_res = startup_handle.join().unwrap();
        assert!(matches!(startup_res, Err(SidecarError::NotReady(_))));
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert_eq!(
            mgr.terminate_invocations
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn exit_during_health_polling_and_before_ready_cancels_startup() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-race-4-{}",
            &security.token().as_header_value()[..8]
        ));

        // Bind and drop an ephemeral port so health polling gets connection refused
        // until shutdown cancels it.
        let closed_port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };

        let mgr = Arc::new(SidecarManager::new().expect("mgr"));
        mgr.reserve_startup().expect("reserve");

        let (in_health_tx, in_health_rx) = mpsc::sync_channel(1);
        let hooks = StartupHooks {
            on_before_health_poll: Some(Arc::new(move || {
                let _ = in_health_tx.send(());
            })),
            ..Default::default()
        };

        let mgr_start = Arc::clone(&mgr);
        let tmp_start = tmp.clone();
        let script = format!(
            "import time; print('CLOUDLOG_SIDECAR_READY host=127.0.0.1 port={closed_port}', flush=True); time.sleep(30)"
        );
        let startup_handle = std::thread::spawn(move || {
            mgr_start.start_reserved_with_spec_inner(
                &security,
                &tmp_start,
                py_spec(&script, &[]),
                Duration::from_secs(5),
                &hooks,
            )
        });

        in_health_rx.recv().unwrap();
        mgr.shutdown();

        let startup_res = startup_handle.join().unwrap();
        assert!(matches!(startup_res, Err(SidecarError::NotReady(_))));
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert_eq!(
            mgr.terminate_invocations
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn concurrent_shutdown_requests_share_single_owner_and_wait_for_completion() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-race-5-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = Arc::new(SidecarManager::new().expect("mgr"));
        mgr.reserve_startup().expect("reserve");

        let (in_health_tx, in_health_rx) = mpsc::sync_channel(1);
        let closed_port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let hooks = StartupHooks {
            on_before_health_poll: Some(Arc::new(move || {
                let _ = in_health_tx.send(());
            })),
            ..Default::default()
        };

        let (term_started_tx, term_started_rx) = mpsc::sync_channel(1);
        let (term_release_tx, term_release_rx) = mpsc::sync_channel(1);
        let term_release_rx = Arc::new(Mutex::new(Some(term_release_rx)));
        *mgr.on_terminate_child.lock().unwrap() = Some(Arc::new(move || {
            let _ = term_started_tx.send(());
            if let Some(rx) = term_release_rx.lock().unwrap().take() {
                let _ = rx.recv();
            }
        }));

        let mgr_start = Arc::clone(&mgr);
        let tmp_start = tmp.clone();
        let script = format!(
            "import time; print('CLOUDLOG_SIDECAR_READY host=127.0.0.1 port={closed_port}', flush=True); time.sleep(30)"
        );
        let startup_handle = std::thread::spawn(move || {
            mgr_start.start_reserved_with_spec_inner(
                &security,
                &tmp_start,
                py_spec(&script, &[]),
                Duration::from_secs(5),
                &hooks,
            )
        });

        in_health_rx.recv().unwrap();

        let mgr_s1 = Arc::clone(&mgr);
        let s1 = std::thread::spawn(move || mgr_s1.shutdown());

        term_started_rx.recv().unwrap();

        let (s2_done_tx, s2_done_rx) = mpsc::sync_channel(1);
        let mgr_s2 = Arc::clone(&mgr);
        let s2 = std::thread::spawn(move || {
            mgr_s2.shutdown();
            let _ = s2_done_tx.send(());
        });

        // Second caller must block on Condvar until the active owner finishes.
        assert!(matches!(
            s2_done_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        term_release_tx.send(()).unwrap();
        s1.join().unwrap();
        s2.join().unwrap();
        s2_done_rx.recv().unwrap();
        let _ = startup_handle.join().unwrap();

        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert_eq!(
            mgr.terminate_invocations
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn drain_stream_with_zeroizing_scrubs_raw_buffer_and_redacts_secret() {
        let secret = "super-secret-token-123";
        let payload =
            format!("boot token={secret}\nCLOUDLOG_SIDECAR_READY host=127.0.0.1 port=8123\n");
        let cursor = std::io::Cursor::new(payload.into_bytes());
        let mut raw_bytes = Zeroizing::new(Vec::with_capacity(128));
        let mut seen = Vec::new();

        drain_stream_with_zeroizing(cursor, secret, &mut raw_bytes, |clean| {
            assert!(!clean.contains(secret));
            seen.push(clean.to_string());
        });

        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], "boot token=[REDACTED]");
        assert_eq!(seen[1], "CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=8123");
        assert!(raw_bytes.is_empty());
        assert!(raw_bytes.capacity() >= 128);
        let backing =
            unsafe { std::slice::from_raw_parts(raw_bytes.as_ptr(), raw_bytes.capacity()) };
        assert!(backing.iter().all(|&b| b == 0));
    }

    #[test]
    fn repeated_start_when_ready_returns_existing_port_without_spawning_second_child() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-ready-idempotent-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = SidecarManager::new().expect("mgr");
        let port = mgr
            .start(&security, &tmp, Duration::from_secs(10))
            .expect("initial sidecar startup");
        assert_eq!(mgr.phase(), SidecarPhase::Ready { port });

        let marker = tmp.join("second-spawn.marker");
        let marker_str = marker.to_string_lossy().into_owned();
        let marker_spec = py_spec(
            "import pathlib, sys, time; pathlib.Path(sys.argv[1]).touch(); time.sleep(5)",
            &[&marker_str],
        );

        assert_eq!(
            mgr.start(&security, &tmp, Duration::from_secs(10))
                .expect("repeated start should return existing port"),
            port
        );
        mgr.reserve_startup().expect("reserve_startup when ready");
        assert_eq!(
            mgr.start_reserved(&security, &tmp, Duration::from_secs(10))
                .expect("start_reserved when ready"),
            port
        );
        assert_eq!(
            mgr.start_with_spec(&security, &tmp, marker_spec, Duration::from_secs(10))
                .expect("start_with_spec when ready"),
            port
        );
        assert!(!marker.exists(), "must not spawn a second child when Ready");
        assert_eq!(mgr.phase(), SidecarPhase::Ready { port });

        mgr.shutdown();
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn real_python_sidecar_end_to_end_upload_and_queries() {
        let security = DesktopSecurityState::new().expect("security");
        let tmp = std::env::temp_dir().join(format!(
            "cloudlog-e2e-upload-{}",
            &security.token().as_header_value()[..8]
        ));
        let mgr = SidecarManager::new().expect("mgr");
        let port = mgr
            .start(&security, &tmp, Duration::from_secs(10))
            .expect("real python sidecar should start");

        // 1. Initial dashboard, jobs, and findings queries
        let initial_summary =
            tauri::async_runtime::block_on(mgr.forward_get(&security, "/api/v1/dashboard/summary"))
                .expect("dashboard summary");
        assert_eq!(initial_summary["total_jobs"], 0);

        let initial_jobs =
            tauri::async_runtime::block_on(mgr.forward_get(&security, "/api/v1/jobs?limit=100"))
                .expect("jobs list");
        assert_eq!(initial_jobs["items"].as_array().unwrap().len(), 0);

        let initial_findings = tauri::async_runtime::block_on(
            mgr.forward_get(&security, "/api/v1/findings?limit=200"),
        )
        .expect("findings list");
        assert_eq!(initial_findings["items"].as_array().unwrap().len(), 0);

        // 2. Upload a real JSONL log via forward_upload (multipart + X-CloudLog-Token)
        let jsonl = br#"{"timestamp":"2026-11-25T10:00:00Z","event_id":"aaaaaaaa-0000-4000-8000-000000000010","event_type":"auth.failure","user":"alice","auth":{"outcome":"failure","account":"alice"}}
"#;
        let upload_resp = tauri::async_runtime::block_on(mgr.forward_upload(
            &security,
            "/api/v1/jobs/upload?format=jsonl",
            "smoke.jsonl".to_string(),
            jsonl.to_vec(),
        ))
        .expect("upload should succeed");
        let job_id = upload_resp["job_id"]
            .as_str()
            .expect("job_id in upload response")
            .to_string();
        assert_eq!(upload_resp["filename"], "smoke.jsonl");

        // 3. Poll dashboard summary until the background job finishes
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut final_summary = serde_json::Value::Null;
        while Instant::now() < deadline {
            let summary = tauri::async_runtime::block_on(
                mgr.forward_get(&security, "/api/v1/dashboard/summary"),
            )
            .expect("poll summary");
            if summary["completed_jobs"].as_u64().unwrap_or(0) >= 1 {
                final_summary = summary;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(final_summary["total_jobs"], 1);
        assert_eq!(final_summary["completed_jobs"], 1);
        assert_eq!(final_summary["total_events"], 1);

        // 4. Verify job appears in /jobs, and /jobs/{id}/events + /jobs/{id}/findings succeed
        let jobs_after =
            tauri::async_runtime::block_on(mgr.forward_get(&security, "/api/v1/jobs?limit=100"))
                .expect("jobs after upload");
        assert_eq!(jobs_after["items"].as_array().unwrap().len(), 1);
        assert_eq!(jobs_after["items"][0]["job_id"], job_id);

        let events = tauri::async_runtime::block_on(mgr.forward_get(
            &security,
            &format!("/api/v1/jobs/{job_id}/events?limit=200"),
        ))
        .expect("job events");
        assert_eq!(events["items"].as_array().unwrap().len(), 1);

        let job_findings = tauri::async_runtime::block_on(mgr.forward_get(
            &security,
            &format!("/api/v1/jobs/{job_id}/findings?limit=200"),
        ))
        .expect("job findings");
        assert!(job_findings["items"].is_array());

        // 5. Shutdown and verify child process exited (port no longer listening)
        mgr.shutdown();
        assert_eq!(mgr.phase(), SidecarPhase::Stopped);
        assert!(mgr.ready_port().is_err());
        assert!(std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
