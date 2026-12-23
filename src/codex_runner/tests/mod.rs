use super::app_server::{
    AppServerIoFailure, TurnHistoryCapture, TurnNotificationContext, TurnStreamNotificationOutcome,
    is_app_server_io_failure, item_is_successful_gitlab_discovery_call, with_recent_runner_errors,
};
use super::app_server_diagnostics::{
    AppServerContainerDiagnostics, AppServerContainerDiagnosticsContext,
    AppServerContainerStateSnapshot, AppServerLogTail, app_server_container_state_snapshot,
    app_server_install_log_tail_from_archive, app_server_log_tail_from_raw,
    append_bounded_log_bytes,
};
use super::auth::{
    CodexQuotaExhausted, QUOTA_LAST_PROBE_AT_KEY, parse_usage_limit_reset_at,
    should_clear_limit_reset,
};
use super::browser_mcp::{
    BrowserContainerDiagnostics, BrowserContainerStateSnapshot, BrowserLaunchConfig,
    BrowserLogTail, browser_container_cmd, browser_container_has_exited, browser_logs_report_ready,
};
use super::container::{
    ContainerExecOutput, auxiliary_git_exec_command, validate_container_exec_result,
};
use super::gitlab_discovery::{
    gitlab_discovery_mcp_probe_exec_command, gitlab_discovery_mcp_startup_failure_events,
};
use super::review_output::parse_review_output;
use super::scripts::{
    BuildCommandScriptInput, ConfiguredSessionOverride, browser_mcp_prereq_script,
    browser_wait_script, codex_app_server_exec_command, git_bootstrap_auth_setup_script,
};
use super::test_support::{
    ExecContainerCommandRequest, FakeGitLabDiscoveryHandle, FakeRunnerHarness,
    ManagedContainerSummary, ScriptedAppChunk, ScriptedAppRequest, ScriptedAppServer,
};
use super::*;
use crate::composer_install::{
    ComposerInstallMode, DEFAULT_COMPOSER_INSTALL_TIMEOUT_SECONDS, composer_install_exec_command,
};
use crate::config::{
    DepsConfig, FallbackAuthAccountConfig, GitLabTargets, McpServerOverridesConfig,
    SessionOverridesConfig, WorkTmpfsConfig,
};
use crate::run_history_kind::RunHistoryKind;
use crate::state::NewRunHistory;
use anyhow::Context;
use chrono::TimeZone;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn empty_app_server_client() -> AppServerClient {
    AppServerClient {
        input: Box::pin(tokio::io::sink()),
        output: Box::pin(futures::stream::empty()),
        stdout_buffer: Vec::new(),
        stderr_buffer: Vec::new(),
        stdout_scan_offset: 0,
        stderr_scan_offset: 0,
        pending_notifications: VecDeque::new(),
        pending_history: TurnHistoryCapture::default(),
        reasoning_buffers: HashMap::new(),
        agent_message_buffers: HashMap::new(),
        command_output_buffers: HashMap::new(),
        recent_runner_errors: VecDeque::new(),
        log_all_json: false,
    }
}

fn run_bash_script(script: &str) -> Result<Output> {
    Ok(Command::new("bash").arg("-lc").arg(script).output()?)
}

fn run_bash_script_with_timeout(script: &str, timeout: Duration) -> Result<Option<Output>> {
    let mut child = Command::new("bash")
        .arg("-lc")
        .arg(script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            return Ok(Some(child.wait_with_output()?));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<Vec<u8>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut request = Vec::new();
    let mut buf = [0_u8; 256];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                request.extend_from_slice(&buf[..n]);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(request)
}

fn spawn_browser_wait_server_with_open_plain_response(
    listener: TcpListener,
    plain_response: &'static [u8],
    devtools_response: &'static [u8],
) -> thread::JoinHandle<Result<Vec<Vec<u8>>>> {
    thread::spawn(move || -> Result<Vec<Vec<u8>>> {
        listener.set_nonblocking(true)?;
        let mut requests = Vec::new();
        let mut held_streams = Vec::new();
        let mut idle_deadline = Instant::now() + Duration::from_secs(6);
        while requests.len() < 2 && Instant::now() < idle_deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let request = read_http_request(&mut stream)?;
                    if requests.is_empty() {
                        stream.write_all(plain_response)?;
                        held_streams.push(stream);
                    } else {
                        stream.write_all(devtools_response)?;
                    }
                    requests.push(request);
                    idle_deadline = Instant::now() + Duration::from_secs(6);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(err.into()),
            }
        }
        drop(held_streams);
        Ok(requests)
    })
}

fn spawn_browser_wait_server(
    listener: TcpListener,
    responses: Vec<&'static [u8]>,
    max_requests: usize,
) -> thread::JoinHandle<Result<Vec<Vec<u8>>>> {
    thread::spawn(move || -> Result<Vec<Vec<u8>>> {
        listener.set_nonblocking(true)?;
        let mut requests = Vec::new();
        let mut idle_deadline = Instant::now() + Duration::from_secs(5);
        while requests.len() < max_requests && Instant::now() < idle_deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let request = read_http_request(&mut stream)?;
                    let response = responses
                        .get(requests.len())
                        .copied()
                        .or_else(|| responses.last().copied())
                        .unwrap_or(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                        );
                    stream.write_all(response)?;
                    requests.push(request);
                    idle_deadline = Instant::now() + Duration::from_secs(2);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(requests)
    })
}

fn test_browser_mcp_config(command: &str) -> BrowserMcpConfig {
    BrowserMcpConfig {
        enabled: true,
        server_name: "chrome-devtools".to_string(),
        browser_image: "chromedp/headless-shell:latest".to_string(),
        remote_debugging_port: BROWSER_MCP_REMOTE_DEBUGGING_PORT,
        mcp_command: command.to_string(),
        browser_args: vec![],
        ..BrowserMcpConfig::default()
    }
}

fn render_browser_wait_script_for_port(port: u16) -> String {
    browser_wait_script(Some(&test_browser_mcp_config("npx")))
        .replace(
            &format!("/{}", BROWSER_MCP_REMOTE_DEBUGGING_PORT),
            &format!("/{port}"),
        )
        .replace(
            &format!(":{}", BROWSER_MCP_REMOTE_DEBUGGING_PORT),
            &format!(":{port}"),
        )
}

mod app_server;
mod commands_and_scripts;
mod container_management;
mod context_and_auth;
mod context_quota_cleanup;
mod image_refs;
mod mention_templates;
mod parsing;
mod runtime_deduplication;
mod runtime_discovery;
mod runtime_mention;
mod runtime_review;
mod runtime_security;
mod runtime_security_cleanup;
mod usage_sessions;

#[derive(Clone)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl Write for LogCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn review_context_with_target_branch(target_branch: Option<&str>) -> ReviewContext {
    ReviewContext {
        lane: crate::review_lane::ReviewLane::General,
        repo: "group/repo".to_string(),
        project_path: "group/repo".to_string(),
        mr: MergeRequest {
            iid: 11,
            state: Some("opened".to_string()),
            title: Some("Title".to_string()),
            description: None,
            web_url: Some("https://gitlab.example.com/group/repo/-/merge_requests/11".to_string()),
            draft: false,
            created_at: None,
            updated_at: None,
            sha: Some("abc123".to_string()),
            source_branch: Some("feature".to_string()),
            target_branch: target_branch.map(ToOwned::to_owned),
            author: None,
            source_project_id: None,
            target_project_id: None,
            diff_refs: None,
        },
        head_sha: "abc123".to_string(),
        feature_flags: FeatureFlagSnapshot::default(),
        additional_developer_instructions: None,
        min_confidence_score: None,
        security_context_ttl_seconds: None,
        run_history_id: None,
        discussion_source: None,
    }
}

fn scripted_security_review_server(
    thread_id: &str,
    threat_turn_id: Option<&str>,
    threat_output: Option<&str>,
    threat_delay_ms: u64,
    review_turn_id: &str,
    review_output: &str,
) -> ScriptedAppServer {
    let mut requests = vec![
        ScriptedAppRequest::result("initialize", json!({})),
        ScriptedAppRequest::result("thread/start", json!({ "thread": { "id": thread_id } })),
    ];
    if let (Some(threat_turn_id), Some(threat_output)) = (threat_turn_id, threat_output) {
        let mut after_response = vec![ScriptedAppChunk::Json(json!({
            "method": "turn/started",
            "params": { "threadId": thread_id, "turnId": threat_turn_id }
        }))];
        if threat_delay_ms > 0 {
            after_response.push(ScriptedAppChunk::SleepMillis(threat_delay_ms));
        }
        after_response.extend([
            ScriptedAppChunk::Json(json!({
                "method": "item/agentMessage/delta",
                "params": {
                    "threadId": thread_id,
                    "turnId": threat_turn_id,
                    "itemId": "agent-threat",
                    "delta": threat_output
                }
            })),
            ScriptedAppChunk::Json(json!({
                "method": "item/completed",
                "params": {
                    "threadId": thread_id,
                    "turnId": threat_turn_id,
                    "item": {
                        "id": "agent-threat",
                        "type": "AgentMessage",
                        "phase": "final"
                    }
                }
            })),
            ScriptedAppChunk::Json(json!({
                "method": "turn/completed",
                "params": {
                    "threadId": thread_id,
                    "turnId": threat_turn_id,
                    "turn": { "status": "completed" }
                }
            })),
        ]);
        requests.push(
            ScriptedAppRequest::result("turn/start", json!({ "turn": { "id": threat_turn_id } }))
                .with_after_response(after_response),
        );
    }
    requests.push(
        ScriptedAppRequest::result("turn/start", json!({ "turn": { "id": review_turn_id } }))
            .with_after_response(vec![
                ScriptedAppChunk::Json(json!({
                    "method": "turn/started",
                    "params": { "threadId": thread_id, "turnId": review_turn_id }
                })),
                ScriptedAppChunk::Json(json!({
                    "method": "item/agentMessage/delta",
                    "params": {
                        "threadId": thread_id,
                        "turnId": review_turn_id,
                        "itemId": "agent-review",
                        "delta": review_output
                    }
                })),
                ScriptedAppChunk::Json(json!({
                    "method": "item/completed",
                    "params": {
                        "threadId": thread_id,
                        "turnId": review_turn_id,
                        "item": {
                            "id": "agent-review",
                            "type": "AgentMessage",
                            "phase": "final"
                        }
                    }
                })),
                ScriptedAppChunk::Json(json!({
                    "method": "turn/completed",
                    "params": {
                        "threadId": thread_id,
                        "turnId": review_turn_id,
                        "turn": { "status": "completed" }
                    }
                })),
            ]),
    );
    ScriptedAppServer::from_requests(requests)
}

fn scripted_security_context_server(
    thread_id: &str,
    threat_turn_id: &str,
    threat_output: &str,
    threat_delay_ms: u64,
) -> ScriptedAppServer {
    let mut after_response = vec![ScriptedAppChunk::Json(json!({
        "method": "turn/started",
        "params": { "threadId": thread_id, "turnId": threat_turn_id }
    }))];
    if threat_delay_ms > 0 {
        after_response.push(ScriptedAppChunk::SleepMillis(threat_delay_ms));
    }
    after_response.extend([
        ScriptedAppChunk::Json(json!({
            "method": "item/agentMessage/delta",
            "params": {
                "threadId": thread_id,
                "turnId": threat_turn_id,
                "itemId": "agent-threat",
                "delta": threat_output
            }
        })),
        ScriptedAppChunk::Json(json!({
            "method": "item/completed",
            "params": {
                "threadId": thread_id,
                "turnId": threat_turn_id,
                "item": {
                    "id": "agent-threat",
                    "type": "AgentMessage",
                    "phase": "final"
                }
            }
        })),
        ScriptedAppChunk::Json(json!({
            "method": "turn/completed",
            "params": {
                "threadId": thread_id,
                "turnId": threat_turn_id,
                "turn": { "status": "completed" }
            }
        })),
    ]);
    ScriptedAppServer::from_requests(vec![
        ScriptedAppRequest::result("initialize", json!({})),
        ScriptedAppRequest::result("thread/start", json!({ "thread": { "id": thread_id } })),
        ScriptedAppRequest::result("turn/start", json!({ "turn": { "id": threat_turn_id } }))
            .with_after_response(after_response),
    ])
}

fn test_codex_config() -> CodexConfig {
    CodexConfig {
        image: "ghcr.io/openai/codex-universal:latest".to_string(),
        timeout_seconds: 300,
        auth_host_path: "/root/.codex".to_string(),
        auth_mount_path: "/root/.codex".to_string(),
        session_history_path: None,
        exec_sandbox: ExecSandbox::DangerFullAccess,
        fallback_auth_accounts: Vec::new(),
        usage_limit_fallback_cooldown_seconds: 3600,
        usage_limit_recheck_seconds: 900,
        deps: DepsConfig { enabled: false },
        browser_mcp: BrowserMcpConfig::default(),
        work_tmpfs: WorkTmpfsConfig::default(),
        gitlab_discovery_mcp: crate::config::GitLabDiscoveryMcpConfig::default(),
        mcp_server_overrides: McpServerOverridesConfig::default(),
        session_overrides: SessionOverridesConfig::default(),
        reasoning_summary: crate::config::ReasoningSummaryOverridesConfig::default(),
    }
}

fn test_runner_with_codex(codex: CodexConfig) -> DockerCodexRunner {
    test_runner_with_codex_and_mentions(codex, false)
}

async fn test_runner_with_fake_runtime(
    codex: CodexConfig,
    mention_commands_active: bool,
    harness: Arc<FakeRunnerHarness>,
    gitlab_discovery_mcp: Option<Arc<dyn GitLabDiscoveryHandle>>,
) -> Arc<DockerCodexRunner> {
    DockerCodexRunner::new_with_test_runtime(
        codex,
        Url::parse("https://gitlab.example.com").expect("url"),
        Arc::new(
            crate::gitlab::GitLabClient::new("http://127.0.0.1:9", "token")
                .expect("gitlab")
                .with_retry_policy(crate::gitlab::GitLabRetryPolicy::without_delay(1)),
        ),
        Arc::new(ReviewStateStore::new(":memory:").await.expect("state")),
        gitlab_discovery_mcp,
        RunnerRuntimeOptions {
            gitlab_token: "token".to_string(),
            log_all_json: false,
            owner_id: "owner-id".to_string(),
            mention_commands_active,
            review_additional_developer_instructions: None,
        },
        harness,
    )
}

fn test_runner_with_codex_and_mentions(
    codex: CodexConfig,
    mention_commands_active: bool,
) -> DockerCodexRunner {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    DockerCodexRunner {
        self_weak: std::sync::Weak::new(),
        usage_sessions: Mutex::new(super::usage_session::UsageSessions::default()),
        runtime: RunnerRuntime::Docker {
            docker: connect_docker(&DockerConfig {
                host: "tcp://127.0.0.1:2375".to_string(),
            })
            .expect("docker client"),
            image_pull_manager: ImagePullManager::new(),
        },
        security_context_builds: Arc::new(Mutex::new(HashMap::new())),
        codex,
        gitlab_discovery_mcp: None,
        gitlab: Arc::new(
            crate::gitlab::GitLabClient::new("http://127.0.0.1:9", "token").expect("gitlab"),
        ),
        mention_commands_active,
        review_additional_developer_instructions: None,
        git_base: Url::parse("https://gitlab.example.com").expect("url"),
        gitlab_token: "token".to_string(),
        log_all_json: false,
        owner_id: "owner-id".to_string(),
        state: Arc::new(
            runtime
                .block_on(ReviewStateStore::new(":memory:"))
                .expect("state"),
        ),
        auth_accounts: Vec::new(),
    }
}
