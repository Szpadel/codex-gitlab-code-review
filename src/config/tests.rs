use super::load::apply_dev_mode_profile;
use super::test_builder::ConfigBuilder;
use super::*;
use anyhow::Result;
use std::env;
use std::io::Write;
use std::sync::Mutex;
use tempfile::{Builder as TempFileBuilder, NamedTempFile};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvVarGuard {
    name: String,
    previous: Option<String>,
}

impl EnvVarGuard {
    fn set(name: &str, value: Option<&str>) -> Self {
        let previous = env::var(name).ok();
        match value {
            Some(value) => unsafe {
                env::set_var(name, value);
            },
            None => unsafe {
                env::remove_var(name);
            },
        }
        Self {
            name: name.to_string(),
            previous,
        }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => unsafe {
                env::set_var(&self.name, value);
            },
            None => unsafe {
                env::remove_var(&self.name);
            },
        }
    }
}

fn write_temp_config(contents: &str) -> NamedTempFile {
    let mut file = TempFileBuilder::new()
        .prefix("codex-review-config-")
        .suffix(".yaml")
        .tempfile()
        .expect("create temp config");
    file.write_all(contents.as_bytes())
        .expect("write temp config");
    file.flush().expect("flush temp config");
    file
}

fn try_load_from_yaml(contents: &str) -> Result<Config> {
    let _lock = ENV_LOCK.lock().expect("lock env");
    let file = write_temp_config(contents);
    let path = file.path().to_path_buf();
    let _config_path = EnvVarGuard::set("CONFIG_PATH", Some(path.to_string_lossy().as_ref()));
    let loaded = load_raw_config().and_then(validate_config);
    loaded.map(ValidatedConfig::into_inner)
}

fn load_from_yaml(contents: &str) -> Config {
    try_load_from_yaml(contents).expect("load config")
}

fn with_env_var<T>(name: &str, value: Option<&str>, action: impl FnOnce() -> T) -> T {
    let _lock = ENV_LOCK.lock().expect("lock env");
    let _guard = EnvVarGuard::set(name, value);
    action()
}

#[test]
fn apply_dev_mode_profile_switches_to_safe_mocked_runtime() {
    let mut config = ConfigBuilder::for_service_factory_tests().build();
    config.server.status_ui_enabled = false;
    config.codex.browser_mcp.enabled = true;
    config.codex.gitlab_discovery_mcp.enabled = true;
    config.review.mention_commands.enabled = true;

    apply_dev_mode_profile(&mut config);

    assert_eq!(config.gitlab.base_url, crate::config::DEV_MODE_BASE_URL);
    assert!(config.server.status_ui_enabled);
    assert!(!config.codex.browser_mcp.enabled);
    assert!(!config.codex.gitlab_discovery_mcp.enabled);
    assert!(!config.review.mention_commands.enabled);
    assert!(config.database.path.starts_with("/tmp/"));
    assert!(
        config
            .database
            .path
            .contains("codex-gitlab-code-review-dev-")
    );
}

fn base_config_yaml(extra: &str) -> String {
    base_config_yaml_with("", "", extra)
}

fn base_config_yaml_with(review_extra: &str, codex_extra: &str, extra: &str) -> String {
    base_config_yaml_with_targets(
        r#"    repos:
      - "group/repo""#,
        review_extra,
        codex_extra,
        extra,
    )
}

fn base_config_yaml_with_targets(
    gitlab_targets: &str,
    review_extra: &str,
    codex_extra: &str,
    extra: &str,
) -> String {
    format!(
        r#"
gitlab:
  base_url: "https://gitlab.example.com"
  token: "token"
  bot_user_id: 1
  targets:
{}
schedule:
  cron: "* * * * *"
  timezone: null
review:
  max_concurrent: 1
  eyes_emoji: "eyes"
  thumbs_emoji: "thumbsup"
  comment_marker_prefix: "<!-- codex-review:sha="
  stale_in_progress_minutes: 60
  dry_run: false{}
codex:
  image: "ghcr.io/openai/codex-universal:latest"
  timeout_seconds: 300
  auth_host_path: "/root/.codex"
  auth_mount_path: "/root/.codex"
  exec_sandbox: "danger-full-access"{}
database:
  path: "/tmp/state.sqlite"
server:
  bind_addr: "127.0.0.1:0"
{}
"#,
        gitlab_targets, review_extra, codex_extra, extra
    )
}

#[test]
fn transcript_retention_defaults_to_90_days() {
    let config = load_from_yaml(&base_config_yaml(""));
    assert_eq!(config.database.transcript_retention_days, 90);
}

#[test]
fn transcript_retention_rejects_zero_days() {
    let yaml = base_config_yaml("").replace(
        "path: \"/tmp/state.sqlite\"",
        "path: \"/tmp/state.sqlite\"\n  transcript_retention_days: 0",
    );
    let error = try_load_from_yaml(&yaml).expect_err("zero retention must fail config validation");
    assert!(
        error
            .to_string()
            .contains("database.transcript_retention_days must be greater than 0")
    );
}

#[test]
fn defaults_docker_host_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert_eq!(config.docker.host, default_docker_host());
}

#[test]
fn errors_on_unknown_exec_sandbox() {
    let yaml = base_config_yaml("").replace("danger-full-access", "read_only");
    let error = try_load_from_yaml(&yaml).expect_err("unknown sandbox must fail config load");
    let message = format!("{error:#}");
    assert!(message.contains("read_only"), "{message}");
    assert!(message.contains("exec_sandbox"), "{message}");
}

#[test]
fn errors_on_zero_review_concurrency() {
    let yaml = base_config_yaml("").replace("max_concurrent: 1", "max_concurrent: 0");
    let error = try_load_from_yaml(&yaml).expect_err("zero concurrency must fail validation");
    assert!(
        error
            .to_string()
            .contains("review.max_concurrent must be greater than 0")
    );
}

#[test]
fn defaults_docker_host_when_empty() {
    let yaml = base_config_yaml(
        r#"
docker:
  host: ""
"#,
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(config.docker.host, default_docker_host());
}

#[test]
fn defaults_review_instructions_and_deferral_emojis_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert_eq!(config.review.additional_developer_instructions, None);
    assert_eq!(config.review.rate_limit_emoji, "hourglass_flowing_sand");
    assert_eq!(config.review.quota_emoji, "fuelpump");
    assert_eq!(config.review.security.flagged_emoji, "no_entry");
    assert!(config.review.status_comments.enabled);
}

#[test]
fn preserves_status_comments_override() {
    let yaml = base_config_yaml_with(
        r#"
  status_comments:
    enabled: false
"#,
        "",
        "",
    );
    let config = load_from_yaml(&yaml);
    assert!(!config.review.status_comments.enabled);
}

#[test]
fn defaults_mention_commands_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert!(!config.review.mention_commands.enabled);
    assert_eq!(config.review.mention_commands.bot_username, None);
    assert_eq!(config.review.mention_commands.eyes_emoji, None);
    assert_eq!(
        config
            .review
            .mention_commands
            .additional_developer_instructions,
        None
    );
}

#[test]
fn defaults_usage_limit_fallback_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert!(config.codex.fallback_auth_accounts.is_empty());
    assert_eq!(config.codex.usage_limit_fallback_cooldown_seconds, 3600);
    assert_eq!(config.codex.usage_limit_recheck_seconds, 900);
}

#[test]
fn defaults_mcp_server_overrides_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert!(config.codex.mcp_server_overrides.review.is_empty());
    assert!(config.codex.mcp_server_overrides.mention.is_empty());
}

#[test]
fn defaults_session_overrides_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert_eq!(config.codex.session_overrides.review.model, None);
    assert_eq!(config.codex.session_overrides.review.reasoning_effort, None);
    assert_eq!(config.codex.session_overrides.mention.model, None);
    assert_eq!(
        config.codex.session_overrides.mention.reasoning_effort,
        None
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .security_context
            .reasoning_effort
            .as_deref(),
        Some("xhigh")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .security_review
            .reasoning_effort
            .as_deref(),
        Some("high")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .deduplication
            .model
            .as_deref(),
        Some("gpt-5.6-luna")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .deduplication
            .reasoning_effort
            .as_deref(),
        Some("medium")
    );
}

#[test]
fn defaults_reasoning_summary_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert_eq!(
        config.codex.reasoning_summary.review.as_deref(),
        Some("detailed")
    );
    assert_eq!(
        config.codex.reasoning_summary.mention.as_deref(),
        Some("detailed")
    );
}

#[test]
fn defaults_browser_mcp_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert_eq!(config.codex.browser_mcp, BrowserMcpConfig::default());
}

#[test]
fn defaults_work_tmpfs_when_missing() {
    let yaml = base_config_yaml("");
    let config = load_from_yaml(&yaml);
    assert!(!config.codex.work_tmpfs.enabled);
    assert_eq!(config.codex.work_tmpfs.size_mib, None);
}

#[test]
fn preserves_rate_limit_emoji_override() {
    let yaml = base_config_yaml_with(
        r#"
  rate_limit_emoji: "alarm_clock"
"#,
        "",
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(config.review.rate_limit_emoji, "alarm_clock");
}

#[test]
fn preserves_quota_emoji_override() {
    let yaml = base_config_yaml_with(
        r#"
  quota_emoji: "fuelpump"
"#,
        "",
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(config.review.quota_emoji, "fuelpump");
}

#[test]
fn parses_security_config_without_debounce() {
    let yaml = base_config_yaml_with(
        r#"
  security:
    context_ttl_seconds: 900
    min_confidence_score: 0.9
    comment_marker_prefix: "<!-- custom-security-review:sha="
    finding_marker_prefix: "<!-- custom-security-review-finding:sha="
    flagged_emoji: "shield"
    additional_developer_instructions: "Tighten the rubric."
"#,
        "",
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(config.review.security.context_ttl_seconds, 900);
    assert_eq!(config.review.security.min_confidence_score, 0.9);
    assert_eq!(
        config.review.security.comment_marker_prefix,
        "<!-- custom-security-review:sha="
    );
    assert_eq!(
        config.review.security.finding_marker_prefix,
        "<!-- custom-security-review-finding:sha="
    );
    assert_eq!(config.review.security.flagged_emoji, "shield");
    assert_eq!(
        config
            .review
            .security
            .additional_developer_instructions
            .as_deref(),
        Some("Tighten the rubric.")
    );
}

#[test]
fn ignores_legacy_proxy_block() {
    let yaml = base_config_yaml(
        r#"
proxy:
  http_proxy: "http://proxy.internal:3128"
  https_proxy: "http://proxy.internal:3128"
  no_proxy: "localhost"
"#,
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(config.docker.host, default_docker_host());
    assert_eq!(config.server.bind_addr, "127.0.0.1:0");
}

#[test]
fn detects_legacy_proxy_block() {
    let yaml = base_config_yaml(
        r#"
proxy:
  http_proxy: "http://proxy.internal:3128"
"#,
    );
    let file = write_temp_config(&yaml);
    let cfg = config::Config::builder()
        .add_source(config::File::from(file.path()))
        .build()
        .expect("load raw config");

    assert!(legacy_proxy_config_present(&cfg));
}

#[test]
fn loads_mention_commands_overrides() {
    let yaml = base_config_yaml_with(
        r#"
  additional_developer_instructions: "Check performance-sensitive paths."
  mention_commands:
    enabled: true
    bot_username: "botuser"
    eyes_emoji: "inspect"
    additional_developer_instructions: "Prefer small commits."
"#,
        "",
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(
        config.review.additional_developer_instructions.as_deref(),
        Some("Check performance-sensitive paths.")
    );
    assert!(config.review.mention_commands.enabled);
    assert_eq!(
        config.review.mention_commands.bot_username.as_deref(),
        Some("botuser")
    );
    assert_eq!(
        config.review.mention_commands.eyes_emoji.as_deref(),
        Some("inspect")
    );
    assert_eq!(
        config
            .review
            .mention_commands
            .additional_developer_instructions
            .as_deref(),
        Some("Prefer small commits.")
    );
}

#[test]
fn loads_mcp_server_overrides() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  mcp_server_overrides:
    review:
      github: false
      memory: true
    mention:
      github: true
      playwright: false
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(
        config.codex.mcp_server_overrides.review.get("github"),
        Some(&false)
    );
    assert_eq!(
        config.codex.mcp_server_overrides.review.get("memory"),
        Some(&true)
    );
    assert_eq!(
        config.codex.mcp_server_overrides.mention.get("github"),
        Some(&true)
    );
    assert_eq!(
        config.codex.mcp_server_overrides.mention.get("playwright"),
        Some(&false)
    );
}

#[test]
fn loads_session_overrides() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  session_overrides:
    review:
      model: "gpt-5.4"
      reasoning_effort: "high"
    mention:
      model: "gpt-5.4-mini"
      reasoning_effort: "low"
    security_context:
      model: "gpt-5.4"
      reasoning_effort: "medium"
    security_review:
      model: "gpt-5.4"
      reasoning_effort: "xhigh"
    deduplication:
      model: "gpt-dedup"
      reasoning_effort: "low"
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(
        config.codex.session_overrides.review.model.as_deref(),
        Some("gpt-5.4")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .review
            .reasoning_effort
            .as_deref(),
        Some("high")
    );
    assert_eq!(
        config.codex.session_overrides.mention.model.as_deref(),
        Some("gpt-5.4-mini")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .mention
            .reasoning_effort
            .as_deref(),
        Some("low")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .security_context
            .model
            .as_deref(),
        Some("gpt-5.4")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .security_context
            .reasoning_effort
            .as_deref(),
        Some("medium")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .security_review
            .model
            .as_deref(),
        Some("gpt-5.4")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .security_review
            .reasoning_effort
            .as_deref(),
        Some("xhigh")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .deduplication
            .model
            .as_deref(),
        Some("gpt-dedup")
    );
    assert_eq!(
        config
            .codex
            .session_overrides
            .deduplication
            .reasoning_effort
            .as_deref(),
        Some("low")
    );
}

#[test]
fn loads_max_session_override_reasoning_effort() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  session_overrides:
    security_context:
      reasoning_effort: "max"
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(
        config
            .codex
            .session_overrides
            .security_context
            .reasoning_effort
            .as_deref(),
        Some("max")
    );
}

#[test]
fn loads_reasoning_summary_overrides() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  reasoning_summary:
    review: "detailed"
    mention: "none"
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(
        config.codex.reasoning_summary.review.as_deref(),
        Some("detailed")
    );
    assert_eq!(
        config.codex.reasoning_summary.mention.as_deref(),
        Some("none")
    );
}

#[test]
fn loads_browser_mcp_config() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  browser_mcp:
    enabled: true
    server_name: "chrome-devtools"
    browser_image: "chromedp/headless-shell:latest"
    remote_debugging_port: 9222
    browser_args:
      - "--disable-gpu"
      - "--no-sandbox"
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert!(config.codex.browser_mcp.enabled);
    assert_eq!(config.codex.browser_mcp.server_name, "chrome-devtools");
    assert_eq!(
        config.codex.browser_mcp.browser_image,
        "chromedp/headless-shell:latest"
    );
    assert_eq!(config.codex.browser_mcp.remote_debugging_port, 9222);
    assert_eq!(
        config.codex.browser_mcp.browser_args,
        vec!["--disable-gpu".to_string(), "--no-sandbox".to_string()]
    );
    assert!(config.codex.browser_mcp.browser_entrypoint.is_empty());
    assert_eq!(config.codex.browser_mcp.mcp_command, "npx");
    assert_eq!(
        config.codex.browser_mcp.mcp_args,
        vec!["-y".to_string(), "chrome-devtools-mcp@latest".to_string()]
    );
}

#[test]
fn loads_work_tmpfs_config() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  work_tmpfs:
    enabled: true
    size_mib: 512
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert!(config.codex.work_tmpfs.enabled);
    assert_eq!(config.codex.work_tmpfs.size_mib, Some(512));
}

#[test]
fn errors_on_work_tmpfs_size_zero() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  work_tmpfs:
    enabled: true
    size_mib: 0
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.work_tmpfs.size_mib must be greater than 0 when set"));
}

#[test]
fn errors_on_work_tmpfs_size_above_docker_limit() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  work_tmpfs:
    enabled: true
    size_mib: 8796093022208
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.work_tmpfs.size_mib must be at most"));
}

#[test]
fn errors_on_browser_mcp_non_default_port() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  browser_mcp:
    enabled: true
    server_name: "chrome-devtools"
    browser_image: "chromedp/headless-shell:latest"
    remote_debugging_port: 9333
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.browser_mcp.remote_debugging_port must be 9222"));
}

#[test]
fn errors_on_browser_mcp_browser_args_overriding_debug_endpoint() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  browser_mcp:
    enabled: true
    server_name: "chrome-devtools"
    browser_image: "chromedp/headless-shell:latest"
    remote_debugging_port: 9222
    browser_args:
      - "--remote-debugging-port=9333"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("must not override --remote-debugging-port"));
}

#[test]
fn errors_on_browser_mcp_browser_args_overriding_debug_endpoint_split_form() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  browser_mcp:
    enabled: true
    server_name: "chrome-devtools"
    browser_image: "chromedp/headless-shell:latest"
    remote_debugging_port: 9222
    browser_args:
      - "--remote-debugging-address"
      - "127.0.0.2"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("must not override --remote-debugging-address"));
}

#[test]
fn errors_on_browser_mcp_server_name_with_control_characters() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  browser_mcp:
    enabled: true
    server_name: "chrome\ndevtools"
    browser_image: "chromedp/headless-shell:latest"
    remote_debugging_port: 9222
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("must not contain control characters"));
}

#[test]
fn errors_on_browser_mcp_server_name_with_invalid_characters() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  browser_mcp:
    enabled: true
    server_name: "chrome.devtools"
    browser_image: "chromedp/headless-shell:latest"
    remote_debugging_port: 9222
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("must match ^[a-zA-Z0-9_-]+$"));
}

#[test]
fn loads_enabled_gitlab_discovery_mcp_without_allow_rules() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:8081"
    advertise_url: "http://host.docker.internal:8081/mcp"
    clone_root: "/work/mcp"
    allow: []
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert!(config.codex.gitlab_discovery_mcp.enabled);
    assert!(config.codex.gitlab_discovery_mcp.allow.is_empty());
}

#[test]
fn errors_on_gitlab_discovery_mcp_bind_addr_with_port_zero() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "127.0.0.1:0"
    advertise_url: "http://host.docker.internal:8081/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.gitlab_discovery_mcp.bind_addr must include a non-zero port"));
}

#[test]
fn defaults_gitlab_discovery_advertise_url_to_host_gateway_when_unspecified() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:8081"
    advertise_url: ""
    clone_root: "/work/mcp"
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(
        config.codex.gitlab_discovery_mcp.advertise_url,
        "http://host.docker.internal:8081/mcp"
    );
}

#[test]
fn errors_on_duplicate_enabled_injected_mcp_server_names() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  browser_mcp:
    enabled: true
    server_name: "shared-mcp"
    browser_image: "chromedp/headless-shell:latest"
    remote_debugging_port: 9222
  gitlab_discovery_mcp:
    enabled: true
    server_name: "shared-mcp"
    bind_addr: "0.0.0.0:8081"
    advertise_url: "http://host.docker.internal:8081/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains(
        "codex.browser_mcp.server_name and codex.gitlab_discovery_mcp.server_name must be distinct"
    ));
}

#[test]
fn errors_on_http_and_gitlab_discovery_bind_addr_collision() {
    let yaml = r#"
gitlab:
  base_url: "https://gitlab.example.com"
  token: "token"
  bot_user_id: 1
  targets:
    repos:
      - "group/repo"
schedule:
  cron: "* * * * *"
  timezone: null
review:
  max_concurrent: 1
  eyes_emoji: "eyes"
  thumbs_emoji: "thumbsup"
  comment_marker_prefix: "<!-- codex-review:sha="
  stale_in_progress_minutes: 60
  dry_run: false
codex:
  image: "ghcr.io/openai/codex-universal:latest"
  timeout_seconds: 300
  auth_host_path: "/root/.codex"
  auth_mount_path: "/root/.codex"
  exec_sandbox: "danger-full-access"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:8080"
    advertise_url: "http://host.docker.internal:8081/mcp"
    clone_root: "/work/mcp"
database:
  path: "/tmp/state.sqlite"
server:
  bind_addr: "0.0.0.0:8080"
"#;
    let result = try_load_from_yaml(yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains(
"server.bind_addr and codex.gitlab_discovery_mcp.bind_addr must not target the same listener socket"
));
}

#[test]
fn errors_on_http_and_gitlab_discovery_bind_addr_collision_with_expanded_ipv6_wildcard() {
    let yaml = r#"
gitlab:
  base_url: "https://gitlab.example.com"
  token: "token"
  bot_user_id: 1
  targets:
    repos:
      - "group/repo"
schedule:
  cron: "* * * * * *"
review:
  max_concurrent: 1
  eyes_emoji: "eyes"
  thumbs_emoji: "thumbsup"
  comment_marker_prefix: "<!-- codex-review:sha="
  stale_in_progress_minutes: 60
  dry_run: false
codex:
  image: "ghcr.io/openai/codex-universal:latest"
  timeout_seconds: 300
  auth_host_path: "/root/.codex"
  auth_mount_path: "/root/.codex"
  exec_sandbox: "danger-full-access"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "[0:0:0:0:0:0:0:0]:8080"
    advertise_url: "http://host.docker.internal:8081/mcp"
    clone_root: "/work/mcp"
database:
  path: "/tmp/state.sqlite"
server:
  bind_addr: "[::]:8080"
"#;
    let result = try_load_from_yaml(yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains(
"server.bind_addr and codex.gitlab_discovery_mcp.bind_addr must not target the same listener socket"
));
}

#[test]
fn errors_on_mcp_server_override_key_with_invalid_characters() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  mcp_server_overrides:
    review:
      chrome.devtools: false
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("keys must match ^[a-zA-Z0-9_-]+$"));
}

#[test]
fn errors_on_empty_session_override_reasoning_effort() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  session_overrides:
    review:
      reasoning_effort: "   "
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.session_overrides.review.reasoning_effort must not be empty"));
}

#[test]
fn errors_on_unsupported_session_override_reasoning_effort() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  session_overrides:
    mention:
      reasoning_effort: "fast"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains(
        "codex.session_overrides.mention.reasoning_effort must be one of: low, medium, high, xhigh, max"
    ));
}

#[test]
fn errors_on_empty_session_override_model() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  session_overrides:
    review:
      model: "   "
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.session_overrides.review.model must not be empty"));
}

#[test]
fn errors_on_legacy_reasoning_effort_block() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  reasoning_effort:
    review: "high"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.reasoning_effort has been replaced by codex.session_overrides"));
}

#[test]
fn errors_on_empty_reasoning_summary_override() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  reasoning_summary:
    review: "   "
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.reasoning_summary.review must not be empty"));
}

#[test]
fn errors_on_unsupported_reasoning_summary_override() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  reasoning_summary:
    mention: "verbose"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("codex.reasoning_summary.mention must be one of: none, auto, detailed"));
}

#[test]
fn loads_all_target_selector() {
    let yaml = base_config_yaml_with_targets("    repos: all", "", "", "");
    let config = load_from_yaml(&yaml);
    assert!(config.gitlab.targets.repos.is_all());
}

#[test]
fn errors_on_invalid_target_selector() {
    let yaml = base_config_yaml_with_targets("    repos: everything", "", "", "");
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
}

#[test]
fn loads_fallback_auth_accounts_in_declared_order() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  usage_limit_fallback_cooldown_seconds: 120
  usage_limit_recheck_seconds: 45
  fallback_auth_accounts:
    - name: "backup-high"
      auth_host_path: "/root/.codex-backup-high"
    - name: "backup-low"
      auth_host_path: "/root/.codex-backup-low"
"#,
        "",
    );
    let config = load_from_yaml(&yaml);
    assert_eq!(config.codex.usage_limit_fallback_cooldown_seconds, 120);
    assert_eq!(config.codex.usage_limit_recheck_seconds, 45);
    assert_eq!(config.codex.fallback_auth_accounts.len(), 2);
    assert_eq!(config.codex.fallback_auth_accounts[0].name, "backup-high");
    assert_eq!(
        config.codex.fallback_auth_accounts[0].auth_host_path,
        "/root/.codex-backup-high"
    );
    assert_eq!(config.codex.fallback_auth_accounts[1].name, "backup-low");
    assert_eq!(
        config.codex.fallback_auth_accounts[1].auth_host_path,
        "/root/.codex-backup-low"
    );
}

#[test]
fn errors_on_duplicate_fallback_account_name() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  fallback_auth_accounts:
    - name: "backup"
      auth_host_path: "/root/.codex-backup-a"
    - name: "backup"
      auth_host_path: "/root/.codex-backup-b"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("duplicate codex fallback account name"));
}

#[test]
fn errors_on_duplicate_auth_host_path_between_primary_and_fallback() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  fallback_auth_accounts:
    - name: "backup"
      auth_host_path: "/root/.codex"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("duplicate codex auth_host_path"));
}

#[test]
fn errors_on_reserved_primary_fallback_name() {
    let yaml = base_config_yaml_with(
        "",
        r#"
  fallback_auth_accounts:
    - name: "primary"
      auth_host_path: "/root/.codex-backup"
"#,
        "",
    );
    let result = try_load_from_yaml(&yaml);
    assert!(result.is_err());
    let msg = format!("{:#}", result.expect_err("error"));
    assert!(msg.contains("name 'primary' is reserved"));
}

#[test]
fn detects_cluster_service_advertise_urls() {
    let mut config = load_from_yaml(&base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:8081"
    advertise_url: "http://host.docker.internal:8081/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    ));

    config.codex.gitlab_discovery_mcp.advertise_url =
        "http://codex-gitlab-review.default.svc.cluster.local:8081/mcp".to_string();

    assert!(gitlab_discovery_mcp_uses_cluster_service_advertise_url(
        &config.codex
    ));
}

#[test]
fn ignores_non_cluster_service_advertise_urls() {
    let config = load_from_yaml(&base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:8081"
    advertise_url: "http://10.42.0.15:8081/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    ));

    assert!(!gitlab_discovery_mcp_uses_cluster_service_advertise_url(
        &config.codex
    ));
}

#[test]
fn fills_gitlab_discovery_advertise_url_from_pod_ip() {
    let mut config = load_from_yaml(&base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:19091"
    advertise_url: "http://10.42.0.15:19091/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    ));
    config.codex.gitlab_discovery_mcp.advertise_url.clear();

    with_env_var("POD_IP", Some("10.42.0.15"), || {
        apply_gitlab_discovery_mcp_runtime_defaults(&mut config)
            .expect("pod IP default should be applied");
    });

    assert_eq!(
        config.codex.gitlab_discovery_mcp.advertise_url,
        "http://10.42.0.15:19091/mcp"
    );
}

#[test]
fn fills_gitlab_discovery_advertise_url_from_ipv6_pod_ip() {
    let mut config = load_from_yaml(&base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "[::]:8081"
    advertise_url: "http://[fd00::123]:8081/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    ));
    config.codex.gitlab_discovery_mcp.advertise_url.clear();

    with_env_var("POD_IP", Some("fd00::123"), || {
        apply_gitlab_discovery_mcp_runtime_defaults(&mut config)
            .expect("IPv6 pod IP default should be applied");
    });

    assert_eq!(
        config.codex.gitlab_discovery_mcp.advertise_url,
        "http://[fd00::123]:8081/mcp"
    );
}

#[test]
fn falls_back_to_host_gateway_when_pod_ip_is_absent() {
    let mut config = load_from_yaml(&base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:19091"
    advertise_url: "http://10.42.0.15:19091/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    ));
    config.codex.gitlab_discovery_mcp.advertise_url.clear();

    with_env_var("POD_IP", None, || {
        apply_gitlab_discovery_mcp_runtime_defaults(&mut config)
            .expect("host-gateway fallback should be applied");
    });

    assert_eq!(
        config.codex.gitlab_discovery_mcp.advertise_url,
        "http://host.docker.internal:19091/mcp"
    );
}

#[test]
fn falls_back_to_host_gateway_when_pod_ip_family_does_not_match_bind_host() {
    let mut config = load_from_yaml(&base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "0.0.0.0:19091"
    advertise_url: "http://10.42.0.15:19091/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    ));
    config.codex.gitlab_discovery_mcp.advertise_url.clear();

    with_env_var("POD_IP", Some("fd00::123"), || {
        apply_gitlab_discovery_mcp_runtime_defaults(&mut config)
            .expect("host-gateway fallback should be applied for address-family mismatch");
    });

    assert_eq!(
        config.codex.gitlab_discovery_mcp.advertise_url,
        "http://host.docker.internal:19091/mcp"
    );
}

#[test]
fn rejects_pod_ip_default_for_non_wildcard_bind_host() {
    let mut config = load_from_yaml(&base_config_yaml_with(
        "",
        r#"
  gitlab_discovery_mcp:
    enabled: true
    server_name: "gitlab-discovery"
    bind_addr: "127.0.0.1:19091"
    advertise_url: "http://127.0.0.1:19091/mcp"
    clone_root: "/work/mcp"
"#,
        "",
    ));
    config.codex.gitlab_discovery_mcp.advertise_url.clear();

    let err = with_env_var("POD_IP", Some("10.42.0.15"), || {
        apply_gitlab_discovery_mcp_runtime_defaults(&mut config)
            .expect_err("non-wildcard bind host should require an explicit advertise_url")
    });

    assert!(format!("{err:#}").contains("cannot default from POD_IP"));
}
