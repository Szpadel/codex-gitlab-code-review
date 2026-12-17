use super::*;
#[test]
fn raw_response_usage_is_captured_with_cache_write_tokens() -> Result<()> {
    let mut client = empty_app_server_client();
    let mut capture = TurnHistoryCapture::default();
    let outcome = client.handle_turn_notification(
        "rawResponse/completed",
        Some(&json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "responseId": "response-1",
            "usage": {
                "inputTokens": 100,
                "cachedInputTokens": 20,
                "cacheWriteInputTokens": 5,
                "outputTokens": 30,
                "reasoningOutputTokens": 10,
                "totalTokens": 130
            }
        })),
        TurnNotificationContext {
            thread_id: "thread-1",
            turn_id: "turn-1",
            history_capture: &mut capture,
        },
        |_, _| {},
        |_| {},
    )?;

    assert_eq!(outcome, TurnStreamNotificationOutcome::Continue);
    assert_eq!(capture.events.len(), 1);
    assert_eq!(capture.events[0].event_type, "raw_response_completed");
    assert_eq!(
        capture.events[0].payload["usage"]["cacheWriteInputTokens"],
        5
    );
    Ok(())
}

#[test]
fn parse_review_output_pass_without_explanation_or_findings() -> Result<()> {
    let text =
        r#"{"findings":[],"overall_correctness":"patch is correct","overall_explanation":null}"#;
    match parse_review_output(text)? {
        CodexResult::Pass { summary } => {
            assert_eq!(summary, "no issues found");
            Ok(())
        }
        other => bail!("expected pass, got {other:?}"),
    }
}

#[test]
fn parse_review_output_pass_with_summary_and_skips_markdown_heading() -> Result<()> {
    let text = json!({
        "findings": [],
        "overall_correctness": "patch is correct",
        "overall_explanation": "### Summary\n\nAdds caching for product lookups."
    })
    .to_string();
    match parse_review_output(&text)? {
        CodexResult::PassWithComment(comment) => {
            assert_eq!(comment.summary, "Adds caching for product lookups.");
            assert!(comment.findings.is_empty());
            assert_eq!(
                comment.overall_explanation.as_deref(),
                Some("### Summary\n\nAdds caching for product lookups.")
            );
            Ok(())
        }
        other => bail!("expected pass with comment, got {other:?}"),
    }
}

#[test]
fn parse_review_output_pass_with_non_blocking_finding() -> Result<()> {
    let text = json!({
        "findings": [
            {
                "title": "[nit] Drop unused alias",
                "body": "The local variable is only read once.",
                "code_location": {
                    "absolute_file_path": "/work/repo/src/lib.rs",
                    "line_range": { "start": 8, "end": 8 }
                }
            }
        ],
        "overall_correctness": "patch is correct",
        "overall_explanation": "### Summary\n\nClean refactor with one nit."
    })
    .to_string();
    match parse_review_output(&text)? {
        CodexResult::PassWithComment(comment) => {
            assert_eq!(comment.summary, "Clean refactor with one nit.");
            assert_eq!(comment.findings.len(), 1);
            assert_eq!(comment.findings[0].title, "[nit] Drop unused alias");
            assert_eq!(comment.findings[0].priority, None);
            assert_eq!(comment.findings[0].confidence_score, None);
            Ok(())
        }
        other => bail!("expected pass with comment, got {other:?}"),
    }
}

#[test]
fn security_context_output_schema_is_strict_root_object() {
    let schema = DockerCodexRunner::security_context_output_schema();
    assert_eq!(
        schema.get("additionalProperties"),
        Some(&serde_json::Value::Bool(false))
    );
}

#[test]
fn parse_review_output_rejects_unstructured_and_invalid_payloads() {
    for raw in [
        "",
        "Looks good overall\n\n- minor nit",
        "```json\n{\"findings\":[],\"overall_correctness\":\"patch is correct\"}\n```",
        "{}",
        r#"{"verdict":"pass","summary":"ok","comment_markdown":""}"#,
        r#"{"findings":[],"overall_explanation":"missing verdict"}"#,
        r#"{"findings":[],"overall_correctness":"maybe","overall_explanation":null}"#,
        r#"{"findings":[],"overall_correctness":"patch is incorrect","overall_explanation":null}"#,
    ] {
        assert!(
            parse_review_output(raw).is_err(),
            "expected error for {raw:?}"
        );
    }
}

#[test]
fn parse_review_output_structured_findings_json() -> Result<()> {
    let text = r#"{
      "findings": [
        {
          "title": "[blocker] Use safer cache invalidation",
          "body": "This can leave stale entries in the process cache.",
          "code_location": {
            "absolute_file_path": "/work/repo/src/cache.rs",
            "line_range": { "start": 14, "end": 16 }
          }
        }
      ],
      "overall_correctness": "patch is incorrect",
      "overall_explanation": "The patch has one correctness issue."
    }"#;
    let result = parse_review_output(text)?;
    match result {
        CodexResult::Comment(comment) => {
            assert_eq!(comment.summary, "The patch has one correctness issue.");
            assert_eq!(
                comment.overall_explanation.as_deref(),
                Some("The patch has one correctness issue.")
            );
            assert_eq!(comment.findings.len(), 1);
            assert_eq!(
                comment.findings[0].title,
                "[blocker] Use safer cache invalidation"
            );
            assert_eq!(
                comment.findings[0].code_location.absolute_file_path,
                "/work/repo/src/cache.rs"
            );
            assert_eq!(comment.findings[0].code_location.line_range.start, 14);
            assert_eq!(comment.findings[0].code_location.line_range.end, 16);
            assert!(comment.body.contains("Review comment:"));
            Ok(())
        }
        other => bail!("expected comment, got {other:?}"),
    }
}

#[test]
fn parse_security_review_output_filters_low_confidence_findings() -> Result<()> {
    let text = r#"{
      "findings": [
        {
          "title": "[P1] Reject missing auth check",
          "body": "The endpoint can be reached without the intended guard.",
          "confidence_score": 0.84,
          "priority": 1,
          "code_location": {
            "absolute_file_path": "/work/repo/src/auth.rs",
            "line_range": { "start": 14, "end": 16 }
          }
        }
      ],
      "overall_correctness": "patch is incorrect",
      "overall_explanation": "No confirmed security issues after validation.",
      "overall_confidence_score": 0.84
    }"#;
    let result =
        parse_review_output_for_lane(text, crate::review_lane::ReviewLane::Security, Some(0.85))?;
    match result {
        CodexResult::Pass { summary } => {
            assert_eq!(summary, "No confirmed security issues after validation.");
            Ok(())
        }
        _ => bail!("expected pass"),
    }
}

#[test]
fn parse_security_review_output_rejects_unstructured_text() {
    let err = parse_review_output_for_lane(
        "This patch looks safe.",
        crate::review_lane::ReviewLane::Security,
        Some(0.85),
    )
    .expect_err("security review should reject prose output");
    assert!(
        err.to_string()
            .contains("security review output must be a structured JSON object")
    );
}

#[test]
fn parse_security_review_output_rejects_wrapped_json() {
    let text = r#"Security review result:
{
  "findings": [],
  "overall_correctness": "patch is correct",
  "overall_explanation": "No confirmed issues."
}"#;
    let err =
        parse_review_output_for_lane(text, crate::review_lane::ReviewLane::Security, Some(0.85))
            .expect_err("security review should reject prose-wrapped JSON output");
    assert!(
        err.to_string()
            .contains("security review output must be a structured JSON object")
    );
}

#[test]
fn parse_security_review_output_rejects_empty_text() {
    let err =
        parse_review_output_for_lane("", crate::review_lane::ReviewLane::Security, Some(0.85))
            .expect_err("security review should reject empty output");
    assert!(
        err.to_string()
            .contains("security review output must be a structured JSON object")
    );
}

#[test]
fn parse_security_review_output_rejects_findings_without_confidence() {
    let text = r#"{
      "findings": [
        {
          "title": "[P1] Missing auth guard",
          "body": "An attacker can reach the endpoint without the intended check.",
          "priority": 1,
          "code_location": {
            "absolute_file_path": "/work/repo/src/auth.rs",
            "line_range": { "start": 14, "end": 16 }
          }
        }
      ],
      "overall_correctness": "patch is incorrect",
      "overall_explanation": "A security issue was found."
    }"#;
    let err =
        parse_review_output_for_lane(text, crate::review_lane::ReviewLane::Security, Some(0.85))
            .expect_err("security review should reject findings without confidence");
    assert!(
        err.to_string()
            .contains("security review findings must include confidence_score")
    );
}

#[test]
fn parse_security_review_output_rejects_invalid_confidence_threshold() {
    let text = r#"{
      "findings": [
        {
          "title": "[P1] Missing auth guard",
          "body": "An attacker can reach the endpoint without the intended check.",
          "confidence_score": 0.91,
          "priority": 1,
          "code_location": {
            "absolute_file_path": "/work/repo/src/auth.rs",
            "line_range": { "start": 14, "end": 16 }
          }
        }
      ],
      "overall_correctness": "patch is incorrect",
      "overall_explanation": "A security issue was found."
    }"#;
    let err =
        parse_review_output_for_lane(text, crate::review_lane::ReviewLane::Security, Some(1.5))
            .expect_err("security review should reject invalid thresholds");
    assert!(err.to_string().contains(
        "security review min_confidence_score must be a finite number between 0.0 and 1.0"
    ));
}

#[test]
fn parse_security_review_output_rejects_invalid_finding_confidence_scores() {
    let text = r#"{
      "findings": [
        {
          "title": "[P1] Missing auth guard",
          "body": "An attacker can reach the endpoint without the intended check.",
          "confidence_score": 7,
          "priority": 1,
          "code_location": {
            "absolute_file_path": "/work/repo/src/auth.rs",
            "line_range": { "start": 14, "end": 16 }
          }
        }
      ],
      "overall_correctness": "patch is incorrect",
      "overall_explanation": "A security issue was found."
    }"#;
    let err =
        parse_review_output_for_lane(text, crate::review_lane::ReviewLane::Security, Some(0.85))
            .expect_err("security review should reject invalid finding confidence");
    assert!(
        err.to_string().contains(
            "security review findings must use confidence_score values between 0.0 and 1.0"
        )
    );
}

#[test]
fn parse_security_review_output_accepts_nullable_optional_fields() -> Result<()> {
    let text = r#"{
      "findings": [],
      "overall_correctness": "patch is correct",
      "overall_explanation": null,
      "overall_confidence_score": null
    }"#;
    let result =
        parse_review_output_for_lane(text, crate::review_lane::ReviewLane::Security, Some(0.85))?;
    match result {
        CodexResult::Pass { summary } => {
            assert_eq!(summary, "no confirmed security issues found");
            Ok(())
        }
        _ => bail!("expected pass"),
    }
}

#[test]
fn parse_security_review_output_preserves_advisory_body() -> Result<()> {
    let finding_body = r#"### Description

# Missing authorization guard exposes tenant data

**Severity:** HIGH
**CWE:** CWE-862 (Missing Authorization)
**Component:** `api/auth`
**Affected versions:** current MR branch
**File:** `/work/repo/src/auth.rs`

## Summary

Untrusted callers can reach /work/repo/src/auth.rs:14 without the tenant authorization guard.

## Vulnerable code

```rust
return Ok(user);
```

The early return bypasses the role check that previously guarded the privileged handler.

## Exploitation

Preconditions:

1. The endpoint remains reachable to ordinary API clients.
2. The attacker has any valid session.

Steps:

1. Send the authenticated request sequence described near /work/repo/src/http.rs:22.
2. The request reaches the privileged handler without the tenant check at /work/repo/src/auth.rs:14-16.

## Impact

HIGH because the bug allows cross-tenant data exposure through an authenticated API path.

## Reproduction

Run `cargo test auth_allows_cross_tenant_request` after applying the MR branch.

## Suggested fix

Move the tenant authorization check before the early return and add a regression test for cross-tenant requests."#;
    let text = json!({
        "findings": [
            {
                "title": "Missing authorization guard exposes tenant data",
                "body": finding_body,
                "confidence_score": 0.91,
                "priority": null,
                "code_location": {
                    "absolute_file_path": "/work/repo/src/auth.rs",
                    "line_range": { "start": 14, "end": 16 }
                }
            }
        ],
        "overall_correctness": "patch is incorrect",
        "overall_explanation": "The patch introduces a confirmed auth bypass.",
        "overall_confidence_score": 0.91
    })
    .to_string();
    let result =
        parse_review_output_for_lane(&text, crate::review_lane::ReviewLane::Security, Some(0.85))?;

    match result {
        CodexResult::Comment(comment) => {
            assert_eq!(
                comment.overall_explanation.as_deref(),
                Some("The patch introduces a confirmed auth bypass.")
            );
            assert_eq!(comment.findings.len(), 1);
            assert_eq!(comment.findings[0].body, finding_body);
            assert_eq!(comment.findings[0].priority, None);
            let expected_body = format!(
                "The patch introduces a confirmed auth bypass.\n\nReview comment:\n\n- Missing authorization guard exposes tenant data — /work/repo/src/auth.rs:14-16\n  {}",
                finding_body.replace('\n', "\n  ")
            );
            assert_eq!(comment.body, expected_body);
            Ok(())
        }
        _ => bail!("expected comment"),
    }
}

#[test]
fn parse_security_review_output_rejects_incorrect_verdict_without_confirmed_findings() {
    let text = r#"{
      "findings": [],
      "overall_correctness": "patch is incorrect",
      "overall_explanation": "The patch is unsafe."
    }"#;
    let err =
        parse_review_output_for_lane(text, crate::review_lane::ReviewLane::Security, Some(0.85))
            .expect_err("security review should reject incorrect verdict without findings");
    assert!(
        err.to_string()
            .contains("security review marked patch incorrect without confirmed findings")
    );
}

#[test]
fn handle_turn_notification_enriches_agent_message_from_deltas() -> Result<()> {
    let mut client = empty_app_server_client();
    let mut capture = TurnHistoryCapture::default();
    client.handle_turn_notification(
        "item/agentMessage/delta",
        Some(&json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "itemId": "item-1",
            "delta": "Reply from deltas"
        })),
        TurnNotificationContext {
            thread_id: "thread-1",
            turn_id: "turn-1",
            history_capture: &mut capture,
        },
        |_, _| {},
        |_| {},
    )?;

    let mut completed = None;
    client.handle_turn_notification(
        "item/completed",
        Some(&json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "item": {
                "id": "item-1",
                "type": "AgentMessage",
                "phase": "final"
            }
        })),
        TurnNotificationContext {
            thread_id: "thread-1",
            turn_id: "turn-1",
            history_capture: &mut capture,
        },
        |_, _| {},
        |item| completed = Some(item.clone()),
    )?;

    let completed = completed.context("completed agent message")?;
    assert_eq!(completed["text"], "Reply from deltas");
    let events = capture.take_pending();
    assert_eq!(events.len(), 1);
    assert!(events[0].payload["createdAt"].is_string());
    assert_eq!(events[0].payload["text"], "Reply from deltas");
    Ok(())
}

#[test]
fn handle_turn_notification_enriches_command_output_from_deltas() -> Result<()> {
    let mut client = empty_app_server_client();
    let mut capture = TurnHistoryCapture::default();
    client.handle_turn_notification(
        "item/commandExecution/outputDelta",
        Some(&json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "itemId": "cmd-1",
            "delta": "line one\nline two"
        })),
        TurnNotificationContext {
            thread_id: "thread-1",
            turn_id: "turn-1",
            history_capture: &mut capture,
        },
        |_, _| {},
        |_| {},
    )?;

    let mut completed = None;
    client.handle_turn_notification(
        "item/completed",
        Some(&json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "item": {
                "id": "cmd-1",
                "type": "commandExecution",
                "command": "cargo test",
                "status": "completed"
            }
        })),
        TurnNotificationContext {
            thread_id: "thread-1",
            turn_id: "turn-1",
            history_capture: &mut capture,
        },
        |_, _| {},
        |item| completed = Some(item.clone()),
    )?;

    let completed = completed.context("completed command")?;
    assert_eq!(completed["aggregatedOutput"], "line one\nline two");
    let events = capture.take_pending();
    assert_eq!(events.len(), 1);
    assert!(events[0].payload["createdAt"].is_string());
    assert_eq!(events[0].payload["aggregatedOutput"], "line one\nline two");
    Ok(())
}

#[test]
fn handle_turn_notification_classifies_cyber_policy_turn_error() -> Result<()> {
    let mut client = empty_app_server_client();
    let mut capture = TurnHistoryCapture::default();
    let message = "This content was flagged for possible cybersecurity risk. If this seems wrong, try rephrasing your request. If you’re doing authorized security work that requires more cyber permissive safeguards, apply for Daybreak access via https://platform.openai.com/settings/organization/status-and-access before retrying.";

    let err = client
        .handle_turn_notification(
            "turn/completed",
            Some(&json!({
                "threadId": "thread-1",
                "turnId": "turn-1",
                "turn": {
                    "status": "failed",
                    "error": { "message": message, "codexErrorInfo": "cyberPolicy" }
                }
            })),
            TurnNotificationContext {
                thread_id: "thread-1",
                turn_id: "turn-1",
                history_capture: &mut capture,
            },
            |_, _| {},
            |_| {},
        )
        .expect_err("flagged turn should return an error");

    assert!(err.downcast_ref::<SecurityReviewContentFlagged>().is_some());
    assert_eq!(err.to_string(), message);
    Ok(())
}

#[test]
fn handle_turn_notification_persists_failed_turn_error() -> Result<()> {
    let mut client = empty_app_server_client();
    let mut capture = TurnHistoryCapture::default();

    let err = match client.handle_turn_notification(
        "turn/completed",
        Some(&json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "turn": {
                "status": "failed",
                "error": { "message": "model stream closed before final response" }
            }
        })),
        TurnNotificationContext {
            thread_id: "thread-1",
            turn_id: "turn-1",
            history_capture: &mut capture,
        },
        |_, _| {},
        |_| {},
    ) {
        Ok(_) => bail!("expected failed turn notification to return an error"),
        Err(err) => err,
    };

    assert!(format!("{err:#}").contains("model stream closed before final response"));
    let events = capture.take_pending();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "turn_completed");
    assert_eq!(events[0].payload["status"], "failed");
    assert_eq!(
        events[0].payload["error"],
        "model stream closed before final response"
    );
    Ok(())
}
