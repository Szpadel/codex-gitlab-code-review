use super::*;
use crate::gitlab::{DiscussionNote, GitLabUser, MergeRequestDiscussion};
use crate::review_deduplication::ReviewDiscussionSource;
use tracing::instrument::WithSubscriber;

const BOT_USER_ID: u64 = 7;
const FINDING_MARKER_PREFIX: &str = "<!-- codex-review-finding:sha=";

fn scripted_turn(thread_id: &str, turn_id: &str, message: &str) -> [ScriptedAppRequest; 2] {
    [
        ScriptedAppRequest::result("thread/start", json!({ "thread": { "id": thread_id } })),
        ScriptedAppRequest::result("turn/start", json!({ "turn": { "id": turn_id } }))
            .with_after_response(vec![
                ScriptedAppChunk::Json(json!({
                    "method": "turn/started",
                    "params": { "threadId": thread_id, "turnId": turn_id }
                })),
                ScriptedAppChunk::Json(json!({
                    "method": "item/completed",
                    "params": {
                        "threadId": thread_id,
                        "turnId": turn_id,
                        "item": { "id": "message", "type": "agentMessage", "text": message }
                    }
                })),
                ScriptedAppChunk::Json(json!({
                    "method": "turn/completed",
                    "params": {
                        "threadId": thread_id,
                        "turnId": turn_id,
                        "turn": { "status": "completed" }
                    }
                })),
            ]),
    ]
}

fn review_output(titles: &[&str]) -> String {
    let findings = titles
        .iter()
        .map(|title| {
            json!({
                "title": title,
                "body": "Defect details.",
                "code_location": {
                    "absolute_file_path": "/work/repo/group/repo/src/lib.rs",
                    "line_range": { "start": 4, "end": 4 }
                }
            })
        })
        .collect::<Vec<_>>();
    json!({
        "findings": findings,
        "overall_correctness": "patch is incorrect",
        "overall_explanation": "Needs changes."
    })
    .to_string()
}

fn bot_thread(discussion_id: &str, body: &str) -> MergeRequestDiscussion {
    MergeRequestDiscussion {
        id: discussion_id.to_string(),
        individual_note: false,
        notes: vec![DiscussionNote {
            id: 1,
            body: body.to_string(),
            author: GitLabUser {
                id: BOT_USER_ID,
                username: None,
                name: None,
            },
            system: false,
            in_reply_to_id: None,
            created_at: None,
        }],
    }
}

/// Runs a full review against threads `thread-a` and `thread-b`.
/// Returns the resulting comment and the captured logs.
async fn review_with_deduplication_matches(
    codex: CodexConfig,
    finding_titles: &[&str],
    matches: &[(&str, &str)],
) -> Result<(ReviewComment, String)> {
    let duplicates = matches
        .iter()
        .map(|(finding_id, discussion_id)| {
            json!({ "finding_id": finding_id, "discussion_id": discussion_id })
        })
        .collect::<Vec<_>>();
    let mut requests = vec![ScriptedAppRequest::result("initialize", json!({}))];
    requests.extend(scripted_turn(
        "review-thread",
        "review-turn",
        &review_output(finding_titles),
    ));
    requests.extend(scripted_turn(
        "dedup-thread",
        "dedup-turn",
        &json!({ "duplicates": duplicates }).to_string(),
    ));
    let harness = Arc::new(FakeRunnerHarness::default());
    harness.push_app_server(ScriptedAppServer::from_requests(requests));
    harness.push_exec_output(
        ExecContainerCommandRequest {
            container_id: "app-1".to_string(),
            command: auxiliary_git_exec_command(&[
                "merge-base".to_string(),
                "HEAD".to_string(),
                "main".to_string(),
            ]),
            cwd: Some("/work/repo/group/repo".to_string()),
            env: None,
        },
        ContainerExecOutput {
            exit_code: 0,
            stdout: "merge-base-sha\n".to_string(),
            stderr: String::new(),
        },
    );
    let runner = test_runner_with_fake_runtime(codex, false, harness, None).await;
    let mut ctx = review_context_with_target_branch(Some("main"));
    ctx.discussion_source = Some(Arc::new(ReviewDiscussionSource::from_discussions(
        vec![
            bot_thread("thread-a", "Preserve horizontal scrolling"),
            bot_thread("thread-b", "Preserve horizontal scrolling"),
        ],
        BOT_USER_ID,
        FINDING_MARKER_PREFIX.to_string(),
        vec![FINDING_MARKER_PREFIX.to_string()],
    )));

    let log = LogCapture(Arc::new(Mutex::new(Vec::new())));
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let result = runner.run_review(ctx).with_subscriber(subscriber).await?;
    let CodexResult::Comment(comment) = result else {
        bail!("expected comment result");
    };
    let output = String::from_utf8(log.0.lock().unwrap().clone())?;
    Ok((comment, output))
}

fn titles(comment: &ReviewComment) -> Vec<&str> {
    comment
        .findings
        .iter()
        .map(|finding| finding.title.as_str())
        .collect()
}

#[tokio::test]
async fn finding_matching_several_threads_is_omitted_once() -> Result<()> {
    let (comment, _) = review_with_deduplication_matches(
        test_codex_config(),
        &["Repeated on every commit", "Matches one thread", "New"],
        &[
            ("finding-0", "thread-a"),
            ("finding-0", "thread-b"),
            ("finding-1", "thread-a"),
        ],
    )
    .await?;

    assert_eq!(titles(&comment), ["New"]);
    assert_eq!(comment.omitted_duplicate_count, 2);
    Ok(())
}

#[tokio::test]
async fn unknown_thread_match_is_skipped_without_losing_valid_matches() -> Result<()> {
    let (comment, log) = review_with_deduplication_matches(
        test_codex_config(),
        &[
            "Known thread",
            "Only unknown thread",
            "Unknown and known thread",
        ],
        &[
            ("finding-0", "thread-a"),
            ("finding-1", "missing-thread"),
            ("finding-2", "missing-thread"),
            ("finding-2", "thread-b"),
        ],
    )
    .await?;

    assert_eq!(titles(&comment), ["Only unknown thread"]);
    assert_eq!(comment.omitted_duplicate_count, 2);
    let skipped = log
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("missing-thread"))
        .collect::<Vec<_>>();
    assert_eq!(skipped.len(), 2, "{log}");
    assert!(
        skipped
            .iter()
            .all(|line| line.contains("group/repo") && line.contains("iid=11")),
        "{log}"
    );
    Ok(())
}

#[tokio::test]
async fn rejected_output_keeps_findings_and_logs_cause_with_browser_diagnostics() -> Result<()> {
    let mut codex = test_codex_config();
    codex.browser_mcp.enabled = true;
    let (comment, log) = review_with_deduplication_matches(
        codex,
        &["First", "Second"],
        &[("finding-0", "thread-a"), ("finding-9", "thread-a")],
    )
    .await?;

    assert_eq!(titles(&comment), ["First", "Second"]);
    assert_eq!(comment.omitted_duplicate_count, 0);
    let (_, failure) = log
        .split_once("review deduplication failed")
        .expect("deduplication failure is logged");
    assert!(failure.contains("browser container diagnostics"), "{log}");
    assert!(failure.contains("unknown finding id"), "{log}");
    Ok(())
}
