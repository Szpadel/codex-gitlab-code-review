use super::*;
use serde_json::json;

const FIRST_HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_HEAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const REPEATED: &str = "Preserve horizontal scrolling";
const FRESH: &str = "Handle missing breakpoints";

fn scripted_turn(id: &str, message: &str) -> [ScriptedAppRequest; 2] {
    let thread_id = format!("{id}-thread");
    let turn_id = format!("{id}-turn");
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

fn review_turn(titles: &[&str]) -> [ScriptedAppRequest; 2] {
    let findings = titles
        .iter()
        .map(|title| {
            json!({
                "title": title,
                "body": "Defect details.",
                "code_location": {
                    "absolute_file_path": "/work/repo/group/repo/src/lib.rs",
                    "line_range": { "start": 10, "end": 10 }
                }
            })
        })
        .collect::<Vec<_>>();
    scripted_turn(
        "review",
        &json!({
            "findings": findings,
            "overall_correctness": "patch is incorrect",
            "overall_explanation": "Needs changes."
        })
        .to_string(),
    )
}

fn app_server(turns: impl IntoIterator<Item = ScriptedAppRequest>) -> ScriptedAppServer {
    let mut requests = vec![ScriptedAppRequest::result("initialize", json!({}))];
    requests.extend(turns);
    ScriptedAppServer::from_requests(requests)
}

fn diff_version(id: u64, head: &str) -> MergeRequestDiffVersion {
    MergeRequestDiffVersion {
        id,
        head_commit_sha: head.to_string(),
        base_commit_sha: "base".to_string(),
        start_commit_sha: "start".to_string(),
    }
}

/// Reviews with inline comments enabled. Line 10 of `src/lib.rs` is in the diff of `SECOND_HEAD`.
async fn review_service(
    inner: &Arc<FakeGitLab>,
    harness: &Arc<FakeRunnerHarness>,
) -> Result<(ReviewService, Arc<InlineReviewGitLab>)> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;
    let mut gitlab = InlineReviewGitLab::new(
        Arc::clone(inner),
        vec![diff_version(2, SECOND_HEAD), diff_version(1, FIRST_HEAD)],
        vec![MergeRequestDiff {
            old_path: "src/lib.rs".to_string(),
            new_path: "src/lib.rs".to_string(),
            diff: "@@ -10,1 +10,1 @@\n-old\n+new\n".to_string(),
            new_file: false,
            deleted_file: false,
            renamed_file: false,
            collapsed: false,
            too_large: false,
        }],
    );
    gitlab.persist_writes = true;
    let gitlab = Arc::new(gitlab);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let runner = DockerCodexRunner::new_with_test_runtime(
        config.codex.clone(),
        url::Url::parse("https://gitlab.example.com")?,
        gitlab.clone(),
        Arc::clone(&state),
        None,
        RunnerRuntimeOptions {
            gitlab_token: config.gitlab.token.clone(),
            log_all_json: false,
            owner_id: state.service_state.get_or_create_review_owner_id().await?,
            mention_commands_active: false,
            review_additional_developer_instructions: None,
        },
        harness.clone(),
    );
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );
    Ok((service, gitlab))
}

/// Reports `REPEATED` and `FRESH`. The model can only match `REPEATED` to the
/// earlier comment `discussion-1` if the service offers that comment.
fn review_with_repeated_finding() -> ScriptedAppServer {
    app_server(
        review_turn(&[REPEATED, FRESH])
            .into_iter()
            .chain(scripted_turn(
                "dedup",
                &json!({
                    "duplicates": [{ "finding_id": "finding-0", "discussion_id": "discussion-1" }]
                })
                .to_string(),
            )),
    )
}

fn published_count(gitlab: &InlineReviewGitLab, title: &str) -> usize {
    gitlab
        .created_note_bodies()
        .into_iter()
        .chain(gitlab.created_overview_discussions())
        .chain(
            gitlab
                .created_diff_discussions()
                .into_iter()
                .map(|discussion| discussion.body),
        )
        .map(|body| body.matches(title).count())
        .sum()
}

/// The head moves during the first review, so its findings cannot be posted
/// inline. The second review reports the same finding on the new head.
#[tokio::test]
async fn finding_reported_before_and_after_head_moves_is_published_once() -> Result<()> {
    let inner = fake_gitlab(vec![mr(1, FIRST_HEAD)]);
    let harness = Arc::new(FakeRunnerHarness::default());
    harness.push_app_server(app_server(review_turn(&[REPEATED])));
    harness.push_app_server(review_with_repeated_finding());
    let (service, gitlab) = review_service(&inner, &harness).await?;

    service.scan_once().await?;
    inner.mrs.lock().unwrap()[0].sha = Some(SECOND_HEAD.to_string());
    service.scan_once().await?;

    assert_eq!(
        harness.app_server_starts().len(),
        2,
        "both heads are reviewed"
    );
    assert_eq!(published_count(&gitlab, FRESH), 1);
    assert_eq!(published_count(&gitlab, REPEATED), 1);
    Ok(())
}

#[tokio::test]
async fn finding_from_an_earlier_note_is_not_posted_again() -> Result<()> {
    let inner = fake_gitlab(vec![mr(1, SECOND_HEAD)]);
    inner.discussions.lock().unwrap().insert(
        ("group/repo".to_string(), 1),
        vec![MergeRequestDiscussion {
            id: "discussion-1".to_string(),
            individual_note: true,
            notes: vec![DiscussionNote {
                id: 1,
                body: format!(
                    "Review comment:\n\n- {REPEATED}\n\n<!-- codex-review-finding:sha={FIRST_HEAD} key=0123456789abcdef -->"
                ),
                author: inner.bot_user.clone(),
                system: false,
                in_reply_to_id: None,
                created_at: None,
            }],
        }],
    );
    let harness = Arc::new(FakeRunnerHarness::default());
    harness.push_app_server(review_with_repeated_finding());
    let (service, gitlab) = review_service(&inner, &harness).await?;

    service.scan_once().await?;

    assert_eq!(published_count(&gitlab, FRESH), 1);
    assert_eq!(published_count(&gitlab, REPEATED), 0);
    Ok(())
}
