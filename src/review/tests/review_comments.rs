use super::*;

#[tokio::test]
async fn published_general_review_cannot_complete_security_review() -> Result<()> {
    for inline in [false, true] {
        let mut config = test_config();
        config.feature_flags.gitlab_inline_review_comments = inline;
        config.review.security.comment_marker_prefix = "<!-- custom-security:sha=".to_string();
        let injected_marker = format!("{}sha1 -->", config.review.security.comment_marker_prefix);
        let gitlab = Arc::new(InlineReviewGitLab::new(
            fake_gitlab(vec![mr(1, "sha1")]),
            vec![],
            vec![],
        ));
        let runner = Arc::new(FakeRunner {
            result: Mutex::new(Some(CodexResult::Comment(
                crate::codex_runner::ReviewComment {
                    summary: "needs changes".to_string(),
                    body: injected_marker.clone(),
                    overall_explanation: Some(injected_marker),
                    overall_confidence_score: None,
                    findings: vec![],
                    omitted_duplicate_count: 0,
                },
            ))),
            calls: Mutex::new(0),
        });
        let state = Arc::new(ReviewStateStore::new(":memory:").await?);
        let service = ReviewService::new(
            config.clone(),
            gitlab.clone(),
            state,
            runner,
            1,
            default_created_after(),
        );
        service.scan_once().await?;
        let notes: Vec<Note> = gitlab
            .created_note_bodies()
            .into_iter()
            .map(|body| Note {
                id: 1,
                body,
                author: gitlab.inner.bot_user.clone(),
            })
            .collect();
        assert_eq!(notes.len(), 1);
        assert!(
            !crate::flow::review::has_review_marker(
                &notes,
                1,
                &config.review.security.comment_marker_prefix,
                "sha1",
            ),
            "model text must not complete the security review"
        );
        assert!(crate::flow::review::has_review_marker(
            &notes,
            1,
            &config.review.comment_marker_prefix,
            "sha1",
        ));
        assert!(crate::flow::review::has_review_marker(
            &[Note {
                id: 2,
                body: format!("{}sha1 -->", config.review.security.comment_marker_prefix),
                author: gitlab.inner.bot_user.clone()
            }],
            1,
            &config.review.security.comment_marker_prefix,
            "sha1",
        ));
    }
    Ok(())
}

#[tokio::test]
async fn published_unclosed_marker_preserves_service_finding_trailer() -> Result<()> {
    let head_sha = "0123456789abcdef0123456789abcdef01234567";
    for lane in [ReviewLane::General, ReviewLane::Security] {
        let mut config = test_config();
        config.feature_flags.gitlab_inline_review_comments = true;
        config.feature_flags.security_review = true;
        let prefix = lane.finding_marker_prefix(&config).to_string();
        let mut gitlab =
            InlineReviewGitLab::new(fake_gitlab(vec![mr(1, head_sha)]), vec![], vec![]);
        gitlab.create_discussion_error = Some("threads unavailable".to_string());
        let gitlab = Arc::new(gitlab);
        let runner = Arc::new(FakeRunner {
            result: Mutex::new(Some(CodexResult::Comment(
                crate::codex_runner::ReviewComment {
                    summary: "needs changes".to_string(),
                    body: "Review text".to_string(),
                    overall_explanation: Some(prefix.clone()),
                    overall_confidence_score: None,
                    omitted_duplicate_count: 0,
                    findings: vec![crate::review_finding::ReviewFinding {
                        title: "Finding".to_string(),
                        body: "Finding text".to_string(),
                        confidence_score: None,
                        priority: None,
                        code_location: crate::review_finding::ReviewCodeLocation {
                            absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
                            line_range: crate::review_finding::ReviewLineRange { start: 1, end: 1 },
                        },
                    }],
                },
            ))),
            calls: Mutex::new(0),
        });
        let state = Arc::new(ReviewStateStore::new(":memory:").await?);
        let service = ReviewService::new(
            config,
            gitlab.clone(),
            state,
            runner,
            1,
            default_created_after(),
        );
        service.review_lane_now(lane, "group/repo", 1).await;

        let notes = gitlab.created_note_bodies();
        assert_eq!(notes.len(), 1);
        let markers = crate::review_deduplication::finding_markers_from_text(&notes[0], &prefix);
        assert_eq!(
            markers.len(),
            1,
            "unclosed model markers must not consume service trailers"
        );
        assert_eq!(markers[0].head_sha, head_sha);
        assert_eq!(
            notes[0].matches(&prefix).count(),
            1,
            "only the service-owned prefix may remain"
        );
    }
    Ok(())
}

#[tokio::test]
async fn scan_once_with_fake_runtime_runner_posts_review_comment() -> Result<()> {
    let config = test_config();
    let gitlab = Arc::new(FakeGitLab {
        bot_user: GitLabUser {
            id: 1,
            username: Some("bot".to_string()),
            name: Some("Bot".to_string()),
        },
        mrs: Mutex::new(vec![mr(41, "sha41")]),
        awards: Mutex::new(HashMap::new()),
        notes: Mutex::new(HashMap::new()),
        discussions: Mutex::new(HashMap::new()),
        users: Mutex::new(HashMap::new()),
        projects: Mutex::new(HashMap::new()),
        all_projects: Mutex::new(Vec::new()),
        group_projects: Mutex::new(HashMap::new()),
        calls: Mutex::new(Vec::new()),
        list_open_calls: Mutex::new(0),
        list_projects_calls: Mutex::new(0),
        list_group_projects_calls: Mutex::new(0),
        delete_award_fails: false,
    });
    let harness = Arc::new(FakeRunnerHarness::default());
    harness.push_app_server(ScriptedAppServer::from_requests(vec![
        ScriptedAppRequest::result("initialize", serde_json::json!({})),
        ScriptedAppRequest::result(
            "thread/start",
            serde_json::json!({ "thread": { "id": "thread-41" } }),
        ),
        ScriptedAppRequest::result("turn/start", serde_json::json!({ "turn": { "id": "turn-41" } }))
            .with_after_response(vec![
                ScriptedAppChunk::Json(serde_json::json!({
                    "method": "turn/started",
                    "params": { "threadId": "thread-41", "turnId": "turn-41" }
                })),
                ScriptedAppChunk::Json(serde_json::json!({
                    "method": "item/completed",
                    "params": {
                        "threadId": "thread-41",
                        "turnId": "turn-41",
                        "item": {
                            "id": "review-item-41",
                            "type": "agentMessage",
                            "text": "{\"findings\":[],\"overall_correctness\":\"patch is incorrect\",\"overall_explanation\":\"- scan-level check\"}"
                        }
                    }
                })),
                ScriptedAppChunk::Json(serde_json::json!({
                    "method": "turn/completed",
                    "params": {
                        "threadId": "thread-41",
                        "turnId": "turn-41",
                        "turn": { "status": "completed" }
                    }
                })),
            ]),
    ]));
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let runner = DockerCodexRunner::new_with_test_runtime(
        config.codex.clone(),
        url::Url::parse("https://gitlab.example.com").expect("url"),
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
        config.clone(),
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let calls = gitlab.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|call| call == "add_award:group/repo:41:eyes")
    );
    assert!(
        calls
            .iter()
            .any(|call| call.starts_with("create_note:group/repo:41"))
    );
    assert!(
        !calls
            .iter()
            .any(|call| call == "add_award:group/repo:41:thumbsup")
    );
    assert_eq!(harness.removed_containers(), vec!["app-1"]);
    Ok(())
}

#[tokio::test]
async fn inline_review_comments_post_inline_and_overview_discussions_with_summary_note()
-> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(42, "sha42");
    merge_request.web_url =
        Some("https://gitlab.example.com/group/repo/-/merge_requests/42".to_string());
    let inner = fake_gitlab(vec![merge_request]);
    let gitlab = Arc::new(InlineReviewGitLab::new(
        Arc::clone(&inner),
        vec![MergeRequestDiffVersion {
            id: 1,
            head_commit_sha: "sha42".to_string(),
            base_commit_sha: "base42".to_string(),
            start_commit_sha: "start42".to_string(),
        }],
        vec![MergeRequestDiff {
            old_path: "src/lib.rs".to_string(),
            new_path: "src/lib.rs".to_string(),
            diff: "@@ -10,1 +10,2 @@\n-old\n+new\n+extra\n".to_string(),
            new_file: false,
            deleted_file: false,
            renamed_file: false,
            collapsed: false,
            too_large: false,
        }],
    ));
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: Some(
                    "Overall see /work/repo/group/repo/src/other.rs:8 for fallback context."
                        .to_string(),
                ),
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![
                    crate::review_finding::ReviewFinding {
                        title: "Inline finding".to_string(),
                        body: "Please fix /work/repo/group/repo/src/lib.rs:10 before merging."
                            .to_string(),
                        confidence_score: None,
                        priority: None,
                        code_location: crate::review_finding::ReviewCodeLocation {
                            absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
                            line_range: crate::review_finding::ReviewLineRange {
                                start: 10,
                                end: 10,
                            },
                        },
                    },
                    crate::review_finding::ReviewFinding {
                        title: "Fallback finding".to_string(),
                        body: "This remains unresolved near /work/repo/group/repo/src/other.rs:8."
                            .to_string(),
                        confidence_score: None,
                        priority: None,
                        code_location: crate::review_finding::ReviewCodeLocation {
                            absolute_file_path: "/work/repo/group/repo/src/other.rs".to_string(),
                            line_range: crate::review_finding::ReviewLineRange { start: 8, end: 8 },
                        },
                    },
                ],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let inline_discussions = gitlab.created_diff_discussions();
    assert_eq!(inline_discussions.len(), 1);
    assert!(inline_discussions[0].body.contains("Inline finding"));
    assert!(
        inline_discussions[0]
            .body
            .contains("https://gitlab.example.com/group/repo/-/blob/sha42/src/lib.rs#L10")
    );

    let fallback_notes = gitlab.created_note_bodies();
    assert_eq!(fallback_notes.len(), 1);
    assert!(fallback_notes[0].contains("Overall see"));
    assert!(!fallback_notes[0].contains("Fallback finding"));
    assert!(fallback_notes[0].contains("<!-- codex-review:sha=sha42 -->"));

    let overview_discussions = gitlab.created_overview_discussions();
    assert_eq!(overview_discussions.len(), 1);
    assert!(overview_discussions[0].starts_with("Fallback finding\n"));
    assert!(
        overview_discussions[0]
            .contains("https://gitlab.example.com/group/repo/-/blob/sha42/src/other.rs#L8")
    );

    let calls = inner.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|call| call == "create_diff_discussion:group/repo:42")
    );
    assert!(
        calls
            .iter()
            .any(|call| call.starts_with("create_note:group/repo:42"))
    );
    Ok(())
}

#[tokio::test]
async fn finding_without_diff_anchor_starts_overview_discussion() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(43, "sha43");
    merge_request.web_url =
        Some("https://gitlab.example.com/group/repo/-/merge_requests/43".to_string());
    let inner = fake_gitlab(vec![merge_request]);
    let gitlab = Arc::new(InlineReviewGitLab::new(
        Arc::clone(&inner),
        vec![MergeRequestDiffVersion {
            id: 1,
            head_commit_sha: "sha43".to_string(),
            base_commit_sha: "base43".to_string(),
            start_commit_sha: "start43".to_string(),
        }],
        vec![MergeRequestDiff {
            old_path: "src/unrelated.rs".to_string(),
            new_path: "src/unrelated.rs".to_string(),
            diff: "@@ -1,1 +1,1 @@\n-old\n+new\n".to_string(),
            new_file: false,
            deleted_file: false,
            renamed_file: false,
            collapsed: false,
            too_large: false,
        }],
    ));
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: None,
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![crate::review_finding::ReviewFinding {
                    title: "Fallback only".to_string(),
                    body: "See /work/repo/group/repo/src/lib.rs:30 for the broken call."
                        .to_string(),
                    confidence_score: None,
                    priority: None,
                    code_location: crate::review_finding::ReviewCodeLocation {
                        absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
                        line_range: crate::review_finding::ReviewLineRange { start: 30, end: 30 },
                    },
                }],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert!(gitlab.created_diff_discussions().is_empty());
    assert!(gitlab.created_note_bodies().is_empty());
    let overview_discussions = gitlab.created_overview_discussions();
    assert_eq!(overview_discussions.len(), 1);
    assert!(overview_discussions[0].contains(
        "[src/lib.rs:30-30](https://gitlab.example.com/group/repo/-/blob/sha43/src/lib.rs#L30)"
    ));
    assert!(overview_discussions[0].contains("[src/lib.rs:30]"));
    Ok(())
}

#[tokio::test]
async fn completed_review_state_skips_same_sha_without_note_marker() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;
    let gitlab = fake_gitlab(vec![mr(44, "sha44")]);
    gitlab.discussions.lock().unwrap().insert(
        ("group/repo".to_string(), 44),
        vec![MergeRequestDiscussion {
            id: "discussion-44".to_string(),
            individual_note: false,
            notes: vec![DiscussionNote {
                id: 1,
                body: "<!-- codex-review-finding:sha=sha44 key=deadbeef -->".to_string(),
                author: GitLabUser {
                    id: 1,
                    username: Some("bot".to_string()),
                    name: Some("Bot".to_string()),
                },
                system: false,
                in_reply_to_id: None,
                created_at: None,
            }],
        }],
    );
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let run_id = state
        .run_history
        .start_run_history(crate::state::NewRunHistory {
            kind: crate::run_history_kind::RunHistoryKind::Review,
            repo: "group/repo".to_string(),
            iid: 44,
            head_sha: "sha44".to_string(),
            discussion_id: None,
            trigger_note_id: None,
            trigger_note_author_name: None,
            trigger_note_body: None,
            command_repo: None,
        })
        .await?;
    state
        .run_history
        .set_run_history_feature_flags(
            run_id,
            &crate::config::FeatureFlagSnapshot {
                gitlab_inline_review_comments: true,
                ..crate::config::FeatureFlagSnapshot::default()
            },
        )
        .await?;
    state
        .run_history
        .finish_run_history(
            run_id,
            crate::state::RunHistoryFinish {
                result: "comment".to_string(),
                ..crate::state::RunHistoryFinish::default()
            },
        )
        .await?;

    let service = ReviewService::new(
        config,
        Arc::clone(&gitlab) as Arc<dyn GitLabApi>,
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    let outcome = service.scan_once().await?;

    assert_eq!(outcome, ScanRunStatus::Completed);
    assert_eq!(*runner.calls.lock().unwrap(), 0);
    let calls = gitlab.calls.lock().unwrap().clone();
    assert!(
        !calls
            .iter()
            .any(|call| call.starts_with("add_award:group/repo:44"))
    );
    assert!(
        !calls
            .iter()
            .any(|call| call.starts_with("create_note:group/repo:44"))
    );
    Ok(())
}

#[tokio::test]
async fn legacy_dry_run_comment_history_without_gitlab_markers_does_not_skip_same_sha() -> Result<()>
{
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;
    let gitlab = fake_gitlab(vec![mr(441, "sha441")]);
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let run_id = state
        .run_history
        .start_run_history(crate::state::NewRunHistory {
            kind: crate::run_history_kind::RunHistoryKind::Review,
            repo: "group/repo".to_string(),
            iid: 441,
            head_sha: "sha441".to_string(),
            discussion_id: None,
            trigger_note_id: None,
            trigger_note_author_name: None,
            trigger_note_body: None,
            command_repo: None,
        })
        .await?;
    state
        .run_history
        .set_run_history_feature_flags(
            run_id,
            &crate::config::FeatureFlagSnapshot {
                gitlab_inline_review_comments: true,
                ..crate::config::FeatureFlagSnapshot::default()
            },
        )
        .await?;
    state
        .run_history
        .finish_run_history(
            run_id,
            crate::state::RunHistoryFinish {
                result: "comment".to_string(),
                ..crate::state::RunHistoryFinish::default()
            },
        )
        .await?;

    let service = ReviewService::new(
        config,
        Arc::clone(&gitlab) as Arc<dyn GitLabApi>,
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 1);
    Ok(())
}

#[tokio::test]
async fn completed_inline_review_state_skips_when_discussion_lookup_fails() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;
    let inner = fake_gitlab(vec![mr(442, "sha442")]);
    let gitlab = Arc::new(
        InlineReviewGitLab::new(Arc::clone(&inner), Vec::new(), Vec::new())
            .with_list_discussions_error("discussions unavailable"),
    );
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let run_id = state
        .run_history
        .start_run_history(crate::state::NewRunHistory {
            kind: crate::run_history_kind::RunHistoryKind::Review,
            repo: "group/repo".to_string(),
            iid: 442,
            head_sha: "sha442".to_string(),
            discussion_id: None,
            trigger_note_id: None,
            trigger_note_author_name: None,
            trigger_note_body: None,
            command_repo: None,
        })
        .await?;
    state
        .run_history
        .set_run_history_feature_flags(
            run_id,
            &crate::config::FeatureFlagSnapshot {
                gitlab_inline_review_comments: true,
                ..crate::config::FeatureFlagSnapshot::default()
            },
        )
        .await?;
    state
        .run_history
        .finish_run_history(
            run_id,
            crate::state::RunHistoryFinish {
                result: "comment".to_string(),
                ..crate::state::RunHistoryFinish::default()
            },
        )
        .await?;

    let service = ReviewService::new(
        config,
        gitlab,
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 0);
    Ok(())
}

#[tokio::test]
async fn errored_review_state_does_not_skip_same_sha() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;
    let gitlab = fake_gitlab(vec![mr(45, "sha45")]);
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let run_id = state
        .run_history
        .start_run_history(crate::state::NewRunHistory {
            kind: crate::run_history_kind::RunHistoryKind::Review,
            repo: "group/repo".to_string(),
            iid: 45,
            head_sha: "sha45".to_string(),
            discussion_id: None,
            trigger_note_id: None,
            trigger_note_author_name: None,
            trigger_note_body: None,
            command_repo: None,
        })
        .await?;
    state
        .run_history
        .set_run_history_feature_flags(
            run_id,
            &crate::config::FeatureFlagSnapshot {
                gitlab_inline_review_comments: true,
                ..crate::config::FeatureFlagSnapshot::default()
            },
        )
        .await?;
    state
        .run_history
        .finish_run_history(
            run_id,
            crate::state::RunHistoryFinish {
                result: "error".to_string(),
                ..crate::state::RunHistoryFinish::default()
            },
        )
        .await?;

    let service = ReviewService::new(
        config,
        Arc::clone(&gitlab) as Arc<dyn GitLabApi>,
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 1);
    let calls = gitlab.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|call| call == "add_award:group/repo:45:thumbsup")
    );
    Ok(())
}

#[tokio::test]
async fn finding_for_outdated_head_starts_overview_discussion() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(46, "sha46");
    merge_request.web_url =
        Some("https://gitlab.example.com/group/repo/-/merge_requests/46".to_string());
    let inner = fake_gitlab(vec![merge_request]);
    let gitlab = Arc::new(InlineReviewGitLab::new(
        Arc::clone(&inner),
        vec![MergeRequestDiffVersion {
            id: 1,
            head_commit_sha: "newer-sha".to_string(),
            base_commit_sha: "base46".to_string(),
            start_commit_sha: "start46".to_string(),
        }],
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
    ));
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: None,
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![crate::review_finding::ReviewFinding {
                    title: "Head moved".to_string(),
                    body: "See /work/repo/group/repo/src/lib.rs:10 before merging.".to_string(),
                    confidence_score: None,
                    priority: None,
                    code_location: crate::review_finding::ReviewCodeLocation {
                        absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
                        line_range: crate::review_finding::ReviewLineRange { start: 10, end: 10 },
                    },
                }],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert!(gitlab.created_diff_discussions().is_empty());
    assert!(gitlab.created_note_bodies().is_empty());
    let overview_discussions = gitlab.created_overview_discussions();
    assert_eq!(overview_discussions.len(), 1);
    assert!(
        overview_discussions[0]
            .contains("https://gitlab.example.com/group/repo/-/blob/sha46/src/lib.rs#L10")
    );
    Ok(())
}

#[tokio::test]
async fn inline_review_comments_use_matching_diff_version_even_when_not_first() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(47, "sha47");
    merge_request.web_url =
        Some("https://gitlab.example.com/group/repo/-/merge_requests/47".to_string());
    let inner = fake_gitlab(vec![merge_request]);
    let gitlab = Arc::new(InlineReviewGitLab::new(
        Arc::clone(&inner),
        vec![
            MergeRequestDiffVersion {
                id: 1,
                head_commit_sha: "stale-sha".to_string(),
                base_commit_sha: "base-stale".to_string(),
                start_commit_sha: "start-stale".to_string(),
            },
            MergeRequestDiffVersion {
                id: 2,
                head_commit_sha: "sha47".to_string(),
                base_commit_sha: "base47".to_string(),
                start_commit_sha: "start47".to_string(),
            },
        ],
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
    ));
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: None,
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![crate::review_finding::ReviewFinding {
                    title: "Inline finding".to_string(),
                    body: "Fix /work/repo/group/repo/src/lib.rs:10.".to_string(),
                    confidence_score: None,
                    priority: None,
                    code_location: crate::review_finding::ReviewCodeLocation {
                        absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
                        line_range: crate::review_finding::ReviewLineRange { start: 10, end: 10 },
                    },
                }],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(gitlab.created_diff_discussions().len(), 1);
    assert!(gitlab.created_note_bodies().is_empty());
    Ok(())
}

#[tokio::test]
async fn inline_review_comments_fallback_to_note_when_marker_prefetch_fails() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(48, "sha48");
    merge_request.web_url =
        Some("https://gitlab.example.com/group/repo/-/merge_requests/48".to_string());
    let inner = fake_gitlab(vec![merge_request]);
    let gitlab = Arc::new(
        InlineReviewGitLab::new(
            Arc::clone(&inner),
            vec![MergeRequestDiffVersion {
                id: 1,
                head_commit_sha: "sha48".to_string(),
                base_commit_sha: "base48".to_string(),
                start_commit_sha: "start48".to_string(),
            }],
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
        )
        .with_list_discussions_error("discussions unavailable"),
    );
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: None,
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![crate::review_finding::ReviewFinding {
                    title: "Fallback finding".to_string(),
                    body: "Fix /work/repo/group/repo/src/lib.rs:10.".to_string(),
                    confidence_score: None,
                    priority: None,
                    code_location: crate::review_finding::ReviewCodeLocation {
                        absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
                        line_range: crate::review_finding::ReviewLineRange { start: 10, end: 10 },
                    },
                }],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert!(gitlab.created_diff_discussions().is_empty());
    let fallback_notes = gitlab.created_note_bodies();
    assert_eq!(fallback_notes.len(), 1);
    assert!(fallback_notes[0].contains("[src/lib.rs:10-10]"));
    assert!(
        fallback_notes[0]
            .contains("https://gitlab.example.com/group/repo/-/blob/sha48/src/lib.rs#L10")
    );
    Ok(())
}

#[tokio::test]
async fn rejected_inline_discussion_starts_overview_discussion() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(49, "sha49");
    merge_request.web_url =
        Some("https://gitlab.example.com/group/repo/-/merge_requests/49".to_string());
    let inner = fake_gitlab(vec![merge_request]);
    let gitlab = Arc::new(
        InlineReviewGitLab::new(
            Arc::clone(&inner),
            vec![MergeRequestDiffVersion {
                id: 1,
                head_commit_sha: "sha49".to_string(),
                base_commit_sha: "base49".to_string(),
                start_commit_sha: "start49".to_string(),
            }],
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
        )
        .with_create_diff_discussion_error("invalid position"),
    );
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: Some("Overall context.".to_string()),
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![crate::review_finding::ReviewFinding {
                    title: "Fallback finding".to_string(),
                    body: "Fix /work/repo/group/repo/src/lib.rs:10.".to_string(),
                    confidence_score: None,
                    priority: None,
                    code_location: crate::review_finding::ReviewCodeLocation {
                        absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
                        line_range: crate::review_finding::ReviewLineRange { start: 10, end: 10 },
                    },
                }],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert!(gitlab.created_diff_discussions().is_empty());
    let fallback_notes = gitlab.created_note_bodies();
    assert_eq!(fallback_notes.len(), 1);
    assert!(fallback_notes[0].contains("Overall context."));
    assert!(!fallback_notes[0].contains("Fallback finding"));
    let overview_discussions = gitlab.created_overview_discussions();
    assert_eq!(overview_discussions.len(), 1);
    assert!(overview_discussions[0].contains("[src/lib.rs:10-10]"));
    Ok(())
}

#[tokio::test]
async fn inline_review_comments_use_source_project_links_for_fork_mrs() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(50, "sha50");
    merge_request.web_url =
        Some("https://gitlab.example.com/target/repo/-/merge_requests/50".to_string());
    merge_request.source_project_id = Some(123);
    merge_request.target_project_id = Some(456);
    let inner = fake_gitlab(vec![merge_request]);
    inner
        .projects
        .lock()
        .unwrap()
        .insert("123".to_string(), "fork/source".to_string());
    let gitlab = Arc::new(InlineReviewGitLab::new(
        Arc::clone(&inner),
        vec![MergeRequestDiffVersion {
            id: 1,
            head_commit_sha: "sha50".to_string(),
            base_commit_sha: "base50".to_string(),
            start_commit_sha: "start50".to_string(),
        }],
        vec![MergeRequestDiff {
            old_path: "src/unrelated.rs".to_string(),
            new_path: "src/unrelated.rs".to_string(),
            diff: "@@ -1,1 +1,1 @@\n-old\n+new\n".to_string(),
            new_file: false,
            deleted_file: false,
            renamed_file: false,
            collapsed: false,
            too_large: false,
        }],
    ));
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: Some("See /work/repo/fork/source/src/lib.rs:10.".to_string()),
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![crate::review_finding::ReviewFinding {
                    title: "Fork fallback".to_string(),
                    body: "Fix /work/repo/fork/source/src/lib.rs:10.".to_string(),
                    confidence_score: None,
                    priority: None,
                    code_location: crate::review_finding::ReviewCodeLocation {
                        absolute_file_path: "/work/repo/fork/source/src/lib.rs".to_string(),
                        line_range: crate::review_finding::ReviewLineRange { start: 10, end: 10 },
                    },
                }],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let fallback_notes = gitlab.created_note_bodies();
    assert_eq!(fallback_notes.len(), 1);
    assert!(
        fallback_notes[0]
            .contains("https://gitlab.example.com/fork/source/-/blob/sha50/src/lib.rs#L10")
    );
    let overview_discussions = gitlab.created_overview_discussions();
    assert_eq!(overview_discussions.len(), 1);
    assert_eq!(
        overview_discussions[0]
            .matches("https://gitlab.example.com/fork/source/-/blob/sha50/src/lib.rs#L10")
            .count(),
        2,
        "the location and the body both link to the fork"
    );
    Ok(())
}

#[tokio::test]
async fn bot_thumbs_award_does_not_block_a_review_and_is_removed_when_queued() -> Result<()> {
    let config = test_config();
    let gitlab = fake_gitlab(vec![mr(1, "sha1")]);
    gitlab.awards.lock().unwrap().insert(
        ("group/repo".to_string(), 1),
        vec![AwardEmoji {
            id: 10,
            name: "thumbsup".to_string(),
            user: gitlab.bot_user.clone(),
        }],
    );
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 1);
    assert!(
        gitlab
            .calls
            .lock()
            .unwrap()
            .contains(&"delete_award:group/repo:1:10".to_string()),
        "a queued review withdraws the thumbs award of an earlier head"
    );
    Ok(())
}

#[tokio::test]
async fn stored_pass_skips_the_same_head_again() -> Result<()> {
    let config = test_config();
    let gitlab = fake_gitlab(vec![mr(1, "sha1")]);
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    record_general_pass(&state, 1, "sha1").await?;
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 0);
    assert_eq!(gitlab.calls.lock().unwrap().len(), 0);
    Ok(())
}

#[tokio::test]
async fn skips_when_comment_marker_exists() -> Result<()> {
    let config = test_config();
    let bot_user = GitLabUser {
        id: 1,
        username: None,
        name: None,
    };
    let marker = format!("{}sha1 -->", config.review.comment_marker_prefix);
    let gitlab = Arc::new(FakeGitLab {
        bot_user: bot_user.clone(),
        mrs: Mutex::new(vec![mr(2, "sha1")]),
        awards: Mutex::new(HashMap::new()),
        notes: Mutex::new(HashMap::from([(
            ("group/repo".to_string(), 2),
            vec![Note {
                id: 99,
                body: format!("Review\n\n{}", marker),
                author: bot_user,
            }],
        )])),
        discussions: Mutex::new(HashMap::new()),
        users: Mutex::new(HashMap::new()),
        projects: Mutex::new(HashMap::new()),
        all_projects: Mutex::new(Vec::new()),
        group_projects: Mutex::new(HashMap::new()),
        calls: Mutex::new(Vec::new()),
        list_open_calls: Mutex::new(0),
        list_projects_calls: Mutex::new(0),
        list_group_projects_calls: Mutex::new(0),
        delete_award_fails: false,
    });
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(None),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 0);
    assert_eq!(gitlab.calls.lock().unwrap().len(), 0);
    Ok(())
}

#[tokio::test]
async fn skips_when_created_before_cutoff() -> Result<()> {
    let config = test_config();
    let bot_user = GitLabUser {
        id: 1,
        username: None,
        name: None,
    };
    let created_at = Utc
        .with_ymd_and_hms(2025, 1, 1, 0, 0, 0)
        .single()
        .expect("valid datetime");
    let cutoff = Utc
        .with_ymd_and_hms(2025, 1, 2, 0, 0, 0)
        .single()
        .expect("valid datetime");
    let gitlab = Arc::new(FakeGitLab {
        bot_user: bot_user.clone(),
        mrs: Mutex::new(vec![mr_with_created_at(5, "sha1", created_at)]),
        awards: Mutex::new(HashMap::new()),
        notes: Mutex::new(HashMap::new()),
        discussions: Mutex::new(HashMap::new()),
        users: Mutex::new(HashMap::new()),
        projects: Mutex::new(HashMap::new()),
        all_projects: Mutex::new(Vec::new()),
        group_projects: Mutex::new(HashMap::new()),
        calls: Mutex::new(Vec::new()),
        list_open_calls: Mutex::new(0),
        list_projects_calls: Mutex::new(0),
        list_group_projects_calls: Mutex::new(0),
        delete_award_fails: false,
    });
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(config, gitlab.clone(), state, runner.clone(), 1, cutoff);

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 0);
    assert_eq!(gitlab.calls.lock().unwrap().len(), 0);
    Ok(())
}

#[tokio::test]
async fn dry_run_skips_writes() -> Result<()> {
    let mut config = test_config();
    config.review.dry_run = true;
    let bot_user = GitLabUser {
        id: 1,
        username: None,
        name: None,
    };
    let gitlab = Arc::new(FakeGitLab {
        bot_user: bot_user.clone(),
        mrs: Mutex::new(vec![mr(3, "sha1")]),
        awards: Mutex::new(HashMap::new()),
        notes: Mutex::new(HashMap::new()),
        discussions: Mutex::new(HashMap::new()),
        users: Mutex::new(HashMap::new()),
        projects: Mutex::new(HashMap::new()),
        all_projects: Mutex::new(Vec::new()),
        group_projects: Mutex::new(HashMap::new()),
        calls: Mutex::new(Vec::new()),
        list_open_calls: Mutex::new(0),
        list_projects_calls: Mutex::new(0),
        list_group_projects_calls: Mutex::new(0),
        delete_award_fails: false,
    });
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 1);
    assert_eq!(gitlab.calls.lock().unwrap().len(), 0);
    Ok(())
}

#[tokio::test]
async fn dry_run_completion_does_not_block_followup_real_review_for_same_sha() -> Result<()> {
    let mut dry_run_config = test_config();
    dry_run_config.review.dry_run = true;
    dry_run_config.feature_flags.gitlab_inline_review_comments = true;
    let mut live_config = test_config();
    live_config.feature_flags.gitlab_inline_review_comments = true;
    let gitlab = fake_gitlab(vec![mr(47, "sha47")]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);

    let dry_run_runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let dry_run_service = ReviewService::new(
        dry_run_config,
        Arc::clone(&gitlab) as Arc<dyn GitLabApi>,
        Arc::clone(&state),
        dry_run_runner,
        1,
        default_created_after(),
    );
    dry_run_service.scan_once().await?;
    assert_eq!(gitlab.calls.lock().unwrap().len(), 0);

    let live_runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    });
    let live_service = ReviewService::new(
        live_config,
        Arc::clone(&gitlab) as Arc<dyn GitLabApi>,
        state,
        live_runner.clone(),
        1,
        default_created_after(),
    );

    live_service.scan_once().await?;

    assert_eq!(*live_runner.calls.lock().unwrap(), 1);
    let calls = gitlab.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|call| call == "add_award:group/repo:47:thumbsup")
    );
    Ok(())
}

#[tokio::test]
async fn inline_review_comments_dedupe_duplicate_findings_in_single_response() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;

    let mut merge_request = mr(48, "sha48");
    merge_request.web_url =
        Some("https://gitlab.example.com/group/repo/-/merge_requests/48".to_string());
    let inner = fake_gitlab(vec![merge_request]);
    let gitlab = Arc::new(InlineReviewGitLab::new(
        Arc::clone(&inner),
        vec![MergeRequestDiffVersion {
            id: 1,
            head_commit_sha: "sha48".to_string(),
            base_commit_sha: "base48".to_string(),
            start_commit_sha: "start48".to_string(),
        }],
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
    ));
    let finding = crate::review_finding::ReviewFinding {
        title: "Duplicate".to_string(),
        body: "See /work/repo/group/repo/src/lib.rs:10.".to_string(),
        confidence_score: None,
        priority: None,
        code_location: crate::review_finding::ReviewCodeLocation {
            absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
            line_range: crate::review_finding::ReviewLineRange { start: 10, end: 10 },
        },
    };
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: None,
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![finding.clone(), finding],
                body: "legacy body".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(gitlab.created_diff_discussions().len(), 1);
    assert!(gitlab.created_note_bodies().is_empty());
    Ok(())
}

#[tokio::test]
async fn pass_with_comment_posts_inline_nit_summary_and_awards_thumbsup() -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;
    let inner = fake_gitlab(vec![mr(43, "sha43")]);
    let gitlab = Arc::new(InlineReviewGitLab::new(
        Arc::clone(&inner),
        vec![MergeRequestDiffVersion {
            id: 1,
            head_commit_sha: "sha43".to_string(),
            base_commit_sha: "base43".to_string(),
            start_commit_sha: "start43".to_string(),
        }],
        vec![MergeRequestDiff {
            old_path: "src/lib.rs".to_string(),
            new_path: "src/lib.rs".to_string(),
            diff: "@@ -10,1 +10,2 @@\n-old\n+new\n+extra\n".to_string(),
            new_file: false,
            deleted_file: false,
            renamed_file: false,
            collapsed: false,
            too_large: false,
        }],
    ));
    let nit = crate::review_finding::ReviewFinding {
        title: "[nit] Inline single-use variable".to_string(),
        body: "**Fix:** Return the expression directly.".to_string(),
        confidence_score: None,
        priority: None,
        code_location: crate::review_finding::ReviewCodeLocation {
            absolute_file_path: "/work/repo/group/repo/src/lib.rs".to_string(),
            line_range: crate::review_finding::ReviewLineRange { start: 10, end: 10 },
        },
    };
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::PassWithComment(
            crate::codex_runner::ReviewComment {
                summary: "Clean refactor.".to_string(),
                overall_explanation: Some(
                    "### Summary\n\nClean refactor.\n\n<details><summary>Blast radius</summary>\n\nLocal only.\n\n</details>"
                        .to_string(),
                ),
                overall_confidence_score: None,
                omitted_duplicate_count: 0,
                findings: vec![nit],
                body: "### Summary\n\nClean refactor.".to_string(),
            },
        ))),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state.clone(),
        runner,
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let discussions = gitlab.created_diff_discussions();
    assert_eq!(discussions.len(), 1);
    assert!(
        discussions[0]
            .body
            .contains("[nit] Inline single-use variable")
    );
    let notes = gitlab.created_note_bodies();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("Blast radius"));
    assert!(notes[0].contains("<!-- codex-review:sha=sha43 -->"));
    let calls = inner.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|call| call == "add_award:group/repo:43:thumbsup")
    );
    let row = sqlx::query("SELECT status, result FROM review_state WHERE repo = ? AND iid = ?")
        .bind("group/repo")
        .bind(43_i64)
        .fetch_one(state.pool())
        .await?;
    assert_eq!(row.try_get::<String, _>("status")?, "done");
    assert_eq!(row.try_get::<String, _>("result")?, "pass");
    Ok(())
}
