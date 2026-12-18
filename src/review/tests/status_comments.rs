use super::*;
use crate::config::Config;
use crate::flow::status_note::{DeferReason, GaveUpReason, ReviewStatus, StatusNotes};

const SAMPLE_REVIEW: &str = "Discount is applied twice.";

fn status_config() -> Config {
    let mut config = test_config();
    config.review.status_comments.enabled = true;
    config
}

fn bot_notes(gitlab: &FakeGitLab, iid: u64) -> Vec<String> {
    gitlab
        .notes
        .lock()
        .unwrap()
        .get(&("group/repo".to_string(), iid))
        .map(|notes| notes.iter().map(|note| note.body.clone()).collect())
        .unwrap_or_default()
}

/// The single status note of a lane, over all heads.
fn status_note(gitlab: &FakeGitLab, iid: u64, lane: &str) -> String {
    let notes = status_notes(gitlab, iid, lane);
    assert_eq!(notes.len(), 1, "one {lane} status note expected: {notes:?}");
    notes[0].clone()
}

fn status_notes(gitlab: &FakeGitLab, iid: u64, lane: &str) -> Vec<String> {
    let marker = format!("<!-- codex-review-status:lane={lane};");
    bot_notes(gitlab, iid)
        .into_iter()
        .filter(|body| body.contains(&marker))
        .collect()
}

fn comment_runner(review: &str) -> Arc<FakeRunner> {
    Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(
            crate::codex_runner::ReviewComment {
                summary: "needs changes".to_string(),
                body: review.to_string(),
                overall_explanation: None,
                overall_confidence_score: None,
                findings: vec![],
                omitted_duplicate_count: 0,
            },
        ))),
        calls: Mutex::new(0),
    })
}

/// Bot notes that are not status notes. A give-up must not add one.
fn other_notes(gitlab: &FakeGitLab, iid: u64) -> Vec<String> {
    bot_notes(gitlab, iid)
        .into_iter()
        .filter(|body| !body.contains("<!-- codex-review-status:"))
        .collect()
}

fn count_calls(gitlab: &FakeGitLab, prefix: &str) -> usize {
    gitlab
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|call| call.starts_with(prefix))
        .count()
}

fn passing_runner() -> Arc<FakeRunner> {
    Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Pass {
            summary: "ok".to_string(),
        })),
        calls: Mutex::new(0),
    })
}

fn run_context(
    config: Config,
    gitlab: Arc<FakeGitLab>,
    state: Arc<ReviewStateStore>,
    codex: Arc<dyn crate::codex_runner::CodexRunner>,
    retry_backoff: RetryBackoff,
    lifecycle: Arc<ServiceLifecycle>,
) -> ReviewRunContext {
    let award_service = AwardService::new(gitlab.clone(), 1);
    let retry_warning_awards = RetryWarningAwardService::new(config.clone(), award_service.clone());
    ReviewRunContext {
        lane: ReviewLane::General,
        config,
        gitlab,
        award_service,
        retry_warning_awards,
        codex,
        state,
        retry_backoff: Arc::new(retry_backoff),
        bot_user_id: 1,
        lifecycle,
        acquired_rate_limit_rule_ids: Vec::new(),
    }
}

#[tokio::test]
async fn passed_review_moves_one_status_note_from_running_to_finished() -> Result<()> {
    let gitlab = fake_gitlab(vec![mr(6, "sha1")]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        status_config(),
        gitlab.clone(),
        state,
        passing_runner(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let note = status_note(&gitlab, 6, "general");
    assert!(
        note.starts_with("No issues found.\n\n<!-- codex-review-status:"),
        "a pass shows the fallback, not the run-history summary: {note}"
    );
    assert!(note.ends_with("<!-- codex-review-status:lane=general;sha=sha1;state=final -->"));
    assert_eq!(count_calls(&gitlab, "create_note:group/repo:6"), 1);
    assert_eq!(count_calls(&gitlab, "update_note:group/repo:6:"), 1);
    assert!(other_notes(&gitlab, 6).is_empty());
    Ok(())
}

#[tokio::test]
async fn existing_status_note_is_edited_and_does_not_block_the_review() -> Result<()> {
    let gitlab = fake_gitlab(vec![mr(6, "sha2")]);
    gitlab.notes.lock().unwrap().insert(
        ("group/repo".to_string(), 6),
        vec![Note {
            id: 50,
            body: "old status\n\n<!-- codex-review-status:lane=general;sha=sha2;state=open -->"
                .to_string(),
            author: gitlab.bot_user.clone(),
        }],
    );
    let runner = passing_runner();
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        status_config(),
        gitlab.clone(),
        state,
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(*runner.calls.lock().unwrap(), 1);
    assert_eq!(count_calls(&gitlab, "create_note:group/repo:6"), 0);
    assert_eq!(count_calls(&gitlab, "update_note:group/repo:6:50"), 2);
    let note = status_note(&gitlab, 6, "general");
    assert!(note.starts_with("No issues found.\n\n"), "{note}");
    assert!(note.contains("sha=sha2;state=final"), "{note}");
    Ok(())
}

#[tokio::test]
async fn unchanged_status_is_not_written_again() -> Result<()> {
    let config = status_config();
    let gitlab = fake_gitlab(Vec::new());
    let notes = StatusNotes::new(&config, gitlab.as_ref(), 1, ReviewLane::General);
    let status = ReviewStatus::Deferred {
        head_sha: "sha1",
        reason: DeferReason::RateLimited,
        retry_at: Some(Utc.with_ymd_and_hms(2026, 12, 17, 14, 30, 0).unwrap()),
    };

    notes.set_best_effort("group/repo", 6, &status).await;
    notes.set_best_effort("group/repo", 6, &status).await;

    assert_eq!(count_calls(&gitlab, "create_note:group/repo:6"), 1);
    assert_eq!(count_calls(&gitlab, "update_note:"), 0);
    let note = status_note(&gitlab, 6, "general");
    assert!(note.contains("rate limit"), "{note}");
    assert!(note.contains("2026-12-17 14:30 UTC"), "{note}");
    Ok(())
}

#[tokio::test]
async fn failed_review_with_retries_left_shows_next_retry() -> Result<()> {
    let gitlab = fake_gitlab(vec![mr(6, "sha1")]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        status_config(),
        gitlab.clone(),
        state,
        Arc::new(FailingRunner {
            calls: Mutex::new(0),
        }),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let note = status_note(&gitlab, 6, "general");
    assert!(
        note.starts_with("⚠️ **Review failed** for `sha1`"),
        "{note}"
    );
    assert!(note.contains("Retry 1 of"), "{note}");
    assert!(
        !note.contains("runner failed"),
        "raw errors stay out: {note}"
    );
    assert!(other_notes(&gitlab, 6).is_empty());
    Ok(())
}

#[tokio::test]
async fn exhausted_retries_give_up_in_the_status_note_only() -> Result<()> {
    let gitlab = fake_gitlab(Vec::new());
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let context = run_context(
        status_config(),
        gitlab.clone(),
        state.clone(),
        Arc::new(FailingRunner {
            calls: Mutex::new(0),
        }),
        RetryBackoff::new(Duration::hours(1), 0),
        Arc::new(ServiceLifecycle::default()),
    );

    for run_id in [1, 2] {
        state
            .review_state
            .begin_review("group/repo", 6, "sha1")
            .await?;
        context
            .run(
                "group/repo",
                mr(6, "sha1"),
                "sha1",
                crate::config::FeatureFlagSnapshot::default(),
                run_id,
            )
            .await?;
    }

    let note = status_note(&gitlab, 6, "general");
    assert!(
        note.starts_with("⛔ **Review gave up** for `sha1`:"),
        "{note}"
    );
    assert!(note.contains("failed again after all retries"));
    assert!(other_notes(&gitlab, 6).is_empty());
    assert_eq!(count_calls(&gitlab, "create_note:group/repo:6"), 1);
    Ok(())
}

#[tokio::test]
async fn flagged_security_review_gives_up_in_the_status_note_only() -> Result<()> {
    let mut config = status_config();
    config.feature_flags.security_review = true;
    let gitlab = fake_gitlab(vec![mr(6, "sha1")]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        Arc::new(CybersecurityFlagRunner {
            security_calls: Mutex::new(0),
        }),
        1,
        default_created_after(),
    );

    service.scan_once().await?;
    service.scan_once().await?;

    let security = status_note(&gitlab, 6, "security");
    assert!(
        security.starts_with("⛔ **Security review gave up** for `sha1`"),
        "{security}"
    );
    assert!(security.contains("usage policy"));
    assert!(status_note(&gitlab, 6, "general").contains("state=final"));
    assert!(other_notes(&gitlab, 6).is_empty());
    assert_eq!(bot_notes(&gitlab, 6).len(), 2, "one note per lane");
    Ok(())
}

#[tokio::test]
async fn codex_quota_block_shows_deferred_status() -> Result<()> {
    let gitlab = fake_gitlab(Vec::new());
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        status_config(),
        gitlab.clone(),
        state,
        Arc::new(QuotaBlockRunner {
            block: crate::codex_runner::QuotaBlock {
                reset_at: Utc::now() + Duration::hours(1),
                retry_at: Utc::now() + Duration::minutes(10),
            },
            review_calls: Mutex::new(0),
        }),
        1,
        default_created_after(),
    );

    review_mr_now(&service, &gitlab, ReviewLane::General, mr(30, "sha30")).await;

    let note = status_note(&gitlab, 30, "general");
    assert!(
        note.starts_with("⛽ **Review deferred** for `sha30`"),
        "{note}"
    );
    assert!(note.contains("Next attempt at"), "{note}");
    Ok(())
}

#[tokio::test]
async fn shutdown_during_review_shows_interrupted_status() -> Result<()> {
    let gitlab = fake_gitlab(Vec::new());
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    state
        .review_state
        .begin_review("group/repo", 22, "sha22")
        .await?;
    let lifecycle = Arc::new(ServiceLifecycle::default());
    let context = run_context(
        status_config(),
        gitlab.clone(),
        state,
        Arc::new(ShutdownTriggerRunner {
            lifecycle: Arc::clone(&lifecycle),
            calls: Mutex::new(0),
        }),
        RetryBackoff::new(Duration::hours(1), 5),
        lifecycle,
    );

    context
        .run(
            "group/repo",
            mr(22, "sha22"),
            "sha22",
            crate::config::FeatureFlagSnapshot::default(),
            7,
        )
        .await?;

    let note = status_note(&gitlab, 22, "general");
    assert!(
        note.starts_with("⏸️ **Review interrupted** for `sha22` by a bot restart."),
        "{note}"
    );
    Ok(())
}

#[tokio::test]
async fn disabled_or_dry_run_writes_no_status_notes() -> Result<()> {
    let mut dry_run = status_config();
    dry_run.review.dry_run = true;
    for config in [test_config(), dry_run] {
        let gitlab = fake_gitlab(vec![mr(6, "sha1")]);
        let state = Arc::new(ReviewStateStore::new(":memory:").await?);
        let service = ReviewService::new(
            config,
            gitlab.clone(),
            state,
            Arc::new(FailingRunner {
                calls: Mutex::new(0),
            }),
            1,
            default_created_after(),
        );

        service.scan_once().await?;

        assert!(bot_notes(&gitlab, 6).is_empty());
        assert_eq!(count_calls(&gitlab, "update_note:"), 0);
    }
    Ok(())
}

#[tokio::test]
async fn comment_review_puts_summary_in_the_status_note() -> Result<()> {
    let gitlab = fake_gitlab(vec![mr(6, "sha1")]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let config = status_config();
    let marker_prefix = config.review.comment_marker_prefix.clone();
    let service = ReviewService::new(
        config,
        gitlab.clone(),
        state,
        comment_runner(SAMPLE_REVIEW),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    assert_eq!(count_calls(&gitlab, "create_note:group/repo:6"), 1);
    let note = status_note(&gitlab, 6, "general");
    assert!(
        note.starts_with(SAMPLE_REVIEW),
        "only the summary is shown: {note}"
    );
    assert!(!note.contains("Review finished"), "{note}");
    assert!(note.contains(&format!("{marker_prefix}sha1 -->")), "{note}");
    let notes = gitlab.list_notes("group/repo", 6).await?;
    assert!(crate::flow::review::has_review_marker(
        &notes,
        1,
        &marker_prefix,
        "sha1"
    ));
    Ok(())
}

#[tokio::test]
async fn new_commit_gets_its_own_note_and_keeps_the_previous_summary() -> Result<()> {
    let gitlab = fake_gitlab(vec![mr(6, "sha1")]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        status_config(),
        gitlab.clone(),
        state,
        comment_runner(SAMPLE_REVIEW),
        1,
        default_created_after(),
    );
    service.scan_once().await?;

    *gitlab.mrs.lock().unwrap() = vec![mr(6, "sha2")];
    let context = run_context(
        status_config(),
        gitlab.clone(),
        Arc::new(ReviewStateStore::new(":memory:").await?),
        passing_runner(),
        RetryBackoff::new(Duration::hours(1), 5),
        Arc::new(ServiceLifecycle::default()),
    );
    context
        .run(
            "group/repo",
            mr(6, "sha2"),
            "sha2",
            crate::config::FeatureFlagSnapshot::default(),
            9,
        )
        .await?;

    let notes = status_notes(&gitlab, 6, "general");
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].starts_with(SAMPLE_REVIEW) && notes[0].contains("sha=sha1;state=final"));
    assert!(
        notes[1].starts_with("No issues found.\n\n") && notes[1].contains("sha=sha2;state=final")
    );
    Ok(())
}

#[tokio::test]
async fn new_head_supersedes_an_unfinished_note_of_an_older_head() -> Result<()> {
    let config = status_config();
    let gitlab = fake_gitlab(Vec::new());
    let notes = StatusNotes::new(&config, gitlab.as_ref(), 1, ReviewLane::General);
    let retry_at = Some(Utc.with_ymd_and_hms(2026, 12, 17, 14, 30, 0).unwrap());

    notes
        .set_best_effort(
            "group/repo",
            6,
            &ReviewStatus::Deferred {
                head_sha: "sha1",
                reason: DeferReason::RateLimited,
                retry_at,
            },
        )
        .await;
    notes
        .set_best_effort("group/repo", 6, &ReviewStatus::Running { head_sha: "sha2" })
        .await;

    let all = status_notes(&gitlab, 6, "general");
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(
        all[0].starts_with("⏭️ **Review superseded** for `sha1`: the newer commit `sha2`"),
        "{}",
        all[0]
    );
    assert!(all[0].ends_with("lane=general;sha=sha1;state=final -->"));
    assert!(all[1].starts_with("🔄 **Review in progress** for `sha2`"));
    Ok(())
}

#[tokio::test]
async fn status_note_from_before_head_markers_is_adopted() -> Result<()> {
    let config = status_config();
    let gitlab = fake_gitlab(Vec::new());
    gitlab.notes.lock().unwrap().insert(
        ("group/repo".to_string(), 6),
        vec![Note {
            id: 50,
            body: "⏳ old deferred note\n\n<!-- codex-review-status:lane=general -->".to_string(),
            author: gitlab.bot_user.clone(),
        }],
    );
    let notes = StatusNotes::new(&config, gitlab.as_ref(), 1, ReviewLane::General);

    notes
        .set_best_effort("group/repo", 6, &ReviewStatus::Running { head_sha: "sha1" })
        .await;

    assert_eq!(count_calls(&gitlab, "create_note:"), 0);
    assert_eq!(count_calls(&gitlab, "update_note:group/repo:6:50"), 1);
    let note = status_note(&gitlab, 6, "general");
    assert!(note.starts_with("🔄 **Review in progress** for `sha1`"));
    assert!(note.ends_with("lane=general;sha=sha1;state=open -->"));
    Ok(())
}

#[tokio::test]
async fn failed_summary_publication_retries_the_review() -> Result<()> {
    let mut gitlab = InlineReviewGitLab::new(fake_gitlab(vec![mr(6, "sha1")]), vec![], vec![]);
    gitlab.create_note_error = Some("note publication failed".to_string());
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        status_config(),
        Arc::new(gitlab),
        state.clone(),
        comment_runner(SAMPLE_REVIEW),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let history = state
        .run_history
        .list_run_history(&RunHistoryListQuery::default())
        .await?;
    assert_eq!(history.runs[0].result.as_deref(), Some("error"));
    assert!(
        history.runs[0]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("publication failed")),
        "{:?}",
        history.runs[0].error
    );
    assert!(service.has_active_review_backoff_retry_for_mr("group/repo", 6));
    Ok(())
}

fn security_config() -> Config {
    let mut config = status_config();
    config.feature_flags.security_review = true;
    config
}

#[tokio::test]
async fn security_review_progress_is_not_reported() -> Result<()> {
    let config = security_config();
    let gitlab = fake_gitlab(Vec::new());
    let notes = StatusNotes::new(&config, gitlab.as_ref(), 1, ReviewLane::Security);
    let retry_at = Some(Utc.with_ymd_and_hms(2026, 12, 17, 14, 30, 0).unwrap());

    for status in [
        ReviewStatus::Running { head_sha: "sha1" },
        ReviewStatus::Retrying {
            head_sha: "sha1",
            retry_number: 1,
            max_retries: 5,
            next_retry_at: retry_at,
        },
        ReviewStatus::Deferred {
            head_sha: "sha1",
            reason: DeferReason::QuotaExhausted,
            retry_at,
        },
        ReviewStatus::Interrupted { head_sha: "sha1" },
        ReviewStatus::GaveUp {
            head_sha: "sha1",
            reason: GaveUpReason::RetriesExhausted,
        },
        ReviewStatus::Finished {
            head_sha: "sha1",
            outcome: crate::flow::status_note::FinishedOutcome::Passed,
            summary: Some("ok"),
        },
    ] {
        notes.set_best_effort("group/repo", 6, &status).await;
    }

    assert!(!notes.tracks_progress());
    assert!(gitlab.calls.lock().unwrap().is_empty(), "no GitLab writes");
    Ok(())
}

#[tokio::test]
async fn security_review_reports_guardrail_refusal() -> Result<()> {
    let config = security_config();
    let gitlab = fake_gitlab(Vec::new());
    let notes = StatusNotes::new(&config, gitlab.as_ref(), 1, ReviewLane::Security);

    notes
        .set_best_effort(
            "group/repo",
            6,
            &ReviewStatus::GaveUp {
                head_sha: "sha1",
                reason: GaveUpReason::PolicyRejected,
            },
        )
        .await;

    let note = status_note(&gitlab, 6, "security");
    assert!(note.contains("usage policy rejected"), "{note}");
    Ok(())
}

#[tokio::test]
async fn security_review_summary_keeps_a_note_of_its_own() -> Result<()> {
    let gitlab = Arc::new(InlineReviewGitLab::new(
        fake_gitlab(vec![mr(6, "sha1")]),
        vec![],
        vec![],
    ));
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        security_config(),
        gitlab.clone(),
        state,
        comment_runner(SAMPLE_REVIEW),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let created = gitlab.created_note_bodies();
    let security: Vec<&String> = created
        .iter()
        .filter(|body| body.starts_with("Security review\n\n"))
        .collect();
    assert_eq!(security.len(), 1, "{created:?}");
    assert!(security[0].contains(SAMPLE_REVIEW));
    assert!(!security[0].contains("<!-- codex-review-status"));
    assert!(status_notes(&gitlab.inner, 6, "security").is_empty());
    assert!(status_note(&gitlab.inner, 6, "general").starts_with(SAMPLE_REVIEW));
    Ok(())
}
