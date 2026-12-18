use super::*;
use crate::config::Config;
use crate::flow::status_note::{DeferReason, ReviewStatus, StatusNotes};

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

fn status_note(gitlab: &FakeGitLab, iid: u64, lane: &str) -> String {
    let marker = format!("<!-- codex-review-status:lane={lane} -->");
    let notes: Vec<String> = bot_notes(gitlab, iid)
        .into_iter()
        .filter(|body| body.contains(&marker))
        .collect();
    assert_eq!(notes.len(), 1, "one {lane} status note expected: {notes:?}");
    notes[0].clone()
}

fn alert_notes(gitlab: &FakeGitLab, iid: u64) -> Vec<String> {
    bot_notes(gitlab, iid)
        .into_iter()
        .filter(|body| body.contains("<!-- codex-review-status-alert:"))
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
        note.starts_with("✅ **Review finished** for `sha1`"),
        "{note}"
    );
    assert!(note.contains("no issues found"));
    assert_eq!(count_calls(&gitlab, "create_note:group/repo:6"), 1);
    assert_eq!(count_calls(&gitlab, "update_note:group/repo:6:"), 1);
    assert!(alert_notes(&gitlab, 6).is_empty());
    Ok(())
}

#[tokio::test]
async fn existing_status_note_is_edited_and_does_not_block_the_review() -> Result<()> {
    let gitlab = fake_gitlab(vec![mr(6, "sha2")]);
    gitlab.notes.lock().unwrap().insert(
        ("group/repo".to_string(), 6),
        vec![Note {
            id: 50,
            body: "old status\n\n<!-- codex-review-status:lane=general -->".to_string(),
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
    assert!(status_note(&gitlab, 6, "general").contains("Review finished** for `sha2`"));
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
    assert!(alert_notes(&gitlab, 6).is_empty());
    Ok(())
}

#[tokio::test]
async fn exhausted_retries_give_up_and_alert_once() -> Result<()> {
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
        note.starts_with("⛔ **Review gave up** for `sha1` (run #2)"),
        "{note}"
    );
    let alerts = alert_notes(&gitlab, 6);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(alerts[0].contains("failed again after all retries"));
    Ok(())
}

#[tokio::test]
async fn flagged_security_review_gives_up_and_alerts_once() -> Result<()> {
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
    assert!(status_note(&gitlab, 6, "general").contains("Review finished"));
    let alerts = alert_notes(&gitlab, 6);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(alerts[0].contains("lane=security;sha=sha1;reason=policy_rejected"));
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
        note.starts_with("⏸️ **Review interrupted** for `sha22` (run #7)"),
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
