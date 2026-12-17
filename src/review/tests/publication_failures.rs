use super::*;

#[tokio::test]
async fn note_publication_failure_finalizes_review_and_retry() -> Result<()> {
    check_publication_failure(CodexResult::Comment(crate::codex_runner::ReviewComment {
        summary: "needs changes".to_string(),
        body: "Review text".to_string(),
        overall_explanation: None,
        overall_confidence_score: None,
        findings: vec![],
        omitted_duplicate_count: 0,
    }))
    .await
}

#[tokio::test]
async fn award_publication_failure_finalizes_review_and_retry() -> Result<()> {
    check_publication_failure(CodexResult::Pass {
        summary: "ok".to_string(),
    })
    .await
}

fn sample_pass_with_comment() -> CodexResult {
    CodexResult::PassWithComment(crate::codex_runner::ReviewComment {
        summary: "Clean change.".to_string(),
        body: "### Summary\n\nClean change.".to_string(),
        overall_explanation: Some("### Summary\n\nClean change.".to_string()),
        overall_confidence_score: None,
        findings: vec![],
        omitted_duplicate_count: 0,
    })
}

async fn check_pass_with_comment_partial_failure_recovers(fail_award: bool) -> Result<()> {
    let inner = fake_gitlab(vec![mr(1, "sha1")]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(sample_pass_with_comment())),
        calls: Mutex::new(0),
    });

    let mut failing_gitlab = InlineReviewGitLab::new(Arc::clone(&inner), vec![], vec![]);
    failing_gitlab.persist_writes = true;
    if fail_award {
        failing_gitlab.add_award_error = Some("thumbsup".to_string());
    } else {
        failing_gitlab.create_note_error = Some("note publication failed".to_string());
    }
    let first_service = ReviewService::new(
        test_config(),
        Arc::new(failing_gitlab),
        state.clone(),
        runner.clone(),
        1,
        default_created_after(),
    );
    first_service.scan_once().await?;

    let awards_after_failure = inner.list_awards("group/repo", 1).await?;
    assert!(
        !awards_after_failure
            .iter()
            .any(|award| award.name == "thumbsup"),
        "expected no thumbsup award after partial publication failure, got {awards_after_failure:?}"
    );
    let notes_after_failure = inner.list_notes("group/repo", 1).await?;
    assert!(
        notes_after_failure.is_empty(),
        "expected no review marker note after partial publication failure, got {notes_after_failure:?}"
    );
    let row = sqlx::query("SELECT result FROM review_state WHERE repo = ? AND iid = ?")
        .bind("group/repo")
        .bind(1_i64)
        .fetch_one(state.pool())
        .await?;
    assert_eq!(row.try_get::<String, _>("result")?, "error");

    let mut recovered_gitlab = InlineReviewGitLab::new(Arc::clone(&inner), vec![], vec![]);
    recovered_gitlab.persist_writes = true;
    let retry_service = ReviewService::new(
        test_config(),
        Arc::new(recovered_gitlab),
        state.clone(),
        runner.clone(),
        1,
        default_created_after(),
    );
    retry_service.scan_once().await?;

    let awards_after_retry = inner.list_awards("group/repo", 1).await?;
    assert_eq!(
        awards_after_retry
            .iter()
            .filter(|award| award.name == "thumbsup")
            .count(),
        1
    );
    let notes_after_retry = inner.list_notes("group/repo", 1).await?;
    assert_eq!(notes_after_retry.len(), 1);
    assert!(
        notes_after_retry[0]
            .body
            .contains("<!-- codex-review:sha=sha1 -->")
    );
    let row = sqlx::query("SELECT status, result FROM review_state WHERE repo = ? AND iid = ?")
        .bind("group/repo")
        .bind(1_i64)
        .fetch_one(state.pool())
        .await?;
    assert_eq!(row.try_get::<String, _>("status")?, "done");
    assert_eq!(row.try_get::<String, _>("result")?, "pass");
    assert_eq!(*runner.calls.lock().unwrap(), 2);
    Ok(())
}

#[tokio::test]
async fn pass_with_comment_award_failure_skips_note_and_retries() -> Result<()> {
    check_pass_with_comment_partial_failure_recovers(true).await
}

#[tokio::test]
async fn pass_with_comment_note_failure_withdraws_thumbs_award_and_retries() -> Result<()> {
    check_pass_with_comment_partial_failure_recovers(false).await
}

async fn check_publication_failure(result: CodexResult) -> Result<()> {
    let config = test_config();
    let mut gitlab = InlineReviewGitLab::new(fake_gitlab(vec![mr(1, "sha1")]), vec![], vec![]);
    match result {
        CodexResult::Pass { .. } => {
            gitlab.add_award_error = Some(config.review.thumbs_emoji.clone())
        }
        CodexResult::PassWithComment(_) | CodexResult::Comment(_) => {
            gitlab.create_note_error = Some("note publication failed".to_string())
        }
    }
    let runner = Arc::new(FakeRunner {
        result: Mutex::new(Some(result)),
        calls: Mutex::new(0),
    });
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let service = ReviewService::new(
        config,
        Arc::new(gitlab),
        state.clone(),
        runner.clone(),
        1,
        default_created_after(),
    );

    service.scan_once().await?;

    let row = sqlx::query("SELECT status, result FROM review_state WHERE repo = ? AND iid = ?")
        .bind("group/repo")
        .bind(1_i64)
        .fetch_one(state.pool())
        .await?;
    assert_eq!(row.try_get::<String, _>("status")?, "done");
    assert_eq!(row.try_get::<String, _>("result")?, "error");
    let history = state
        .run_history
        .list_run_history(&RunHistoryListQuery::default())
        .await?;
    assert_eq!(history.runs.len(), 1);
    assert_eq!(history.runs[0].result.as_deref(), Some("error"));
    assert!(
        history.runs[0]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("publication failed"))
    );
    assert!(service.has_active_review_backoff_retry_for_mr("group/repo", 1));
    assert!(
        service
            .next_review_backoff_retry_at()
            .is_some_and(|next| next > Utc::now())
    );
    service.scan_once().await?;
    assert_eq!(*runner.calls.lock().unwrap(), 1);
    Ok(())
}
