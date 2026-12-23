use super::*;
use crate::codex_runner::ReviewComment;
use crate::review_finding::{ReviewCodeLocation, ReviewFinding, ReviewLineRange};

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn finding(title: &str, path: &str) -> ReviewFinding {
    ReviewFinding {
        title: title.to_string(),
        body: "Defect details.".to_string(),
        confidence_score: None,
        priority: None,
        code_location: ReviewCodeLocation {
            absolute_file_path: format!("/work/repo/group/repo/{path}"),
            line_range: ReviewLineRange { start: 10, end: 10 },
        },
    }
}

fn runner(findings: Vec<ReviewFinding>) -> Arc<FakeRunner> {
    Arc::new(FakeRunner {
        result: Mutex::new(Some(CodexResult::Comment(ReviewComment {
            summary: "needs changes".to_string(),
            overall_explanation: Some("Overall context.".to_string()),
            overall_confidence_score: None,
            findings,
            body: "legacy body".to_string(),
            omitted_duplicate_count: 0,
        }))),
        calls: Mutex::new(0),
    })
}

/// Only line 10 of `src/lib.rs` is part of the diff.
fn gitlab(inner: &Arc<FakeGitLab>) -> InlineReviewGitLab {
    let mut gitlab = InlineReviewGitLab::new(
        Arc::clone(inner),
        vec![MergeRequestDiffVersion {
            id: 1,
            head_commit_sha: HEAD.to_string(),
            base_commit_sha: "base".to_string(),
            start_commit_sha: "start".to_string(),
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
    );
    gitlab.persist_writes = true;
    gitlab
}

async fn review(
    gitlab: &Arc<InlineReviewGitLab>,
    state: &Arc<ReviewStateStore>,
    runner: &Arc<FakeRunner>,
) -> Result<()> {
    let mut config = test_config();
    config.feature_flags.gitlab_inline_review_comments = true;
    ReviewService::new(
        config,
        gitlab.clone(),
        Arc::clone(state),
        runner.clone(),
        1,
        default_created_after(),
    )
    .scan_once()
    .await?;
    Ok(())
}

#[tokio::test]
async fn findings_after_failed_overview_discussion_are_kept_in_the_note() -> Result<()> {
    let inner = fake_gitlab(vec![mr(1, HEAD)]);
    let mut gitlab = gitlab(&inner);
    gitlab.create_discussion_error = Some("threads unavailable".to_string());
    let gitlab = Arc::new(gitlab);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let runner = runner(vec![
        finding("Posted inline", "src/lib.rs"),
        finding("Outside the diff", "src/other.rs"),
        finding("After the failure", "src/last.rs"),
        finding("Outside the diff", "src/other.rs"),
    ]);

    review(&gitlab, &state, &runner).await?;

    assert_eq!(gitlab.created_diff_discussions().len(), 1);
    assert!(gitlab.created_overview_discussions().is_empty());
    let notes = gitlab.created_note_bodies();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("Overall context."));
    assert!(!notes[0].contains("Posted inline"), "{}", notes[0]);
    for title in ["Outside the diff", "After the failure"] {
        assert_eq!(notes[0].matches(title).count(), 1, "{}", notes[0]);
    }
    Ok(())
}

#[tokio::test]
async fn rejected_inline_discussion_does_not_stop_later_findings() -> Result<()> {
    let inner = fake_gitlab(vec![mr(1, HEAD)]);
    let gitlab =
        Arc::new(gitlab(&inner).with_create_diff_discussion_error("line_code can't be blank"));
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let runner = runner(vec![
        finding("Rejected inline", "src/lib.rs"),
        finding("Later finding", "src/other.rs"),
    ]);

    review(&gitlab, &state, &runner).await?;

    let overview = gitlab.created_overview_discussions();
    assert_eq!(overview.len(), 2);
    assert!(overview[0].starts_with("Rejected inline\n"));
    assert!(overview[1].starts_with("Later finding\n"));
    Ok(())
}

#[tokio::test]
async fn retry_of_the_same_head_does_not_repeat_overview_discussions() -> Result<()> {
    let inner = fake_gitlab(vec![mr(1, HEAD)]);
    let state = Arc::new(ReviewStateStore::new(":memory:").await?);
    let runner = runner(vec![finding("Outside the diff", "src/other.rs")]);

    let mut failing = gitlab(&inner);
    failing.create_note_error = Some("summary publication failed".to_string());
    let failing = Arc::new(failing);
    review(&failing, &state, &runner).await?;
    assert_eq!(failing.created_overview_discussions().len(), 1);

    let recovered = Arc::new(gitlab(&inner));
    review(&recovered, &state, &runner).await?;

    assert_eq!(*runner.calls.lock().unwrap(), 2, "the review is retried");
    assert!(recovered.created_overview_discussions().is_empty());
    let notes = recovered.created_note_bodies();
    assert_eq!(notes.len(), 1);
    assert!(!notes[0].contains("Outside the diff"), "{}", notes[0]);
    Ok(())
}

/// GitLab drops carriage returns before it looks for `/command` at the start of a line.
fn quick_action_lines(body: &str) -> Vec<String> {
    body.replace('\r', "")
        .lines()
        .filter(|line| {
            line.strip_prefix('/')
                .is_some_and(|rest| rest.starts_with(|ch: char| ch.is_ascii_alphabetic()))
        })
        .map(ToOwned::to_owned)
        .collect()
}

#[tokio::test]
async fn review_text_cannot_run_gitlab_quick_actions() -> Result<()> {
    for (threads_available, inline_comments) in [(true, true), (false, true), (true, false)] {
        let inner = fake_gitlab(vec![mr(1, HEAD)]);
        let mut gitlab = gitlab(&inner);
        if !threads_available {
            gitlab.create_discussion_error = Some("threads unavailable".to_string());
        }
        let gitlab = Arc::new(gitlab);
        let state = Arc::new(ReviewStateStore::new(":memory:").await?);
        let hostile = "/approve\nSee src/lib.rs and and/or.\n/merge\r\n\r/close\n// kept";
        let findings = ["src/lib.rs", "src/other.rs"]
            .map(|path| ReviewFinding {
                title: "Title\n/label ~reviewed".to_string(),
                body: hostile.to_string(),
                ..finding("", path)
            })
            .to_vec();
        let runner = Arc::new(FakeRunner {
            result: Mutex::new(Some(CodexResult::Comment(ReviewComment {
                summary: "needs changes".to_string(),
                overall_explanation: Some(hostile.to_string()),
                overall_confidence_score: None,
                findings,
                body: hostile.to_string(),
                omitted_duplicate_count: 0,
            }))),
            calls: Mutex::new(0),
        });
        let mut config = test_config();
        config.feature_flags.gitlab_inline_review_comments = inline_comments;
        ReviewService::new(
            config,
            gitlab.clone(),
            state,
            runner,
            1,
            default_created_after(),
        )
        .scan_once()
        .await?;

        let inline = gitlab.created_diff_discussions();
        let overview = gitlab.created_overview_discussions();
        let notes = gitlab.created_note_bodies();
        assert_eq!(inline.len(), usize::from(inline_comments));
        assert_eq!(
            overview.len(),
            usize::from(inline_comments && threads_available)
        );
        assert_eq!(notes.len(), 1);
        for body in inline
            .into_iter()
            .map(|discussion| discussion.body)
            .chain(overview)
            .chain(notes)
        {
            assert_eq!(quick_action_lines(&body), Vec::<String>::new(), "{body}");
            assert!(body.contains("\\/approve"), "{body}");
            assert!(body.contains("and/or"), "{body}");
            assert!(body.contains("// kept"), "{body}");
        }
    }
    Ok(())
}
