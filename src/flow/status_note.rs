//! MR status notes that tell developers what the bot is doing with a review.
//!
//! Each lane keeps one bot note per MR and edits it as the state changes. A final failure
//! also posts a new note, because GitLab notifies about new notes but not about edits.
//! Notes carry a category, the run ID and times; raw errors stay in the run history.

use crate::config::Config;
use crate::gitlab::{GitLabApi, Note};
use crate::review_lane::ReviewLane;
use anyhow::Result;
use chrono::{DateTime, Utc};
use tracing::warn;

/// Prefix shared by status and alert markers; comment text must never contain it.
pub(crate) const STATUS_MARKER_PREFIX: &str = "<!-- codex-review-status";

const SHORT_SHA_LEN: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FinishedOutcome {
    Passed,
    CommentsPosted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GaveUpReason {
    RetriesExhausted,
    PolicyRejected,
}

impl GaveUpReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RetriesExhausted => "retries_exhausted",
            Self::PolicyRejected => "policy_rejected",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeferReason {
    RateLimited,
    QuotaExhausted,
}

/// One state of a lane's review of one head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReviewStatus<'a> {
    Running {
        head_sha: &'a str,
        run_id: i64,
    },
    Finished {
        head_sha: &'a str,
        run_id: i64,
        outcome: FinishedOutcome,
    },
    Retrying {
        head_sha: &'a str,
        run_id: i64,
        retry_number: u32,
        max_retries: u32,
        next_retry_at: Option<DateTime<Utc>>,
    },
    GaveUp {
        head_sha: &'a str,
        run_id: i64,
        reason: GaveUpReason,
    },
    Deferred {
        head_sha: &'a str,
        reason: DeferReason,
        retry_at: Option<DateTime<Utc>>,
    },
    Interrupted {
        head_sha: &'a str,
        run_id: Option<i64>,
    },
}

/// Writes status notes for one lane. Every write is best effort and only logs failures.
pub(crate) struct StatusNotes<'a> {
    config: &'a Config,
    gitlab: &'a dyn GitLabApi,
    bot_user_id: u64,
    lane: ReviewLane,
}

impl<'a> StatusNotes<'a> {
    pub(crate) fn new(
        config: &'a Config,
        gitlab: &'a dyn GitLabApi,
        bot_user_id: u64,
        lane: ReviewLane,
    ) -> Self {
        Self {
            config,
            gitlab,
            bot_user_id,
            lane,
        }
    }

    fn enabled(&self) -> bool {
        self.config.review.status_comments.enabled
            && !self.config.review.dry_run
            && self.bot_user_id != 0
    }

    /// Creates or edits this lane's status note. An unchanged body causes no write.
    pub(crate) async fn set_best_effort(&self, repo: &str, iid: u64, status: &ReviewStatus<'_>) {
        if !self.enabled() {
            return;
        }
        let body = render_status_note(self.lane, status);
        if let Err(err) = self.set(repo, iid, &body).await {
            warn!(
                repo = repo,
                iid = iid,
                lane = self.lane.as_str(),
                error = %err,
                "failed to update review status note"
            );
        }
    }

    async fn set(&self, repo: &str, iid: u64, body: &str) -> Result<()> {
        let marker = status_marker(self.lane);
        let notes = self.gitlab.list_notes(repo, iid).await?;
        match find_bot_note(&notes, self.bot_user_id, &marker) {
            Some(note) if note.body == body => Ok(()),
            Some(note) => self.gitlab.update_note(repo, iid, note.id, body).await,
            None => self.gitlab.create_note(repo, iid, body).await,
        }
    }

    /// Records a final failure: edits the status note and posts one new note per head and
    /// reason, so developers are notified.
    pub(crate) async fn give_up_best_effort(
        &self,
        repo: &str,
        iid: u64,
        head_sha: &str,
        run_id: i64,
        reason: GaveUpReason,
    ) {
        let status = ReviewStatus::GaveUp {
            head_sha,
            run_id,
            reason,
        };
        self.set_best_effort(repo, iid, &status).await;
        if !self.enabled() {
            return;
        }
        if let Err(err) = self.alert(repo, iid, head_sha, reason, &status).await {
            warn!(
                repo = repo,
                iid = iid,
                lane = self.lane.as_str(),
                error = %err,
                "failed to post review failure note"
            );
        }
    }

    async fn alert(
        &self,
        repo: &str,
        iid: u64,
        head_sha: &str,
        reason: GaveUpReason,
        status: &ReviewStatus<'_>,
    ) -> Result<()> {
        let marker = alert_marker(self.lane, head_sha, reason);
        let notes = self.gitlab.list_notes(repo, iid).await?;
        if find_bot_note(&notes, self.bot_user_id, &marker).is_some() {
            return Ok(());
        }
        let body = format!("{}\n\n{marker}", render_status_text(self.lane, status));
        self.gitlab.create_note(repo, iid, &body).await
    }
}

fn find_bot_note<'n>(notes: &'n [Note], bot_user_id: u64, marker: &str) -> Option<&'n Note> {
    notes
        .iter()
        .find(|note| note.author.id == bot_user_id && note.body.contains(marker))
}

fn status_marker(lane: ReviewLane) -> String {
    format!("{STATUS_MARKER_PREFIX}:lane={} -->", lane.as_str())
}

fn alert_marker(lane: ReviewLane, head_sha: &str, reason: GaveUpReason) -> String {
    format!(
        "{STATUS_MARKER_PREFIX}-alert:lane={};sha={head_sha};reason={} -->",
        lane.as_str(),
        reason.as_str()
    )
}

pub(crate) fn render_status_note(lane: ReviewLane, status: &ReviewStatus<'_>) -> String {
    format!(
        "{}\n\n{}",
        render_status_text(lane, status),
        status_marker(lane)
    )
}

fn render_status_text(lane: ReviewLane, status: &ReviewStatus<'_>) -> String {
    let label = lane.review_label();
    match status {
        ReviewStatus::Running { head_sha, run_id } => format!(
            "🔄 **{label} in progress** for {} (run #{run_id}).",
            short_sha(head_sha)
        ),
        ReviewStatus::Finished {
            head_sha,
            run_id,
            outcome,
        } => {
            let detail = match outcome {
                FinishedOutcome::Passed => "no issues found",
                FinishedOutcome::CommentsPosted => "review comments posted",
            };
            format!(
                "✅ **{label} finished** for {} (run #{run_id}): {detail}.",
                short_sha(head_sha)
            )
        }
        ReviewStatus::Retrying {
            head_sha,
            run_id,
            retry_number,
            max_retries,
            next_retry_at,
        } => {
            let when = next_retry_at.map_or_else(String::new, |at| format!(" at {}", time(at)));
            format!(
                "⚠️ **{label} failed** for {} (run #{run_id}). \
                 Retry {retry_number} of {max_retries} is scheduled{when}.",
                short_sha(head_sha)
            )
        }
        ReviewStatus::GaveUp {
            head_sha,
            run_id,
            reason,
        } => {
            let detail = match reason {
                GaveUpReason::RetriesExhausted => {
                    "it failed again after all retries. Push a new commit to try again, \
                     or ask a bot maintainer to check the run history."
                }
                GaveUpReason::PolicyRejected => {
                    "OpenAI's usage policy rejected the request. Push a new commit to try again."
                }
            };
            format!(
                "⛔ **{label} gave up** for {} (run #{run_id}): {detail}",
                short_sha(head_sha)
            )
        }
        ReviewStatus::Deferred {
            head_sha,
            reason,
            retry_at,
        } => {
            let (emoji, detail) = match reason {
                DeferReason::RateLimited => ("⏳", "the review rate limit is reached"),
                DeferReason::QuotaExhausted => ("⛽", "the Codex quota is used up"),
            };
            let when =
                retry_at.map_or_else(String::new, |at| format!(" Next attempt at {}.", time(at)));
            format!(
                "{emoji} **{label} deferred** for {}: {detail}.{when}",
                short_sha(head_sha)
            )
        }
        ReviewStatus::Interrupted { head_sha, run_id } => {
            let run = run_id.map_or_else(String::new, |id| format!(" (run #{id})"));
            format!(
                "⏸️ **{label} interrupted** for {}{run} by a bot restart. \
                 It will run again on the next scan.",
                short_sha(head_sha)
            )
        }
    }
}

fn short_sha(sha: &str) -> String {
    let short: String = sha.chars().take(SHORT_SHA_LEN).collect();
    format!("`{short}`")
}

fn time(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M UTC").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn status_marker_does_not_look_like_a_review_marker() {
        let config = crate::config::test_builder::ConfigBuilder::for_review_tests().build();
        let note = render_status_note(
            ReviewLane::General,
            &ReviewStatus::Running {
                head_sha: "abcdef0123456789",
                run_id: 4,
            },
        );
        assert!(!note.contains(&config.review.comment_marker_prefix));
        assert!(!note.contains(&config.review.security.comment_marker_prefix));
    }

    #[test]
    fn renders_retry_with_attempt_and_time() {
        let at = Utc.with_ymd_and_hms(2026, 12, 17, 14, 5, 0).unwrap();
        let note = render_status_note(
            ReviewLane::Security,
            &ReviewStatus::Retrying {
                head_sha: "abcdef0123456789",
                run_id: 42,
                retry_number: 2,
                max_retries: 5,
                next_retry_at: Some(at),
            },
        );
        assert!(note.starts_with(
            "⚠️ **Security review failed** for `abcdef01` (run #42). \
             Retry 2 of 5 is scheduled at 2026-12-17 14:05 UTC."
        ));
        assert!(note.ends_with("<!-- codex-review-status:lane=security -->"));
    }

    #[test]
    fn alert_marker_names_head_and_reason() {
        assert_eq!(
            alert_marker(ReviewLane::General, "sha1", GaveUpReason::RetriesExhausted),
            "<!-- codex-review-status-alert:lane=general;sha=sha1;reason=retries_exhausted -->"
        );
    }
}
