//! MR status notes that tell developers what the bot is doing with a review.
//!
//! Each lane keeps one bot note per MR head and edits it as the state changes. When the
//! review finishes, the note carries the review summary, so each reviewed commit keeps one
//! note per lane. A final failure is an edit too, so the MR never shows the same state
//! twice. Notes carry a category and times; run IDs and raw errors stay in the run history.
//! The security lane writes a status note only when OpenAI's guardrails refuse the scan.

use crate::config::Config;
use crate::gitlab::{GitLabApi, Note};
use crate::review_lane::ReviewLane;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use tracing::warn;

/// Prefix of status markers; comment text must never contain it.
pub(crate) const STATUS_MARKER_PREFIX: &str = "<!-- codex-review-status";

const SHORT_SHA_LEN: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FinishedOutcome {
    Passed,
    CommentsPosted,
}

impl FinishedOutcome {
    /// Shown when the review produced no summary text.
    const fn fallback_summary(self) -> &'static str {
        match self {
            Self::Passed => "No issues found.",
            Self::CommentsPosted => "Review comments posted on the diff.",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GaveUpReason {
    RetriesExhausted,
    PolicyRejected,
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
    },
    /// The note shows only `summary`: published text, sanitized and carrying any review
    /// markers.
    Finished {
        head_sha: &'a str,
        outcome: FinishedOutcome,
        summary: Option<&'a str>,
    },
    Retrying {
        head_sha: &'a str,
        retry_number: u32,
        max_retries: u32,
        next_retry_at: Option<DateTime<Utc>>,
    },
    GaveUp {
        head_sha: &'a str,
        reason: GaveUpReason,
    },
    Deferred {
        head_sha: &'a str,
        reason: DeferReason,
        retry_at: Option<DateTime<Utc>>,
    },
    Interrupted {
        head_sha: &'a str,
    },
    /// An unfinished review of `head_sha` that a newer head replaced.
    Superseded {
        head_sha: &'a str,
        newer_sha: &'a str,
    },
}

impl ReviewStatus<'_> {
    fn head_sha(&self) -> &str {
        match self {
            Self::Running { head_sha, .. }
            | Self::Finished { head_sha, .. }
            | Self::Retrying { head_sha, .. }
            | Self::GaveUp { head_sha, .. }
            | Self::Deferred { head_sha, .. }
            | Self::Interrupted { head_sha, .. }
            | Self::Superseded { head_sha, .. } => head_sha,
        }
    }

    /// Final notes keep their content when a newer head is reviewed.
    const fn state(&self) -> NoteState {
        match self {
            Self::Finished { .. } | Self::GaveUp { .. } | Self::Superseded { .. } => {
                NoteState::Final
            }
            Self::Running { .. }
            | Self::Retrying { .. }
            | Self::Deferred { .. }
            | Self::Interrupted { .. } => NoteState::Open,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoteState {
    Open,
    Final,
}

impl NoteState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Final => "final",
        }
    }
}

/// A status marker read back from a note. Notes written before status notes were keyed by
/// head carry only the lane.
#[derive(Debug, PartialEq, Eq)]
struct ParsedStatusMarker<'n> {
    lane: &'n str,
    head_sha: Option<&'n str>,
    state: Option<&'n str>,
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

    fn writes_notes(&self) -> bool {
        self.config.review.status_comments.enabled
            && !self.config.review.dry_run
            && self.bot_user_id != 0
    }

    /// Reports whether this lane's progress is tracked in status notes; its summary goes into
    /// them when it is. The security lane is not tracked: its summary keeps a note of its own.
    pub(crate) fn tracks_progress(&self) -> bool {
        self.writes_notes() && !self.lane.is_security()
    }

    /// The security lane reports only that OpenAI's guardrails refused the scan.
    fn reports(&self, status: &ReviewStatus<'_>) -> bool {
        self.tracks_progress()
            || (self.writes_notes()
                && matches!(
                    status,
                    ReviewStatus::GaveUp {
                        reason: GaveUpReason::PolicyRejected,
                        ..
                    }
                ))
    }

    /// Creates or edits this lane's status note. An unchanged body causes no write.
    pub(crate) async fn set_best_effort(&self, repo: &str, iid: u64, status: &ReviewStatus<'_>) {
        if !self.reports(status) {
            return;
        }
        if let Err(err) = self.set(repo, iid, status).await {
            warn!(
                repo = repo,
                iid = iid,
                lane = self.lane.as_str(),
                error = %err,
                "failed to update review status note"
            );
        }
    }

    /// Turns the head's status note into the finished review, with its summary. Errors are
    /// returned: the summary carries the review marker, so a lost write must be retried.
    pub(crate) async fn publish_finished(
        &self,
        repo: &str,
        iid: u64,
        status: &ReviewStatus<'_>,
    ) -> Result<()> {
        self.set(repo, iid, status)
            .await
            .with_context(|| format!("publish finished review status note for {repo}!{iid}"))
    }

    /// Edits the note of this lane and head. A new head first closes the lane's unfinished
    /// notes of older heads, then adopts a note from before head-keyed markers or creates one.
    async fn set(&self, repo: &str, iid: u64, status: &ReviewStatus<'_>) -> Result<()> {
        let head_sha = status.head_sha();
        let body = render_status_note(self.lane, status);
        let notes = self
            .gitlab
            .list_notes(repo, iid)
            .await
            .with_context(|| format!("list notes of {repo}!{iid}"))?;
        if let Some(note) = self
            .lane_notes(&notes)
            .find_map(|(note, marker)| (marker.head_sha == Some(head_sha)).then_some(note))
        {
            if note.body == body {
                return Ok(());
            }
            return self
                .gitlab
                .update_note(repo, iid, note.id, &body)
                .await
                .with_context(|| format!("update status note {} of {repo}!{iid}", note.id));
        }
        self.supersede_older_open_notes(repo, iid, &notes, head_sha)
            .await;
        if let Some(legacy) = self
            .lane_notes(&notes)
            .find_map(|(note, marker)| marker.head_sha.is_none().then_some(note))
        {
            return self
                .gitlab
                .update_note(repo, iid, legacy.id, &body)
                .await
                .with_context(|| format!("adopt status note {} of {repo}!{iid}", legacy.id));
        }
        self.gitlab
            .create_note(repo, iid, &body)
            .await
            .with_context(|| format!("create status note on {repo}!{iid}"))
    }

    /// The bot's status notes of this lane, with their parsed markers.
    fn lane_notes<'n>(
        &self,
        notes: &'n [Note],
    ) -> impl Iterator<Item = (&'n Note, ParsedStatusMarker<'n>)> {
        let lane = self.lane.as_str();
        let bot_user_id = self.bot_user_id;
        notes
            .iter()
            .filter(move |note| note.author.id == bot_user_id)
            .filter_map(move |note| {
                parse_status_marker(&note.body)
                    .filter(|marker| marker.lane == lane)
                    .map(|marker| (note, marker))
            })
    }

    async fn supersede_older_open_notes(
        &self,
        repo: &str,
        iid: u64,
        notes: &[Note],
        newer_sha: &str,
    ) {
        for (note, marker) in self.lane_notes(notes) {
            let Some(old_sha) = marker.head_sha else {
                continue;
            };
            if old_sha == newer_sha || marker.state != Some(NoteState::Open.as_str()) {
                continue;
            }
            let body = render_status_note(
                self.lane,
                &ReviewStatus::Superseded {
                    head_sha: old_sha,
                    newer_sha,
                },
            );
            if let Err(err) = self.gitlab.update_note(repo, iid, note.id, &body).await {
                warn!(
                    repo = repo,
                    iid = iid,
                    lane = self.lane.as_str(),
                    note_id = note.id,
                    error = %err,
                    "failed to mark older review status note as superseded"
                );
            }
        }
    }
}

fn status_marker(lane: ReviewLane, head_sha: &str, state: NoteState) -> String {
    format!(
        "{STATUS_MARKER_PREFIX}:lane={};sha={head_sha};state={} -->",
        lane.as_str(),
        state.as_str()
    )
}

/// Reads `lane=..;sha=..;state=..` from a status marker.
fn parse_status_marker(body: &str) -> Option<ParsedStatusMarker<'_>> {
    let start = body.find(&format!("{STATUS_MARKER_PREFIX}:"))?;
    let fields = &body[start + STATUS_MARKER_PREFIX.len() + 1..];
    let fields = &fields[..fields.find(" -->")?];
    let mut marker = ParsedStatusMarker {
        lane: "",
        head_sha: None,
        state: None,
    };
    for field in fields.split(';') {
        match field.split_once('=')? {
            ("lane", lane) => marker.lane = lane,
            ("sha", sha) => marker.head_sha = Some(sha),
            ("state", state) => marker.state = Some(state),
            _ => return None,
        }
    }
    (!marker.lane.is_empty()).then_some(marker)
}

pub(crate) fn render_status_note(lane: ReviewLane, status: &ReviewStatus<'_>) -> String {
    let marker = status_marker(lane, status.head_sha(), status.state());
    format!("{}\n\n{marker}", render_status_text(lane, status))
}

/// A finished review shows only its summary. The security review keeps the heading its
/// separate summary note had, so the two lanes' summaries stay apart.
fn render_finished_summary(
    lane: ReviewLane,
    outcome: FinishedOutcome,
    summary: Option<&str>,
) -> String {
    // Keep leading whitespace: removing it could move an unescaped `/` to the line start,
    // where GitLab would run it as a quick action.
    let summary = summary
        .map(str::trim_end)
        .filter(|summary| !summary.is_empty())
        .unwrap_or_else(|| outcome.fallback_summary());
    if lane.is_security() {
        format!("{}\n\n{summary}", lane.review_label())
    } else {
        summary.to_string()
    }
}

fn render_status_text(lane: ReviewLane, status: &ReviewStatus<'_>) -> String {
    let label = lane.review_label();
    match status {
        ReviewStatus::Running { head_sha } => {
            format!("🔄 **{label} in progress** for {}.", short_sha(head_sha))
        }
        ReviewStatus::Finished {
            outcome, summary, ..
        } => render_finished_summary(lane, *outcome, *summary),
        ReviewStatus::Retrying {
            head_sha,
            retry_number,
            max_retries,
            next_retry_at,
        } => {
            let when = next_retry_at.map_or_else(String::new, |at| format!(" at {}", time(at)));
            format!(
                "⚠️ **{label} failed** for {}. \
                 Retry {retry_number} of {max_retries} is scheduled{when}.",
                short_sha(head_sha)
            )
        }
        ReviewStatus::GaveUp { head_sha, reason } => {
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
                "⛔ **{label} gave up** for {}: {detail}",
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
        ReviewStatus::Interrupted { head_sha } => {
            format!(
                "⏸️ **{label} interrupted** for {} by a bot restart. \
                 It will run again after the restart.",
                short_sha(head_sha)
            )
        }
        ReviewStatus::Superseded {
            head_sha,
            newer_sha,
        } => format!(
            "⏭️ **{label} superseded** for {}: the newer commit {} is reviewed instead.",
            short_sha(head_sha),
            short_sha(newer_sha)
        ),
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
                retry_number: 2,
                max_retries: 5,
                next_retry_at: Some(at),
            },
        );
        assert!(note.starts_with(
            "⚠️ **Security review failed** for `abcdef01`. \
             Retry 2 of 5 is scheduled at 2026-12-17 14:05 UTC."
        ));
        assert!(note.ends_with(
            "<!-- codex-review-status:lane=security;sha=abcdef0123456789;state=open -->"
        ));
    }

    #[test]
    fn finished_note_shows_only_the_summary() {
        let note = render_status_note(
            ReviewLane::General,
            &ReviewStatus::Finished {
                head_sha: "sha1",
                outcome: FinishedOutcome::CommentsPosted,
                summary: Some("Findings here.\n\n<!-- codex-review:sha=sha1 -->\n"),
            },
        );
        assert_eq!(
            note,
            "Findings here.\n\n<!-- codex-review:sha=sha1 -->\n\n\
             <!-- codex-review-status:lane=general;sha=sha1;state=final -->"
        );
    }

    #[test]
    fn finished_note_does_not_move_a_slash_to_the_line_start() {
        let config = crate::config::test_builder::ConfigBuilder::for_review_tests().build();
        let summary = crate::flow::comment_text::sanitize_review_text(&config, " /approve");
        let note = render_status_note(
            ReviewLane::General,
            &ReviewStatus::Finished {
                head_sha: "sha1",
                outcome: FinishedOutcome::CommentsPosted,
                summary: Some(&summary),
            },
        );
        assert!(!note.lines().any(|line| line.starts_with('/')), "{note}");
    }

    #[test]
    fn finished_security_note_keeps_its_heading() {
        let note = render_status_note(
            ReviewLane::Security,
            &ReviewStatus::Finished {
                head_sha: "sha1",
                outcome: FinishedOutcome::Passed,
                summary: Some("No vulnerability found."),
            },
        );
        assert!(note.starts_with("Security review\n\nNo vulnerability found.\n\n"));
    }

    #[test]
    fn finished_note_without_summary_says_what_happened() {
        for (outcome, text) in [
            (FinishedOutcome::Passed, "No issues found."),
            (
                FinishedOutcome::CommentsPosted,
                "Review comments posted on the diff.",
            ),
        ] {
            for summary in [None, Some("  ")] {
                let note = render_status_note(
                    ReviewLane::General,
                    &ReviewStatus::Finished {
                        head_sha: "sha1",
                        outcome,
                        summary,
                    },
                );
                assert!(note.starts_with(&format!("{text}\n\n<!--")), "{note}");
            }
        }
    }

    #[test]
    fn parses_head_keyed_and_legacy_status_markers() {
        assert_eq!(
            parse_status_marker("x\n<!-- codex-review-status:lane=security;sha=s1;state=open -->"),
            Some(ParsedStatusMarker {
                lane: "security",
                head_sha: Some("s1"),
                state: Some("open"),
            })
        );
        assert_eq!(
            parse_status_marker("<!-- codex-review-status:lane=general -->"),
            Some(ParsedStatusMarker {
                lane: "general",
                head_sha: None,
                state: None,
            })
        );
    }
}
