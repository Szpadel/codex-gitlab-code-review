use super::*;
use crate::codex_runner::{
    CodexQuotaExhausted, CodexResult, CodexRunner, MentionCommandContext, MentionCommandResult,
    MentionCommandStatus, QuotaBlock, ReviewContext,
};
use crate::config::{Config, test_builder::ConfigBuilder};
use crate::flow::status_note::STATUS_MARKER_PREFIX;
use crate::gitlab::{
    AwardEmoji, DiscussionNote, GitLabUser, GitLabUserDetail, MergeRequestDiff,
    MergeRequestDiffDiscussion, MergeRequestDiffVersion, MergeRequestDiscussion, Note,
};
use crate::lifecycle::ServiceLifecycle;
use crate::state::{
    ReviewRateLimitBucketMode, ReviewRateLimitRuleUpsert, ReviewRateLimitScope,
    ReviewRateLimitTarget, ReviewRateLimitTargetKind,
};
use anyhow::anyhow;
use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use std::collections::HashMap;
use std::sync::Mutex;

pub(super) struct FakeGitLab {
    pub(super) bot_user: GitLabUser,
    pub(super) mrs: Mutex<Vec<MergeRequest>>,
    pub(super) awards: Mutex<HashMap<(String, u64), Vec<AwardEmoji>>>,
    pub(super) notes: Mutex<HashMap<(String, u64), Vec<Note>>>,
    pub(super) discussions: Mutex<HashMap<(String, u64), Vec<MergeRequestDiscussion>>>,
    pub(super) users: Mutex<HashMap<u64, GitLabUserDetail>>,
    pub(super) projects: Mutex<HashMap<String, String>>,
    pub(super) all_projects: Mutex<Vec<String>>,
    pub(super) group_projects: Mutex<HashMap<String, Vec<String>>>,
    pub(super) calls: Mutex<Vec<String>>,
    pub(super) list_open_calls: Mutex<u32>,
    pub(super) list_projects_calls: Mutex<u32>,
    pub(super) list_group_projects_calls: Mutex<u32>,
    pub(super) delete_award_fails: bool,
}

#[async_trait]
impl GitLabApi for FakeGitLab {
    async fn current_user(&self) -> Result<GitLabUser> {
        Ok(self.bot_user.clone())
    }

    async fn list_projects(&self) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        *self.list_projects_calls.lock().unwrap() += 1;
        let projects = self.all_projects.lock().unwrap().clone();
        Ok(projects
            .into_iter()
            .map(|path| crate::gitlab::GitLabProjectSummary {
                path_with_namespace: path,
                archived: false,
                marked_for_deletion_on: None,
                marked_for_deletion_at: None,
            })
            .collect())
    }

    async fn list_group_projects(
        &self,
        group: &str,
    ) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        *self.list_group_projects_calls.lock().unwrap() += 1;
        let map = self.group_projects.lock().unwrap();
        let projects = map.get(group).cloned().unwrap_or_default();
        Ok(projects
            .into_iter()
            .map(|path| crate::gitlab::GitLabProjectSummary {
                path_with_namespace: path,
                archived: false,
                marked_for_deletion_on: None,
                marked_for_deletion_at: None,
            })
            .collect())
    }

    async fn list_open_mrs(&self, _project: &str) -> Result<Vec<MergeRequest>> {
        *self.list_open_calls.lock().unwrap() += 1;
        Ok(self.mrs.lock().unwrap().clone())
    }

    async fn get_latest_open_mr_activity(&self, _project: &str) -> Result<Option<MergeRequest>> {
        let mrs = self.mrs.lock().unwrap();
        let mut latest: Option<MergeRequest> = None;
        for mr in mrs.iter() {
            let candidate_time = mr.updated_at.or(mr.created_at);
            let Some(candidate_time) = candidate_time else {
                continue;
            };
            match latest.as_ref() {
                Some(existing) => {
                    let existing_time = existing.updated_at.or(existing.created_at);
                    let replace = match existing_time {
                        Some(existing_time) => {
                            candidate_time > existing_time
                                || (candidate_time == existing_time && mr.iid > existing.iid)
                        }
                        None => true,
                    };
                    if replace {
                        latest = Some(mr.clone());
                    }
                }
                None => latest = Some(mr.clone()),
            }
        }
        Ok(latest)
    }

    async fn get_mr(&self, _project: &str, _iid: u64) -> Result<MergeRequest> {
        let mrs = self.mrs.lock().unwrap();
        let found = mrs
            .iter()
            .find(|mr| mr.iid == _iid)
            .cloned()
            .ok_or_else(|| anyhow!("mr not found"))?;
        Ok(found)
    }

    async fn get_project(&self, project: &str) -> Result<crate::gitlab::GitLabProject> {
        let map = self.projects.lock().unwrap();
        let mapped = map.get(project).cloned();
        Ok(crate::gitlab::GitLabProject {
            path_with_namespace: mapped
                .as_deref()
                .filter(|value| value.contains('/'))
                .map(ToOwned::to_owned)
                .or_else(|| Some(project.to_string())),
            web_url: None,
            default_branch: None,
            last_activity_at: mapped.filter(|value| !value.contains('/')),
            archived: false,
            marked_for_deletion_on: None,
            marked_for_deletion_at: None,
        })
    }

    async fn list_awards(&self, project: &str, iid: u64) -> Result<Vec<AwardEmoji>> {
        let map = self.awards.lock().unwrap();
        Ok(map
            .get(&(project.to_string(), iid))
            .cloned()
            .unwrap_or_default())
    }

    async fn add_award(&self, project: &str, iid: u64, name: &str) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("add_award:{project}:{iid}:{name}"));
        Ok(())
    }

    async fn delete_award(&self, project: &str, iid: u64, award_id: u64) -> Result<()> {
        if self.delete_award_fails {
            return Err(anyhow!("delete failed"));
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("delete_award:{project}:{iid}:{award_id}"));
        Ok(())
    }

    async fn list_notes(&self, project: &str, iid: u64) -> Result<Vec<Note>> {
        let map = self.notes.lock().unwrap();
        Ok(map
            .get(&(project.to_string(), iid))
            .cloned()
            .unwrap_or_default())
    }

    async fn create_note(&self, project: &str, iid: u64, body: &str) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("create_note:{project}:{iid}"));
        // Only status notes are kept, so review-marker skips behave as before.
        if body.contains(STATUS_MARKER_PREFIX) {
            let mut notes = self.notes.lock().unwrap();
            let next_id = notes
                .values()
                .flatten()
                .map(|note| note.id)
                .max()
                .unwrap_or(0)
                + 1;
            notes
                .entry((project.to_string(), iid))
                .or_default()
                .push(Note {
                    id: next_id,
                    body: body.to_string(),
                    author: self.bot_user.clone(),
                });
        }
        Ok(())
    }

    async fn update_note(&self, project: &str, iid: u64, note_id: u64, body: &str) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("update_note:{project}:{iid}:{note_id}"));
        let mut notes = self.notes.lock().unwrap();
        let note = notes
            .get_mut(&(project.to_string(), iid))
            .and_then(|notes| notes.iter_mut().find(|note| note.id == note_id))
            .ok_or_else(|| anyhow!("note {note_id} not found"))?;
        note.body = body.to_string();
        Ok(())
    }

    async fn list_discussions(
        &self,
        project: &str,
        iid: u64,
    ) -> Result<Vec<MergeRequestDiscussion>> {
        let map = self.discussions.lock().unwrap();
        Ok(map
            .get(&(project.to_string(), iid))
            .cloned()
            .unwrap_or_default())
    }

    async fn create_discussion_note(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        _body: &str,
    ) -> Result<()> {
        self.calls.lock().unwrap().push(format!(
            "create_discussion_note:{project}:{iid}:{discussion_id}"
        ));
        Ok(())
    }

    async fn list_discussion_note_awards(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
    ) -> Result<Vec<AwardEmoji>> {
        let calls = self.calls.lock().unwrap();
        let add_prefix =
            format!("add_discussion_note_award:{project}:{iid}:{discussion_id}:{note_id}:");
        let delete_prefix =
            format!("delete_discussion_note_award:{project}:{iid}:{discussion_id}:{note_id}:");
        let added_emoji = calls
            .iter()
            .rev()
            .find_map(|call| call.strip_prefix(&add_prefix).map(ToOwned::to_owned));
        let has_delete = calls.iter().any(|call| call.starts_with(&delete_prefix));
        if let Some(name) = added_emoji.filter(|_| !has_delete) {
            return Ok(vec![AwardEmoji {
                id: note_id + 10_000,
                name,
                user: self.bot_user.clone(),
            }]);
        }
        Ok(Vec::new())
    }

    async fn add_discussion_note_award(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
        name: &str,
    ) -> Result<()> {
        self.calls.lock().unwrap().push(format!(
            "add_discussion_note_award:{project}:{iid}:{discussion_id}:{note_id}:{name}"
        ));
        Ok(())
    }

    async fn delete_discussion_note_award(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
        award_id: u64,
    ) -> Result<()> {
        self.calls.lock().unwrap().push(format!(
            "delete_discussion_note_award:{project}:{iid}:{discussion_id}:{note_id}:{award_id}"
        ));
        Ok(())
    }

    async fn get_user(&self, user_id: u64) -> Result<GitLabUserDetail> {
        self.users
            .lock()
            .unwrap()
            .get(&user_id)
            .cloned()
            .ok_or_else(|| anyhow!("user not found"))
    }
}

pub(super) struct InlineReviewGitLab {
    pub(super) inner: Arc<FakeGitLab>,
    pub(super) diff_versions: Vec<MergeRequestDiffVersion>,
    pub(super) diffs: Vec<MergeRequestDiff>,
    pub(super) list_discussions_error: Option<String>,
    pub(super) create_diff_discussion_error: Option<String>,
    pub(super) create_discussion_error: Option<String>,
    pub(super) create_note_error: Option<String>,
    pub(super) add_award_error: Option<String>,
    pub(super) persist_writes: bool,
    pub(super) list_open_error_project: Option<String>,
    pub(super) stop_on_mr_refresh: Option<Arc<ServiceLifecycle>>,
    pub(super) created_note_bodies: Mutex<Vec<String>>,
    pub(super) created_diff_discussions: Mutex<Vec<MergeRequestDiffDiscussion>>,
    pub(super) created_overview_discussions: Mutex<Vec<String>>,
    pub(super) history_reads: Mutex<Vec<String>>,
}

impl InlineReviewGitLab {
    pub(super) fn new(
        inner: Arc<FakeGitLab>,
        diff_versions: Vec<MergeRequestDiffVersion>,
        diffs: Vec<MergeRequestDiff>,
    ) -> Self {
        Self {
            inner,
            diff_versions,
            diffs,
            list_discussions_error: None,
            create_diff_discussion_error: None,
            create_discussion_error: None,
            create_note_error: None,
            add_award_error: None,
            persist_writes: false,
            list_open_error_project: None,
            stop_on_mr_refresh: None,
            created_note_bodies: Mutex::new(Vec::new()),
            created_diff_discussions: Mutex::new(Vec::new()),
            created_overview_discussions: Mutex::new(Vec::new()),
            history_reads: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn with_list_discussions_error(mut self, message: &str) -> Self {
        self.list_discussions_error = Some(message.to_string());
        self
    }

    pub(super) fn with_create_diff_discussion_error(mut self, message: &str) -> Self {
        self.create_diff_discussion_error = Some(message.to_string());
        self
    }

    /// GitLab lists regular notes as discussions too, marked `individual_note`.
    fn persist_discussion(&self, project: &str, iid: u64, body: &str, individual_note: bool) {
        let mut map = self.inner.discussions.lock().unwrap();
        let entries = map.entry((project.to_string(), iid)).or_default();
        let number = entries.len() as u64 + 1;
        entries.push(MergeRequestDiscussion {
            id: format!("discussion-{number}"),
            individual_note,
            notes: vec![DiscussionNote {
                id: number,
                body: body.to_string(),
                author: self.inner.bot_user.clone(),
                system: false,
                in_reply_to_id: None,
                created_at: None,
            }],
        });
    }

    pub(super) fn created_note_bodies(&self) -> Vec<String> {
        self.created_note_bodies.lock().unwrap().clone()
    }

    pub(super) fn created_diff_discussions(&self) -> Vec<MergeRequestDiffDiscussion> {
        self.created_diff_discussions.lock().unwrap().clone()
    }

    pub(super) fn created_overview_discussions(&self) -> Vec<String> {
        self.created_overview_discussions.lock().unwrap().clone()
    }
}

#[async_trait]
impl GitLabApi for InlineReviewGitLab {
    async fn current_user(&self) -> Result<GitLabUser> {
        self.inner.current_user().await
    }

    async fn list_projects(&self) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_projects().await
    }

    async fn list_group_projects(
        &self,
        group: &str,
    ) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_group_projects(group).await
    }

    async fn list_open_mrs(&self, project: &str) -> Result<Vec<MergeRequest>> {
        if self.list_open_error_project.as_deref() == Some(project) {
            return Err(anyhow!("MR listing failed for {project}"));
        }
        self.inner.list_open_mrs(project).await
    }

    async fn get_latest_open_mr_activity(&self, project: &str) -> Result<Option<MergeRequest>> {
        self.inner.get_latest_open_mr_activity(project).await
    }

    async fn get_mr(&self, project: &str, iid: u64) -> Result<MergeRequest> {
        let mr = self.inner.get_mr(project, iid).await?;
        if let Some(lifecycle) = &self.stop_on_mr_refresh {
            lifecycle.request_fast_stop();
        }
        Ok(mr)
    }

    async fn list_mr_diff_versions(
        &self,
        _project: &str,
        _iid: u64,
    ) -> Result<Vec<MergeRequestDiffVersion>> {
        Ok(self.diff_versions.clone())
    }

    async fn list_mr_diffs(&self, _project: &str, _iid: u64) -> Result<Vec<MergeRequestDiff>> {
        Ok(self.diffs.clone())
    }

    async fn get_project(&self, project: &str) -> Result<crate::gitlab::GitLabProject> {
        self.inner.get_project(project).await
    }

    async fn list_awards(&self, project: &str, iid: u64) -> Result<Vec<AwardEmoji>> {
        self.inner.list_awards(project, iid).await
    }

    async fn add_award(&self, project: &str, iid: u64, name: &str) -> Result<()> {
        if self.add_award_error.as_deref() == Some(name) {
            return Err(anyhow!("award publication failed"));
        }
        self.inner.add_award(project, iid, name).await?;
        if self.persist_writes {
            let mut map = self.inner.awards.lock().unwrap();
            let entries = map.entry((project.to_string(), iid)).or_default();
            let next_id = entries.iter().map(|award| award.id).max().unwrap_or(0) + 1;
            entries.push(AwardEmoji {
                id: next_id,
                name: name.to_string(),
                user: self.inner.bot_user.clone(),
            });
        }
        Ok(())
    }

    async fn update_note(&self, project: &str, iid: u64, note_id: u64, body: &str) -> Result<()> {
        self.inner.update_note(project, iid, note_id, body).await
    }

    async fn delete_award(&self, project: &str, iid: u64, award_id: u64) -> Result<()> {
        self.inner.delete_award(project, iid, award_id).await?;
        if self.persist_writes
            && let Some(entries) = self
                .inner
                .awards
                .lock()
                .unwrap()
                .get_mut(&(project.to_string(), iid))
        {
            entries.retain(|award| award.id != award_id);
        }
        Ok(())
    }

    async fn list_notes(&self, project: &str, iid: u64) -> Result<Vec<Note>> {
        self.history_reads
            .lock()
            .unwrap()
            .push(format!("list_notes:{project}:{iid}"));
        self.inner.list_notes(project, iid).await
    }

    async fn create_note(&self, project: &str, iid: u64, body: &str) -> Result<()> {
        if let Some(error) = &self.create_note_error {
            return Err(anyhow!(error.clone()));
        }
        self.created_note_bodies
            .lock()
            .unwrap()
            .push(body.to_string());
        self.inner.create_note(project, iid, body).await?;
        if self.persist_writes {
            let mut map = self.inner.notes.lock().unwrap();
            let entries = map.entry((project.to_string(), iid)).or_default();
            let next_id = entries.iter().map(|note| note.id).max().unwrap_or(0) + 1;
            entries.push(Note {
                id: next_id,
                body: body.to_string(),
                author: self.inner.bot_user.clone(),
            });
            drop(map);
            self.persist_discussion(project, iid, body, true);
        }
        Ok(())
    }

    async fn create_diff_discussion(
        &self,
        project: &str,
        iid: u64,
        request: &MergeRequestDiffDiscussion,
    ) -> Result<()> {
        if let Some(message) = &self.create_diff_discussion_error {
            return Err(anyhow!(message.clone()));
        }
        self.created_diff_discussions
            .lock()
            .unwrap()
            .push(request.clone());
        self.inner
            .calls
            .lock()
            .unwrap()
            .push(format!("create_diff_discussion:{project}:{iid}"));
        if self.persist_writes {
            self.persist_discussion(project, iid, &request.body, false);
        }
        Ok(())
    }

    async fn create_discussion(&self, project: &str, iid: u64, body: &str) -> Result<()> {
        if let Some(message) = &self.create_discussion_error {
            return Err(anyhow!(message.clone()));
        }
        self.created_overview_discussions
            .lock()
            .unwrap()
            .push(body.to_string());
        if self.persist_writes {
            self.persist_discussion(project, iid, body, false);
        }
        Ok(())
    }

    async fn list_discussions(
        &self,
        project: &str,
        iid: u64,
    ) -> Result<Vec<MergeRequestDiscussion>> {
        self.history_reads
            .lock()
            .unwrap()
            .push(format!("list_discussions:{project}:{iid}"));
        if let Some(message) = &self.list_discussions_error {
            return Err(anyhow!(message.clone()));
        }
        self.inner.list_discussions(project, iid).await
    }

    async fn create_discussion_note(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        body: &str,
    ) -> Result<()> {
        self.inner
            .create_discussion_note(project, iid, discussion_id, body)
            .await
    }

    async fn list_discussion_note_awards(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
    ) -> Result<Vec<AwardEmoji>> {
        self.inner
            .list_discussion_note_awards(project, iid, discussion_id, note_id)
            .await
    }

    async fn add_discussion_note_award(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
        name: &str,
    ) -> Result<()> {
        self.inner
            .add_discussion_note_award(project, iid, discussion_id, note_id, name)
            .await
    }

    async fn delete_discussion_note_award(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
        award_id: u64,
    ) -> Result<()> {
        self.inner
            .delete_discussion_note_award(project, iid, discussion_id, note_id, award_id)
            .await
    }

    async fn get_user(&self, user_id: u64) -> Result<GitLabUserDetail> {
        self.inner.get_user(user_id).await
    }
}

pub(super) struct FakeRunner {
    pub(super) result: Mutex<Option<CodexResult>>,
    pub(super) calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for FakeRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        *self.calls.lock().unwrap() += 1;
        Ok(self
            .result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(CodexResult::Pass {
                summary: "ok".to_string(),
            }))
    }
}

pub(super) struct CapturingReviewRunner {
    pub(super) result: Mutex<Option<CodexResult>>,
    pub(super) review_contexts: Mutex<Vec<ReviewContext>>,
}

#[async_trait]
impl CodexRunner for CapturingReviewRunner {
    async fn run_review(&self, ctx: ReviewContext) -> Result<CodexResult> {
        self.review_contexts.lock().unwrap().push(ctx);
        Ok(self
            .result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(CodexResult::Pass {
                summary: "ok".to_string(),
            }))
    }
}

pub(super) struct CybersecurityFlagRunner {
    pub(super) security_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for CybersecurityFlagRunner {
    async fn run_review(&self, ctx: ReviewContext) -> Result<CodexResult> {
        if ctx.lane.is_security() {
            *self.security_calls.lock().unwrap() += 1;
            Err(SecurityReviewContentFlagged {
                message: "This content was flagged for possible cybersecurity risk.".to_string(),
            }
            .into())
        } else {
            Ok(CodexResult::Pass {
                summary: "ok".to_string(),
            })
        }
    }
}

pub(super) struct FailingRunner {
    pub(super) calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for FailingRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        *self.calls.lock().unwrap() += 1;
        Err(anyhow!("runner failed"))
    }
}

pub(super) struct QuotaBlockRunner {
    pub(super) block: QuotaBlock,
    pub(super) review_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for QuotaBlockRunner {
    async fn quota_block(&self, _now: chrono::DateTime<Utc>) -> Result<Option<QuotaBlock>> {
        Ok(Some(self.block.clone()))
    }

    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        *self.review_calls.lock().unwrap() += 1;
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }
}

pub(super) struct QuotaErrorRunner {
    pub(super) quota: CodexQuotaExhausted,
    pub(super) review_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for QuotaErrorRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        *self.review_calls.lock().unwrap() += 1;
        Err(anyhow::Error::new(self.quota.clone()))
    }
}

pub(super) struct BlockingReviewRunner {
    pub(super) first_started: Arc<tokio::sync::Notify>,
    pub(super) release_first: Arc<tokio::sync::Notify>,
    pub(super) review_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for BlockingReviewRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        let call_index = {
            let mut review_calls = self.review_calls.lock().unwrap();
            *review_calls += 1;
            *review_calls
        };
        if call_index == 1 {
            self.first_started.notify_waiters();
            self.release_first.notified().await;
        }
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }
}

pub(super) struct MentionRunner {
    pub(super) mention_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for MentionRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }

    async fn run_mention_command(
        &self,
        _ctx: MentionCommandContext,
    ) -> Result<MentionCommandResult> {
        *self.mention_calls.lock().unwrap() += 1;
        Ok(MentionCommandResult {
            status: MentionCommandStatus::Committed,
            commit_sha: Some("deadbeef".to_string()),
            reply_message: "Implemented and committed deadbeef".to_string(),
        })
    }
}

pub(super) struct QuotaMentionErrorRunner {
    pub(super) quota: CodexQuotaExhausted,
    pub(super) mention_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for QuotaMentionErrorRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }

    async fn run_mention_command(
        &self,
        _ctx: MentionCommandContext,
    ) -> Result<MentionCommandResult> {
        *self.mention_calls.lock().unwrap() += 1;
        Err(anyhow::Error::new(self.quota.clone()))
    }
}

pub(super) struct BlockingMentionRunner {
    pub(super) first_started: Arc<tokio::sync::Notify>,
    pub(super) release_first: Arc<tokio::sync::Notify>,
    pub(super) mention_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for BlockingMentionRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }

    async fn run_mention_command(
        &self,
        _ctx: MentionCommandContext,
    ) -> Result<MentionCommandResult> {
        let call_index = {
            let mut mention_calls = self.mention_calls.lock().unwrap();
            *mention_calls += 1;
            *mention_calls
        };
        if call_index == 1 {
            self.first_started.notify_waiters();
            self.release_first.notified().await;
        }
        Ok(MentionCommandResult {
            status: MentionCommandStatus::NoChanges,
            commit_sha: None,
            reply_message: "No code changes required.".to_string(),
        })
    }
}

pub(super) struct MentionAndReviewCounterRunner {
    pub(super) mention_calls: Mutex<u32>,
    pub(super) review_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for MentionAndReviewCounterRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        *self.review_calls.lock().unwrap() += 1;
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }

    async fn run_mention_command(
        &self,
        _ctx: MentionCommandContext,
    ) -> Result<MentionCommandResult> {
        *self.mention_calls.lock().unwrap() += 1;
        Ok(MentionCommandResult {
            status: MentionCommandStatus::NoChanges,
            commit_sha: None,
            reply_message: "No code changes required.".to_string(),
        })
    }
}

pub(super) struct RecoveryRunner {
    pub(super) stop_calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for RecoveryRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        Err(anyhow!("run_review should not be called in recovery test"))
    }

    async fn stop_active_reviews(&self) -> Result<()> {
        *self.stop_calls.lock().unwrap() += 1;
        Ok(())
    }
}

pub(super) struct ShutdownTriggerRunner {
    pub(super) lifecycle: Arc<ServiceLifecycle>,
    pub(super) calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for ShutdownTriggerRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        *self.calls.lock().unwrap() += 1;
        self.lifecycle.request_fast_stop();
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }
}

pub(super) struct GracefulDrainTriggerRunner {
    pub(super) lifecycle: Arc<ServiceLifecycle>,
    pub(super) calls: Mutex<u32>,
}

#[async_trait]
impl CodexRunner for GracefulDrainTriggerRunner {
    async fn run_review(&self, _ctx: ReviewContext) -> Result<CodexResult> {
        *self.calls.lock().unwrap() += 1;
        self.lifecycle.request_graceful_drain();
        Ok(CodexResult::Pass {
            summary: "ok".to_string(),
        })
    }
}

pub(super) struct ShutdownOnEyesAwardGitLab {
    pub(super) inner: Arc<FakeGitLab>,
    pub(super) lifecycle: Arc<ServiceLifecycle>,
    pub(super) eyes_emoji: String,
}

#[async_trait]
impl GitLabApi for ShutdownOnEyesAwardGitLab {
    async fn current_user(&self) -> Result<GitLabUser> {
        self.inner.current_user().await
    }

    async fn list_projects(&self) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_projects().await
    }

    async fn list_group_projects(
        &self,
        group: &str,
    ) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_group_projects(group).await
    }

    async fn list_open_mrs(&self, project: &str) -> Result<Vec<MergeRequest>> {
        self.inner.list_open_mrs(project).await
    }

    async fn get_latest_open_mr_activity(&self, project: &str) -> Result<Option<MergeRequest>> {
        self.inner.get_latest_open_mr_activity(project).await
    }

    async fn get_mr(&self, project: &str, iid: u64) -> Result<MergeRequest> {
        self.inner.get_mr(project, iid).await
    }

    async fn get_project(&self, project: &str) -> Result<crate::gitlab::GitLabProject> {
        self.inner.get_project(project).await
    }

    async fn list_awards(&self, project: &str, iid: u64) -> Result<Vec<AwardEmoji>> {
        self.inner.list_awards(project, iid).await
    }

    async fn add_award(&self, project: &str, iid: u64, name: &str) -> Result<()> {
        if name == self.eyes_emoji {
            self.lifecycle.request_fast_stop();
        }
        self.inner.add_award(project, iid, name).await?;
        if name == self.eyes_emoji {
            self.inner
                .awards
                .lock()
                .unwrap()
                .entry((project.to_string(), iid))
                .or_default()
                .push(AwardEmoji {
                    id: iid.saturating_mul(10),
                    name: name.to_string(),
                    user: self.inner.bot_user.clone(),
                });
        }
        Ok(())
    }

    async fn delete_award(&self, project: &str, iid: u64, award_id: u64) -> Result<()> {
        self.inner.delete_award(project, iid, award_id).await
    }

    async fn list_notes(&self, project: &str, iid: u64) -> Result<Vec<Note>> {
        self.inner.list_notes(project, iid).await
    }

    async fn create_note(&self, project: &str, iid: u64, body: &str) -> Result<()> {
        self.inner.create_note(project, iid, body).await
    }
}

pub(super) struct ShutdownOnListOpenGitLab {
    pub(super) inner: Arc<FakeGitLab>,
    pub(super) signal_open: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl GitLabApi for ShutdownOnListOpenGitLab {
    async fn current_user(&self) -> Result<GitLabUser> {
        self.inner.current_user().await
    }

    async fn list_projects(&self) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_projects().await
    }

    async fn list_group_projects(
        &self,
        group: &str,
    ) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_group_projects(group).await
    }

    async fn list_open_mrs(&self, project: &str) -> Result<Vec<MergeRequest>> {
        self.signal_open.notify_waiters();
        self.inner.list_open_mrs(project).await
    }

    async fn get_latest_open_mr_activity(&self, project: &str) -> Result<Option<MergeRequest>> {
        self.inner.get_latest_open_mr_activity(project).await
    }

    async fn get_mr(&self, project: &str, iid: u64) -> Result<MergeRequest> {
        self.inner.get_mr(project, iid).await
    }

    async fn get_project(&self, project: &str) -> Result<crate::gitlab::GitLabProject> {
        self.inner.get_project(project).await
    }

    async fn list_awards(&self, project: &str, iid: u64) -> Result<Vec<AwardEmoji>> {
        self.inner.list_awards(project, iid).await
    }

    async fn add_award(&self, project: &str, iid: u64, name: &str) -> Result<()> {
        self.inner.add_award(project, iid, name).await
    }

    async fn delete_award(&self, project: &str, iid: u64, award_id: u64) -> Result<()> {
        self.inner.delete_award(project, iid, award_id).await
    }

    async fn list_notes(&self, project: &str, iid: u64) -> Result<Vec<Note>> {
        self.inner.list_notes(project, iid).await
    }

    async fn create_note(&self, project: &str, iid: u64, body: &str) -> Result<()> {
        self.inner.create_note(project, iid, body).await
    }
}

pub(super) struct ShutdownOnDeleteAwardGitLab {
    pub(super) inner: Arc<FakeGitLab>,
    pub(super) lifecycle: Arc<ServiceLifecycle>,
}

#[async_trait]
impl GitLabApi for ShutdownOnDeleteAwardGitLab {
    async fn current_user(&self) -> Result<GitLabUser> {
        self.inner.current_user().await
    }

    async fn list_projects(&self) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_projects().await
    }

    async fn list_group_projects(
        &self,
        group: &str,
    ) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_group_projects(group).await
    }

    async fn list_open_mrs(&self, project: &str) -> Result<Vec<MergeRequest>> {
        self.inner.list_open_mrs(project).await
    }

    async fn get_latest_open_mr_activity(&self, project: &str) -> Result<Option<MergeRequest>> {
        self.inner.get_latest_open_mr_activity(project).await
    }

    async fn get_mr(&self, project: &str, iid: u64) -> Result<MergeRequest> {
        self.inner.get_mr(project, iid).await
    }

    async fn get_project(&self, project: &str) -> Result<crate::gitlab::GitLabProject> {
        self.inner.get_project(project).await
    }

    async fn list_awards(&self, project: &str, iid: u64) -> Result<Vec<AwardEmoji>> {
        self.inner.list_awards(project, iid).await
    }

    async fn add_award(&self, project: &str, iid: u64, name: &str) -> Result<()> {
        self.inner.add_award(project, iid, name).await
    }

    async fn delete_award(&self, project: &str, iid: u64, award_id: u64) -> Result<()> {
        self.lifecycle.request_fast_stop();
        self.inner.delete_award(project, iid, award_id).await
    }

    async fn list_notes(&self, project: &str, iid: u64) -> Result<Vec<Note>> {
        self.inner.list_notes(project, iid).await
    }

    async fn create_note(&self, project: &str, iid: u64, body: &str) -> Result<()> {
        self.inner.create_note(project, iid, body).await
    }
}

pub(super) struct RefreshedMentionGitLab {
    pub(super) inner: Arc<FakeGitLab>,
    pub(super) refreshed_mr: MergeRequest,
}

#[async_trait]
impl GitLabApi for RefreshedMentionGitLab {
    async fn current_user(&self) -> Result<GitLabUser> {
        self.inner.current_user().await
    }

    async fn list_projects(&self) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_projects().await
    }

    async fn list_group_projects(
        &self,
        group: &str,
    ) -> Result<Vec<crate::gitlab::GitLabProjectSummary>> {
        self.inner.list_group_projects(group).await
    }

    async fn list_open_mrs(&self, project: &str) -> Result<Vec<MergeRequest>> {
        self.inner.list_open_mrs(project).await
    }

    async fn get_latest_open_mr_activity(&self, project: &str) -> Result<Option<MergeRequest>> {
        self.inner.get_latest_open_mr_activity(project).await
    }

    async fn get_mr(&self, _project: &str, _iid: u64) -> Result<MergeRequest> {
        Ok(self.refreshed_mr.clone())
    }

    async fn get_project(&self, project: &str) -> Result<crate::gitlab::GitLabProject> {
        self.inner.get_project(project).await
    }

    async fn list_awards(&self, project: &str, iid: u64) -> Result<Vec<AwardEmoji>> {
        self.inner.list_awards(project, iid).await
    }

    async fn add_award(&self, project: &str, iid: u64, name: &str) -> Result<()> {
        self.inner.add_award(project, iid, name).await
    }

    async fn delete_award(&self, project: &str, iid: u64, award_id: u64) -> Result<()> {
        self.inner.delete_award(project, iid, award_id).await
    }

    async fn list_notes(&self, project: &str, iid: u64) -> Result<Vec<Note>> {
        self.inner.list_notes(project, iid).await
    }

    async fn create_note(&self, project: &str, iid: u64, body: &str) -> Result<()> {
        self.inner.create_note(project, iid, body).await
    }

    async fn list_discussions(
        &self,
        project: &str,
        iid: u64,
    ) -> Result<Vec<MergeRequestDiscussion>> {
        self.inner.list_discussions(project, iid).await
    }

    async fn create_discussion_note(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        body: &str,
    ) -> Result<()> {
        self.inner
            .create_discussion_note(project, iid, discussion_id, body)
            .await
    }

    async fn list_discussion_note_awards(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
    ) -> Result<Vec<AwardEmoji>> {
        self.inner
            .list_discussion_note_awards(project, iid, discussion_id, note_id)
            .await
    }

    async fn add_discussion_note_award(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
        name: &str,
    ) -> Result<()> {
        self.inner
            .add_discussion_note_award(project, iid, discussion_id, note_id, name)
            .await
    }

    async fn delete_discussion_note_award(
        &self,
        project: &str,
        iid: u64,
        discussion_id: &str,
        note_id: u64,
        award_id: u64,
    ) -> Result<()> {
        self.inner
            .delete_discussion_note_award(project, iid, discussion_id, note_id, award_id)
            .await
    }

    async fn get_user(&self, user_id: u64) -> Result<GitLabUserDetail> {
        self.inner.get_user(user_id).await
    }
}

pub(super) fn test_config() -> Config {
    ConfigBuilder::for_review_tests().build()
}

pub(super) fn fake_gitlab(mrs: Vec<MergeRequest>) -> Arc<FakeGitLab> {
    Arc::new(FakeGitLab {
        bot_user: GitLabUser {
            id: 1,
            username: Some("bot".to_string()),
            name: Some("Bot".to_string()),
        },
        mrs: Mutex::new(mrs),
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
    })
}

pub(super) fn default_created_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2025, 1, 2, 0, 0, 0)
        .single()
        .expect("valid datetime")
}

/// Records a passed general review of `head_sha`, so scans do not review that head again.
pub(super) async fn record_general_pass(
    state: &ReviewStateStore,
    iid: u64,
    head_sha: &str,
) -> Result<()> {
    state
        .review_state
        .begin_review_for_lane("group/repo", iid, head_sha, ReviewLane::General)
        .await?;
    state
        .review_state
        .finish_review_for_lane("group/repo", iid, head_sha, ReviewLane::General, "pass")
        .await
}

/// Puts `merge_request` into the fake and replaces an MR with the same iid.
pub(super) fn put_mr(gitlab: &FakeGitLab, merge_request: MergeRequest) {
    let mut mrs = gitlab.mrs.lock().unwrap();
    mrs.retain(|existing| existing.iid != merge_request.iid);
    mrs.push(merge_request);
}

/// Puts `merge_request` into the fake, runs one explicit review in `lane`, and waits
/// until the queue is empty. The queued job reads the MR from the fake when it starts.
pub(super) async fn review_mr_now(
    service: &ReviewService,
    gitlab: &FakeGitLab,
    lane: ReviewLane,
    merge_request: MergeRequest,
) {
    let iid = merge_request.iid;
    put_mr(gitlab, merge_request);
    service.review_lane_now(lane, "group/repo", iid).await;
}

pub(super) fn default_created_after() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2024, 12, 31, 0, 0, 0)
        .single()
        .expect("valid datetime")
}

pub(super) fn mr(iid: u64, sha: &str) -> MergeRequest {
    mr_with_created_at(iid, sha, default_created_at())
}

pub(super) fn mr_with_created_at(iid: u64, sha: &str, created_at: DateTime<Utc>) -> MergeRequest {
    MergeRequest {
        iid,
        state: Some("opened".to_string()),
        title: None,
        description: None,
        web_url: None,
        draft: false,
        created_at: Some(created_at),
        updated_at: Some(created_at),
        sha: Some(sha.to_string()),
        source_branch: None,
        target_branch: None,
        author: Some(GitLabUser {
            id: 7,
            username: Some("alice".to_string()),
            name: Some("Alice".to_string()),
        }),
        source_project_id: Some(1),
        target_project_id: Some(1),
        diff_refs: None,
    }
}

pub(super) fn review_rate_limit_rule(
    id: &str,
    label: &str,
    spec: ReviewRateLimitRuleSpec<'_>,
) -> ReviewRateLimitRuleUpsert {
    ReviewRateLimitRuleUpsert {
        id: Some(id.to_string()),
        label: label.to_string(),
        scope: spec.scope,
        targets: vec![ReviewRateLimitTarget {
            kind: ReviewRateLimitTargetKind::Repo,
            path: spec.scope_repo.to_string(),
        }],
        bucket_mode: ReviewRateLimitBucketMode::Shared,
        scope_iid: spec.scope_iid,
        applies_to_review: spec.applies_to_review,
        applies_to_security: spec.applies_to_security,
        capacity: spec.capacity,
        window_seconds: spec.window_seconds,
    }
}

pub(super) struct ReviewRateLimitRuleSpec<'a> {
    pub(super) scope: ReviewRateLimitScope,
    pub(super) scope_repo: &'a str,
    pub(super) scope_iid: Option<u64>,
    pub(super) applies_to_review: bool,
    pub(super) applies_to_security: bool,
    pub(super) capacity: u32,
    pub(super) window_seconds: u64,
}
