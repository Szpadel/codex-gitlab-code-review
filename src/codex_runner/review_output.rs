//! Parsing and rendering of structured JSON Codex review output.

use super::{CodexResult, ReviewComment};
use crate::review_finding::{ReviewCodeLocation, ReviewFinding, ReviewLineRange};
use crate::review_lane::ReviewLane;
use anyhow::{Result, anyhow, bail};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ReviewOutputPayload {
    #[serde(default)]
    findings: Vec<ReviewFindingPayload>,
    #[serde(default)]
    overall_explanation: Option<String>,
    #[serde(default)]
    overall_correctness: Option<String>,
    #[serde(default)]
    overall_confidence_score: Option<f32>,
}

#[derive(Debug, Deserialize)]
struct ReviewFindingPayload {
    title: String,
    body: String,
    #[serde(default)]
    confidence_score: Option<f32>,
    #[serde(default)]
    priority: Option<u8>,
    code_location: ReviewCodeLocationPayload,
}

#[derive(Debug, Deserialize)]
struct ReviewCodeLocationPayload {
    absolute_file_path: String,
    line_range: ReviewLineRangePayload,
}

#[derive(Debug, Deserialize)]
struct ReviewLineRangePayload {
    start: usize,
    end: usize,
}

const SINGLE_REVIEW_HEADER: &str = "Review comment:";
const MULTI_REVIEW_HEADER: &str = "Full review comments:";

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_review_output(text: &str) -> Result<CodexResult> {
    parse_review_output_for_lane(text, ReviewLane::General, None)
}

pub(crate) fn parse_review_output_for_lane(
    text: &str,
    lane: ReviewLane,
    min_confidence_score: Option<f32>,
) -> Result<CodexResult> {
    let trimmed = text.trim();
    let label = if lane.is_security() {
        "security review"
    } else {
        "review"
    };
    if trimmed.is_empty() {
        bail!("{label} output must be a structured JSON object");
    }
    let parsed = serde_json::from_str::<ReviewOutputPayload>(trimmed)
        .map_err(|_| anyhow!("{label} output must be a structured JSON object"))?;
    if !review_output_payload_looks_structured(&parsed) {
        bail!("{label} output must be a structured JSON object");
    }
    parse_structured_review_output(parsed, lane, min_confidence_score)
}

fn parse_structured_review_output(
    parsed: ReviewOutputPayload,
    lane: ReviewLane,
    min_confidence_score: Option<f32>,
) -> Result<CodexResult> {
    let original_findings_count = parsed.findings.len();
    let findings = parsed
        .findings
        .into_iter()
        .map(into_review_finding)
        .collect::<Vec<_>>();
    let overall_explanation = parsed.overall_explanation.and_then(trim_to_option);
    let overall_confidence_score = parsed.overall_confidence_score;
    let overall_correctness = parsed.overall_correctness.as_deref();

    if lane.is_security() {
        build_security_review_result(
            findings,
            original_findings_count,
            overall_correctness,
            overall_explanation,
            overall_confidence_score,
            min_confidence_score,
        )
    } else {
        build_general_review_result(
            findings,
            overall_correctness,
            overall_explanation,
            overall_confidence_score,
        )
    }
}

fn into_review_finding(finding: ReviewFindingPayload) -> ReviewFinding {
    ReviewFinding {
        title: finding.title,
        body: finding.body,
        confidence_score: finding.confidence_score,
        priority: finding.priority,
        code_location: ReviewCodeLocation {
            absolute_file_path: finding.code_location.absolute_file_path,
            line_range: ReviewLineRange {
                start: finding.code_location.line_range.start,
                end: finding.code_location.line_range.end,
            },
        },
    }
}

fn validate_security_findings(findings: &[ReviewFinding]) -> Result<()> {
    if findings
        .iter()
        .any(|finding| finding.confidence_score.is_none())
    {
        bail!("security review findings must include confidence_score");
    }
    if findings.iter().any(|finding| {
        !matches!(
            finding.confidence_score,
            Some(score) if score.is_finite() && (0.0..=1.0).contains(&score)
        )
    }) {
        bail!("security review findings must use confidence_score values between 0.0 and 1.0");
    }
    Ok(())
}

fn build_security_review_result(
    findings: Vec<ReviewFinding>,
    original_findings_count: usize,
    overall_correctness: Option<&str>,
    overall_explanation: Option<String>,
    overall_confidence_score: Option<f32>,
    min_confidence_score: Option<f32>,
) -> Result<CodexResult> {
    validate_security_findings(&findings)?;
    let threshold = validated_security_min_confidence_score(
        min_confidence_score,
        "security review min_confidence_score",
    )?;
    let findings = findings
        .into_iter()
        .filter(|finding| finding.confidence_score.unwrap_or(0.0) >= threshold)
        .collect::<Vec<_>>();
    if findings.is_empty() {
        if overall_correctness.is_none() {
            bail!("security review output must include overall_correctness");
        }
        if overall_correctness == Some("patch is incorrect") && original_findings_count == 0 {
            bail!("security review marked patch incorrect without confirmed findings");
        }
        return Ok(CodexResult::Pass {
            summary: overall_explanation
                .unwrap_or_else(|| "no confirmed security issues found".to_string()),
        });
    }
    Ok(CodexResult::Comment(build_review_comment(
        overall_explanation,
        overall_confidence_score,
        findings,
    )))
}

fn build_general_review_result(
    findings: Vec<ReviewFinding>,
    overall_correctness: Option<&str>,
    overall_explanation: Option<String>,
    overall_confidence_score: Option<f32>,
) -> Result<CodexResult> {
    match overall_correctness {
        Some("patch is correct") => {
            if findings.is_empty() && overall_explanation.is_none() {
                Ok(CodexResult::Pass {
                    summary: "no issues found".to_string(),
                })
            } else {
                Ok(CodexResult::PassWithComment(build_review_comment(
                    overall_explanation,
                    overall_confidence_score,
                    findings,
                )))
            }
        }
        Some("patch is incorrect") => {
            if findings.is_empty() && overall_explanation.is_none() {
                bail!("review marked patch incorrect without findings or explanation");
            }
            Ok(CodexResult::Comment(build_review_comment(
                overall_explanation,
                overall_confidence_score,
                findings,
            )))
        }
        Some(other) => bail!("review output has unknown overall_correctness: {other}"),
        None => bail!("review output must include overall_correctness"),
    }
}

fn build_review_comment(
    overall_explanation: Option<String>,
    overall_confidence_score: Option<f32>,
    findings: Vec<ReviewFinding>,
) -> ReviewComment {
    let body = render_review_comment_body(overall_explanation.as_deref(), &findings);
    ReviewComment {
        summary: summary_from_text(body.as_str()),
        overall_explanation,
        overall_confidence_score,
        findings,
        body,
        omitted_duplicate_count: 0,
    }
}

pub(super) fn validated_security_min_confidence_score(
    min_confidence_score: Option<f32>,
    field_name: &str,
) -> Result<f32> {
    let threshold = min_confidence_score.unwrap_or(0.85);
    if threshold.is_finite() && (0.0..=1.0).contains(&threshold) {
        Ok(threshold)
    } else {
        bail!("{field_name} must be a finite number between 0.0 and 1.0");
    }
}

fn review_output_payload_looks_structured(payload: &ReviewOutputPayload) -> bool {
    !payload.findings.is_empty()
        || payload
            .overall_explanation
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
        || payload.overall_correctness.is_some()
}

fn render_review_comment_body(
    overall_explanation: Option<&str>,
    findings: &[ReviewFinding],
) -> String {
    let mut sections = Vec::new();
    if let Some(overall_explanation) = overall_explanation
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        sections.push(overall_explanation.to_string());
    }
    if !findings.is_empty() {
        sections.push(render_review_findings_block(findings));
    }
    if sections.is_empty() {
        "Reviewer failed to output a response.".to_string()
    } else {
        sections.join("\n\n")
    }
}

fn render_review_findings_block(findings: &[ReviewFinding]) -> String {
    let mut lines = Vec::new();
    lines.push(if findings.len() > 1 {
        MULTI_REVIEW_HEADER.to_string()
    } else {
        SINGLE_REVIEW_HEADER.to_string()
    });
    for finding in findings {
        lines.push(String::new());
        lines.push(format!(
            "- {} — {}:{}-{}",
            finding.title,
            finding.code_location.absolute_file_path,
            finding.code_location.line_range.start,
            finding.code_location.line_range.end
        ));
        if !finding.body.is_empty() {
            for body_line in finding.body.lines() {
                lines.push(format!("  {body_line}"));
            }
        }
    }
    lines.join("\n")
}

fn summary_from_text(text: &str) -> String {
    let mut first_non_empty = None;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        first_non_empty.get_or_insert(line);
        if !is_markdown_heading_line(line) {
            return line.to_string();
        }
    }
    first_non_empty
        .map(|line| line.trim_start_matches('#').trim())
        .filter(|line| !line.is_empty())
        .unwrap_or("Codex review")
        .to_string()
}

fn is_markdown_heading_line(line: &str) -> bool {
    let rest = line.trim_start_matches('#');
    rest.len() < line.len() && rest.starts_with(char::is_whitespace)
}

fn trim_to_option(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}
