//! Publication boundary between untrusted comment text and service-owned markers.

use crate::config::Config;
use crate::flow::review_comments::REVIEW_FINDING_MARKER_PREFIX;
use crate::flow::status_note::STATUS_MARKER_PREFIX;

/// Prevents untrusted text from creating review metadata in published comments.
/// Apply this before adding service-owned marker trailers.
pub(crate) fn sanitize_comment_text(config: &Config, text: &str) -> String {
    let prefixes = [
        config.review.comment_marker_prefix.as_str(),
        config.review.security.comment_marker_prefix.as_str(),
        config.review.security.finding_marker_prefix.as_str(),
        REVIEW_FINDING_MARKER_PREFIX,
        STATUS_MARKER_PREFIX,
    ];
    let mut sanitized = text.to_string();
    for prefix in prefixes {
        // Remove reserved prefixes so unclosed markers cannot consume service trailers.
        sanitized = sanitized.replace(prefix, "\u{200b}");
    }
    sanitized
}

/// Sanitizes review text and also stops GitLab from running its lines as quick actions.
/// Mention replies do not use this, so they can still run quick actions.
pub(crate) fn sanitize_review_text(config: &Config, text: &str) -> String {
    escape_quick_actions(&sanitize_comment_text(config, text))
}

/// Escapes the `/` of each line that starts with `/` and a letter, including in code blocks.
/// Ignores carriage returns because GitLab drops them before it looks for quick actions.
fn escape_quick_actions(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    let mut at_line_start = true;
    let mut chars = text.chars().filter(|ch| *ch != '\r').peekable();
    while let Some(ch) = chars.next() {
        if at_line_start && ch == '/' && chars.peek().is_some_and(char::is_ascii_alphabetic) {
            escaped.push('\\');
        }
        escaped.push(ch);
        at_line_start = ch == '\n';
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_builder::ConfigBuilder;

    #[test]
    fn review_text_escapes_only_commands_at_line_start() {
        let config = ConfigBuilder::for_review_tests().build();
        for (text, expected) in [
            ("/approve", "\\/approve"),
            ("text\n/merge\n", "text\n\\/merge\n"),
            ("text\r\n\r/CLOSE", "text\n\\/CLOSE"),
            ("/\rapprove", "\\/approve"),
            ("see /approve and and/or", "see /approve and and/or"),
            ("// comment\n/* block */\n/", "// comment\n/* block */\n/"),
        ] {
            assert_eq!(sanitize_review_text(&config, text), expected);
        }
    }

    #[test]
    fn mention_reply_text_keeps_quick_actions() {
        let config = ConfigBuilder::for_review_tests().build();
        assert_eq!(
            sanitize_comment_text(&config, "/label ~bug\nDone."),
            "/label ~bug\nDone."
        );
    }
}
