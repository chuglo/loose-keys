//! Inline oauth_token values in GitHub CLI's hosts file.

use super::git::GIT_CREDENTIALS;
use super::*;

pub const GH_TOKEN: Rule = Rule {
    id: "dev.gh.inline-token",
    title: "Possible GitHub CLI token stored as plain text",
    severity: "medium",
    explanation: "GitHub CLI's sign-in token is stored as plain text in its hosts file instead of the Keychain. Loose Keys didn't check whether it still works or what it can access.",
    reason: Some("Any program that can read this file can copy the token."),
    next_step: Some("Sign in again so GitHub CLI stores the token in the Keychain. Removing the line doesn't revoke the token."),
    advice: Advice {
        steps: &[
            "Sign out, which also removes the stored token: gh auth logout",
            "If the old token may have been copied, revoke 'GitHub CLI' in GitHub Settings > Applications > Authorized OAuth Apps. This signs GitHub CLI out on every computer.",
            "Sign in again with 'gh auth login'. Then run 'gh auth status', which shows whether the token is in the Keychain or in a plain-text file.",
        ],
        link: Some("https://github.com/settings/applications"),
    },
    targets: &[Target::File(".config/gh/hosts.yml")],
    matcher: Matcher::Whole {
        candidate: any,
        test: gh_hits,
    },
    samples: &[
        (b"github.com:\n    oauth_token: synthetic\n", true),
        (b"github.com:\n    oauth_token: ${GH_TOKEN}\n", false),
        (b"example.invalid:\n  oauth_token: #comment-only\n", false),
        // YAML expands no "$", but an unquoted "&" opens an anchor.
        (b"github.com:\n    oauth_token: Synth$tic-0nly\n", true),
        (b"github.com:\n    oauth_token: &synthetic-anchor\n", false),
    ],
    ..GIT_CREDENTIALS
};

fn gh_hits(bytes: &[u8]) -> Hits {
    utf8_lines(bytes, gh_token_lines)
}

fn gh_token_lines(text: &str) -> Vec<Hit> {
    let mut parents: Vec<(usize, &str, bool)> = Vec::new();
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let indent = raw.bytes().take_while(|b| *b == b' ').count();
        while parents.last().is_some_and(|(level, _, _)| *level >= indent) {
            parents.pop();
        }
        let Some((key, value)) = yaml_pair(line) else {
            continue;
        };
        let key = unquote_yaml_key(key.trim());
        let supported_parent = parents.first().is_some_and(|(level, _, _)| *level == 0)
            && parents.iter().all(|(_, _, mapping)| *mapping)
            && (parents.len() == 1 || (parents.len() == 3 && parents[1].1 == "users"));
        if key == "oauth_token" && supported_parent {
            if let Some(token) = scalar_literal_by(value, unexpanded_literal) {
                out.push(Hit::line(i + 1).about(parents[0].1).at(text, token));
            }
        }
        // Retain nonempty scalar parents as barriers to avoid interpreting
        // text inside block scalars as host/user token mappings.
        parents.push((
            indent,
            key,
            value.trim().is_empty() || value.trim().starts_with('#'),
        ));
    }
    out
}

fn yaml_pair(line: &str) -> Option<(&str, &str)> {
    let mut quote = None;
    let mut escaped = false;
    let colon = line.char_indices().find_map(|(i, c)| {
        if quote == Some('"') && escaped {
            escaped = false;
        } else if quote == Some('"') && c == '\\' {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if i == 0 && matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if quote.is_none() && c == ':' {
            let after = &line[i + 1..];
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                return Some(i);
            }
        }
        None
    })?;
    Some((&line[..colon], &line[colon + 1..]))
}

fn unquote_yaml_key(key: &str) -> &str {
    key.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| key.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gh_block_scalar_text_is_not_a_mapping() {
        assert!(gh_token_lines("example.invalid: |\n  oauth_token: not-a-token\n").is_empty());
        assert!(gh_token_lines(
            "example.invalid:\n  users: |\n    account:\n      oauth_token: not-a-token\n"
        )
        .is_empty());
    }

    #[test]
    fn gh_enterprise_host_with_port_is_detected() {
        for yaml in [
            "ghe.example.invalid:8443:\n    oauth_token: synthetic-only-value\n",
            "\"ghe.example.invalid:8443\": # comment\n    oauth_token: synthetic-only-value\n",
        ] {
            let hits = gh_hits(yaml.as_bytes()).unwrap();
            assert_eq!(hits.len(), 1, "{yaml}");
            assert_eq!(
                hits[0].subject.as_deref(),
                Some("ghe.example.invalid:8443"),
                "{yaml}"
            );
        }
    }

    #[test]
    fn gh_apostrophe_in_unquoted_key_and_block_scalar() {
        let user_yaml =
            "github.com:\n  users:\n    o'brien:\n      oauth_token: synthetic-only-value\n";
        let hits = gh_hits(user_yaml.as_bytes()).unwrap();
        assert_eq!(hits.len(), 1, "{user_yaml}");

        let scalar_yaml = "github.com:\n  don't: |\n    oauth_token: not-a-token\n";
        assert!(gh_token_lines(scalar_yaml).is_empty(), "{scalar_yaml}");
    }
}
