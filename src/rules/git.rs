//! username:password URLs in Git's plaintext credential store.

use super::*;

pub const GIT_CREDENTIALS: Rule = Rule {
    id: "dev.git.inline-credentials",
    category: "developer-cloud",
    kind: "review",
    severity: "high",
    title: "Possible Git password stored as plain text",
    explanation: "Git's plain-text credential file has a URL with a username and password in it. Loose Keys didn't check whether they still work.",
    reason: Some("Any program that can read this file can copy the password."),
    next_step: Some("Revoke the password at the host, and let Git keep the new one in the Keychain. Deleting the line doesn't revoke it."),
    advice: Advice {
        steps: &[
            "Tell Git to use the macOS Keychain: git config --global credential.helper osxkeychain",
            "At the host named here, revoke this token or change this password (GitHub: Settings > Developer settings > Personal access tokens).",
            "Delete the line from ~/.git-credentials, or the whole file if nothing else is in it.",
            "Push or pull once and sign in when asked. Git stores the new credential in the Keychain.",
        ],
        link: None,
    },
    targets: &[
        Target::File(".git-credentials"),
        Target::File(".config/git/credentials"),
    ],
    matcher: Matcher::Whole {
        candidate: any,
        test: git_hits,
    },
    samples: &[
        (b"https://user:synthetic@example.com\n", true),
        (b"https://user:!synthetic$value@example.com\n", true),
        (b"https://user@example.com\n", false),
        (b"https://synthetic-only-value:x-oauth-basic@example.com\n", true),
    ],
};

fn git_hits(bytes: &[u8]) -> Hits {
    utf8_lines(bytes, git_credential_lines)
}

fn git_credential_lines(text: &str) -> Vec<Hit> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let line = raw.trim();
            let (scheme, rest) = line.split_once("://")?;
            if !matches!(scheme, "http" | "https") {
                return None;
            }
            let authority = rest.split(['/', '?', '#']).next()?;
            let (userinfo, host) = authority.rsplit_once('@')?;
            let (user, password) = userinfo.split_once(':')?;
            // In GitHub's "token:x-oauth-basic@host" the token is the user.
            let secret = if password.eq_ignore_ascii_case("x-oauth-basic") {
                user
            } else {
                password
            };
            (!host.is_empty() && verbatim_literal(secret))
                .then(|| Hit::line(i + 1).about(host).at(text, secret))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In GitHub's "token:x-oauth-basic@host" the token is the credential.
    #[test]
    fn a_github_token_in_the_user_name_is_what_the_finding_points_at() {
        let text = "https://synthetic-only-value:x-oauth-basic@git.example.invalid\n";
        let hits = git_credential_lines(text);
        assert_eq!(hits.len(), 1);
        let span = hits[0].span.clone().expect("a span");
        assert!(text.get(span) == Some("synthetic-only-value"));
    }

    #[test]
    fn empty_username_git_credential_is_found() {
        let text = "https://:synthetic-only-value@dev.azure.invalid\n";
        let hits = git_hits(text.as_bytes()).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].subject.as_deref(), Some("dev.azure.invalid"));
        assert_eq!(
            hits[0].span.clone().and_then(|s| text.get(s)),
            Some("synthetic-only-value")
        );

        for line in [
            "https://:@dev.azure.invalid\n",
            "https://:x-oauth-basic@dev.azure.invalid\n",
        ] {
            assert!(git_hits(line.as_bytes()).unwrap().is_empty(), "{line}");
        }
    }
}
