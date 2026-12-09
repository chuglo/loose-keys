//! Package registry and network sign-ins kept in plain files: PyPI, crates.io,
//! RubyGems and ~/.netrc.

use super::*;

pub const PYPI_PASSWORD: Rule = Rule {
    id: "dev.pypi.inline-credentials",
    category: "developer-cloud",
    kind: "review",
    severity: "high",
    title: "PyPI password or token stored in a file",
    explanation: "A password or API token is stored in the Python package upload config. Loose Keys didn't check whether it still works or what it can access.",
    reason: Some("A PyPI token can publish packages under your name, which is why malware that spreads through packages collects this file."),
    next_step: Some("Revoke the token and keep the replacement in the Keychain. Removing the line doesn't revoke it."),
    advice: Advice {
        steps: &[
            "In your PyPI account settings, delete the API token that was stored here.",
            "Create a replacement scoped to one project, and store it in the Keychain: keyring set https://upload.pypi.org/legacy/ __token__",
            "In ~/.pypirc, remove the password line. twine reads the Keychain entry automatically.",
            "In Poetry's auth.toml, remove the token. When you publish to PyPI, supply the replacement as POETRY_PYPI_TOKEN_PYPI from a password manager.",
            "For projects built in CI, use PyPI trusted publishing, which needs no stored token.",
        ],
        link: Some("https://pypi.org/manage/account/token/"),
    },
    // Poetry falls back to this file when it cannot use the Keychain.
    targets: &[
        Target::File(".pypirc"),
        Target::File("Library/Application Support/pypoetry/auth.toml"),
    ],
    matcher: Matcher::Whole {
        candidate: any,
        test: pypi_hits,
    },
    samples: &[
        (b"[pypi]\nusername = __token__\npassword = synthetic-only\n", true),
        (b"[pypi]\nusername = __token__\n", false),
        (b"[pypi]\npassword = ${PYPI_TOKEN}\n", false),
        (b"[private]\npassword = synthetic$only-value\n", true),
        (b"[private]\npassword = !synthetic-only-value\n", true),
        // Poetry's auth.toml names a token by its repository.
        (b"[pypi-token]\nprivate-repository = \"synthetic-only-value\"\n", true),
        (b"[pypi-token]\nprivate-repository = \"!Synth$tic-0nly-value\"\n", true),
        (b"[http-basic.private-repository]\nusername = \"fixture-user-name\"\n", false),
    ],
};

fn pypi_hits(bytes: &[u8]) -> Hits {
    utf8_text(bytes, pypi_passwords)
}

fn pypi_passwords(text: &str) -> Hits {
    // twine reads .pypirc raw, so "$" and "!" are text there.
    let mut hits = ini_hits_by(text, &["password"], |value, _| {
        scalar_literal_by(value, raw_literal)
    });
    // Poetry: under [pypi-token], each name is a repository and each
    // value its token.
    let mut tokens = false;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            tokens = line == "[pypi-token]";
        } else if let Some((repository, value)) = line.split_once('=').filter(|_| tokens) {
            if let Some(value) = scalar_literal_by(value, unexpanded_literal) {
                let repository = repository.trim().trim_matches('"');
                hits.push(Hit::line(i + 1).about(repository).at(text, value));
            }
        }
    }
    capped_hits(hits, 100)
}

/// Lines in an INI, TOML or YAML file that set one of `keys` to a literal,
/// labelled with their section. A line written "name: value" is YAML, where
/// an unquoted "!" or "&" opens a tag or an anchor; in "name = value" it is
/// text.
fn ini_hits(text: &str, keys: &[&str]) -> Vec<Hit> {
    ini_hits_by(text, keys, |value, separator| match separator {
        ':' => scalar_literal_by(value, unexpanded_literal),
        _ => scalar_literal_by(value, raw_literal),
    })
}

/// As `ini_hits`, with `literal` giving the value of a line's literal, if
/// it is one, given the ":" or "=" before it. The hit says where that value
/// is.
fn ini_hits_by(text: &str, keys: &[&str], literal: fn(&str, char) -> Option<&str>) -> Vec<Hit> {
    let mut section = "";
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
        } else if let Some((key, value)) = line.split_once(['=', ':']) {
            let separator = if line[key.len()..].starts_with(':') {
                ':'
            } else {
                '='
            };
            if keys.contains(&key.trim()) {
                if let Some(value) = literal(value, separator) {
                    out.push(Hit::line(i + 1).about(section).at(text, value));
                }
            }
        }
    }
    out
}

pub const CARGO_TOKEN: Rule = Rule {
    id: "dev.cargo.inline-token",
    title: "crates.io token stored in a file",
    explanation: "A registry token is stored in Cargo's credentials file as plain text. Loose Keys didn't check whether it still works or what it can access.",
    reason: Some("A crates.io token can publish crates under your name."),
    next_step: Some("Revoke the token and let Cargo keep the replacement in the Keychain. Removing the line doesn't revoke it."),
    advice: Advice {
        steps: &[
            "Remove the stored token: cargo logout",
            "On crates.io, open Account Settings > API Tokens and revoke the token.",
            "Tell Cargo to use the Keychain: in ~/.cargo/config.toml, under [registry], add global-credential-providers = [\"cargo:macos-keychain\"]",
            "When you next publish, create a token with an expiry date and only the scopes you need, then run 'cargo login'. Cargo stores it in the Keychain.",
        ],
        link: Some("https://crates.io/settings/tokens"),
    },
    targets: &[
        Target::File(".cargo/credentials.toml"),
        Target::File(".cargo/credentials"),
    ],
    matcher: Matcher::Whole {
        candidate: any,
        test: cargo_hits,
    },
    samples: &[
        (b"[registry]\ntoken = \"synthetic-only\"\n", true),
        (b"[registry]\n# token = \"synthetic-only\"\n", false),
        (b"[registry]\ntoken = \"Synth$tic-0nly\"\n", true),
    ],
    ..PYPI_PASSWORD
};

fn cargo_hits(bytes: &[u8]) -> Hits {
    utf8_lines(bytes, cargo_toml_hits)
}

fn cargo_toml_hits(text: &str) -> Vec<Hit> {
    let mut section = String::new();
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            if let Some((head, _)) = rest.split_once(']') {
                section = cargo_key_parts(head).collect::<Vec<_>>().join(".");
            }
            continue;
        }
        let Some((key, value)) = cargo_split_pair(line) else {
            continue;
        };
        let prefix: Vec<&str> = (!section.is_empty())
            .then_some(section.as_str())
            .into_iter()
            .collect();
        cargo_emit_entry(text, i + 1, key, value, prefix, 0, &mut out);
    }
    out
}

fn cargo_emit_entry<'a>(
    text: &'a str,
    line_no: usize,
    key: &'a str,
    value: &'a str,
    mut prefix: Vec<&'a str>,
    depth: usize,
    out: &mut Vec<Hit>,
) {
    let parts: Vec<_> = cargo_key_parts(key).collect();
    if parts.is_empty() {
        return;
    }
    let trimmed = value.trim_start();
    if trimmed.starts_with('{') {
        prefix.extend(parts);
        cargo_inline_table(text, line_no, trimmed, &prefix, depth, out);
    } else if let Some((&leaf, parents)) = parts.split_last() {
        if matches!(leaf, "token" | "secret-key") {
            if let Some(secret) = scalar_literal_by(value, raw_literal) {
                prefix.extend_from_slice(parents);
                let label = prefix.join(".");
                out.push(Hit::line(line_no).about(&label).at(text, secret));
            }
        }
    }
}

fn cargo_inline_table(
    text: &str,
    line_no: usize,
    raw: &str,
    prefix: &[&str],
    depth: usize,
    out: &mut Vec<Hit>,
) {
    if depth >= 4 {
        return;
    }
    let Some(body) = cargo_braced_body(raw) else {
        return;
    };
    for entry in cargo_split_commas(body) {
        let Some((key, value)) = cargo_split_pair(entry.trim()) else {
            continue;
        };
        cargo_emit_entry(text, line_no, key, value, prefix.to_vec(), depth + 1, out);
    }
}

fn cargo_braced_body(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix('{')?;
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 1usize;
    for (i, c) in rest.char_indices() {
        if quote == Some('"') && escaped {
            escaped = false;
        } else if quote == Some('"') && c == '\\' {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if quote.is_none() {
            match c {
                '#' => break,
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&rest[..i]);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn cargo_split_commas(body: &str) -> Vec<&str> {
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut start = 0;
    let mut parts = Vec::new();
    for (i, c) in body.char_indices() {
        if quote == Some('"') && escaped {
            escaped = false;
        } else if quote == Some('"') && c == '\\' {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if quote.is_none() {
            match c {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    parts.push(&body[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    if start <= body.len() {
        parts.push(&body[start..]);
    }
    parts
}

fn cargo_split_pair(s: &str) -> Option<(&str, &str)> {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if quote == Some('"') && escaped {
            escaped = false;
        } else if quote == Some('"') && c == '\\' {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if quote.is_none() && c == '#' {
            return None;
        } else if quote.is_none() && c == '=' {
            return Some((s[..i].trim(), s[i + 1..].trim()));
        }
    }
    None
}

fn cargo_key_parts(key: &str) -> impl Iterator<Item = &str> {
    let mut quote = None;
    key.split(move |c| {
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '"' | '\'') {
            quote = Some(c);
        }
        quote.is_none() && c == '.'
    })
    .map(|part| part.trim().trim_matches(['"', '\'']))
    .filter(|part| !part.is_empty())
}

pub const GEM_KEY: Rule = Rule {
    id: "dev.rubygems.inline-key",
    title: "RubyGems API key stored in a file",
    explanation: "An API key is stored in the RubyGems credentials file as plain text. Loose Keys didn't check whether it still works or what it can access.",
    reason: Some("A RubyGems API key can publish gems under your name."),
    next_step: Some("Revoke the key in your RubyGems account. Removing the line doesn't revoke it."),
    advice: Advice {
        steps: &[
            "Remove the stored key: gem signout",
            "On rubygems.org, open Settings > API keys and delete the key.",
            "If you still publish, create a new key with only the scopes you need and turn on MFA for it.",
        ],
        link: Some("https://rubygems.org/profile/api_keys"),
    },
    targets: &[Target::File(".gem/credentials")],
    matcher: Matcher::Whole {
        candidate: any,
        test: gem_hits,
    },
    samples: &[
        (b"---\n:rubygems_api_key: rubygems_synthetic-only\n", true),
        // A key for another host is kept under its URL.
        (b"---\nhttps://gems.example.invalid: synthetic-only\n", true),
        (b"---\nhttps://gems.example.invalid:\n", false),
        (b"---\n:rubygems_api_key: Synth$tic-0nly\n", true),
        (b"---\n", false),
    ],
    ..PYPI_PASSWORD
};

fn gem_hits(bytes: &[u8]) -> Hits {
    utf8_lines(bytes, |text| {
        text.lines()
            .enumerate()
            .filter_map(|(i, raw)| {
                let line = raw.trim();
                let (key, value, shown) = match line.strip_prefix(':') {
                    // rubygems.org's key, or one named with --key: ":name: value".
                    Some(rest) => {
                        let (key, value) = rest.split_once(':')?;
                        (key, value, key)
                    }
                    // Another host's key, under its URL. Only the host is
                    // shown: a URL can carry a user name and password.
                    None => {
                        let (url, value) = line.split_once(": ")?;
                        let (scheme, rest) = url.split_once("://")?;
                        if !matches!(scheme, "http" | "https") {
                            return None;
                        }
                        (url, value, url_host(rest))
                    }
                };
                scalar_literal_by(value, unexpanded_literal).map(|value| {
                    Hit::line(i + 1)
                        .about(shown)
                        .scoped(text, key)
                        .at(text, value)
                })
            })
            .collect()
    })
}

pub const NETRC_PASSWORD: Rule = Rule {
    id: "dev.netrc.inline-password",
    title: "Password stored in .netrc",
    explanation: "A password or token for a network host is stored in ~/.netrc as plain text. Loose Keys didn't check whether it still works.",
    reason: Some("Tools such as curl, git and package managers read this file, and so can any other program running as you."),
    next_step: Some("Change the password or revoke the token at the host named here, then keep the replacement in the Keychain."),
    advice: Advice {
        steps: &[
            "At the host named here, change the password or revoke the token.",
            "If Git used this entry, switch it to the Keychain: git config --global credential.helper osxkeychain",
            "Remove the machine entry from ~/.netrc, or delete the file if nothing else is in it.",
        ],
        link: None,
    },
    targets: &[Target::File(".netrc")],
    matcher: Matcher::Whole {
        candidate: any,
        test: netrc_hits,
    },
    samples: &[
        (b"machine example.invalid login fixture password synthetic-only\n", true),
        (b"machine example.invalid\n  login fixture\n  password synthetic-only\n", true),
        (b"machine example.invalid login fixture password !Synth$tic-0nly\n", true),
        (b"machine example.invalid login fixture\n", false),
        (b"machine example.invalid login fixture password <password>\n", false),
    ],
    ..PYPI_PASSWORD
};

pub const PGPASS_PASSWORD: Rule = Rule {
    id: "dev.postgres.pgpass",
    severity: "medium",
    title: "Database password stored in .pgpass",
    explanation: "psql reads passwords from ~/.pgpass, where they're stored as plain text. Loose Keys didn't check whether this one is for a local test database or a production one.",
    reason: Some("Any program running as you can read this file and connect to the databases it lists."),
    next_step: Some("For anything but a local test database, change the password and stop storing it in this file."),
    advice: Advice {
        steps: &[
            "Check which database the entry is for. A local development database needs nothing more.",
            "For a shared or production database, change the password on the server.",
            "Remove the entry and let psql prompt, or use a method with no stored password: short-lived tokens (for example cloud IAM database sign-in) or a client certificate.",
        ],
        link: None,
    },
    targets: &[Target::File(".pgpass")],
    matcher: Matcher::Whole {
        candidate: any,
        test: pgpass_hits,
    },
    samples: &[
        (b"db.example.invalid:5432:shop:shop_user:synthetic-only\n", true),
        (b"db.example.invalid:5432:shop:shop_user:Synth$tic-0nly\n", true),
        (b"# host:port:db:user:password\nlocalhost:5432:*:dev:\n", false),
        // A backslash escapes ":" inside a field, as in an IPv6 host.
        (b"\\:\\:1:5432:shop:shop_user:\n", false),
        (b"db.example.invalid:5432:shop:us\\:er:\n", false),
        (b"db.example.invalid:5432:shop:shop_user:synth\\:etic\n", true),
        // An escaped backslash does not escape the ":" after it.
        (b"db.example.invalid:5432:shop:us\\\\:synthetic-only\n", true),
    ],
    ..PYPI_PASSWORD
};

/// host:port:database:user:password, one per line.
fn pgpass_hits(bytes: &[u8]) -> Hits {
    utf8_lines(bytes, |text| {
        text.lines()
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with('#'))
            .filter_map(|(i, l)| {
                let fields = pgpass_fields(l.trim());
                // The file has no references: whatever is in the field is the password.
                (fields.len() >= 5 && !fields[4].is_empty())
                    .then(|| Hit::line(i + 1).about(&fields[0]))
            })
            .collect()
    })
}

/// The first five fields of a .pgpass line, as libpq reads them: split at
/// each ':' that no backslash escapes, with the escapes removed. The password
/// ends at the next ':', and fields after it are not kept.
fn pgpass_fields(line: &str) -> Vec<String> {
    let (mut fields, mut field) = (Vec::new(), String::new());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            // A backslash at the end of the line stands for itself.
            '\\' => field.push(chars.next().unwrap_or('\\')),
            ':' if fields.len() == 4 => break,
            ':' => fields.push(std::mem::take(&mut field)),
            _ => field.push(c),
        }
    }
    fields.push(field);
    fields
}

pub const MYCNF_PASSWORD: Rule = Rule {
    id: "dev.mysql.mycnf",
    title: "Database password stored in .my.cnf",
    explanation: "A MySQL password is stored in ~/.my.cnf as plain text. Loose Keys didn't check whether it's for a local test database or a production one.",
    targets: &[Target::File(".my.cnf")],
    matcher: Matcher::Whole {
        candidate: any,
        test: mycnf_hits,
    },
    samples: &[
        (b"[client]\nuser = shop\npassword = synthetic-only\n", true),
        (b"[client]\nuser = shop\n", false),
        // MySQL expands nothing here: these characters are the password's.
        (b"[client]\npassword = Synth$tic-0nly\n", true),
        (b"[client]\npassword = !Synth3tic-0nly\n", true),
        (b"[client]\npassword = \"synthetic # only\"\n", true),
        (b"[client]\npassword = # asked for when connecting\n", false),
        (b"[client]\npassword = ${MYSQL_PASSWORD}\n", false),
    ],
    advice: Advice {
        steps: &[
            "Check which database the entry is for. A local development database needs nothing more.",
            "For a shared or production database, change the password on the server.",
            "Remove the password line so the client asks for the password when you connect.",
        ],
        link: None,
    },
    ..PGPASS_PASSWORD
};

pub const WAREHOUSE_PASSWORD: Rule = Rule {
    id: "dev.warehouse.inline-password",
    title: "Data warehouse password stored in a client config",
    explanation: "A password or token for a data warehouse is written in this dbt or Snowflake client config as plain text. Loose Keys didn't check whether it still works.",
    next_step: Some("Change the password or revoke the token at the warehouse, and stop storing it in this file."),
    targets: &[
        Target::File(".dbt/profiles.yml"),
        Target::File(".snowsql/config"),
        Target::File(".snowflake/config.toml"),
        Target::File(".snowflake/connections.toml"),
        Target::File("Library/Application Support/snowflake/config.toml"),
    ],
    matcher: Matcher::Whole {
        candidate: any,
        test: warehouse_hits,
    },
    samples: &[
        (b"fixture:\n  outputs:\n    prod:\n      type: redshift\n      password: synthetic-only-value\n", true),
        (b"[connections.fixture]\naccountname = fixture\npassword = synthetic-only-value\n", true),
        // A service-account key written into a dbt profile.
        (concat!("      keyfile_json:\n        type: service_account\n        private_key: \"-----BEGIN ", "PRIVATE KEY-----\\nsynthetic\\n\"\n").as_bytes(), true),
        (b"      password: \"{{ env_var('DBT_PASSWORD') }}\"\n      sslkey: /Users/fixture/certs/client.key\n", false),
        (b"      authenticator: externalbrowser\n      private_key_path: /Users/fixture/keys/rsa_key.p8\n", false),
        // YAML expands no "$", but an unquoted "&" or "!" opens an anchor or a tag.
        (b"      password: Synth$tic-0nly-value\n", true),
        (b"      password: \"!synthetic-only-value\"\n", true),
        (b"      password: &synthetic-only-value\n", false),
        // In INI, as SnowSQL's config is, a leading "!" is text.
        (b"[connections.fixture]\npassword = !synthetic-only-value\n", true),
    ],
    advice: Advice {
        steps: &[
            "Check which warehouse the entry is for, and change the password or revoke the token there.",
            "In dbt, read it from the environment instead: password: \"{{ env_var('DBT_PASSWORD') }}\"",
            "Where the warehouse offers it, use browser sign-in, or key-pair sign-in with a passphrase.",
        ],
        link: None,
    },
    ..PGPASS_PASSWORD
};

/// Exact field names only: these files also have fields such as `sslkey`
/// that hold a path.
fn warehouse_hits(bytes: &[u8]) -> Hits {
    utf8_text(bytes, warehouse_passwords)
}

fn warehouse_passwords(text: &str) -> Hits {
    let hits = ini_hits(
        text,
        &[
            "password",
            "pass",
            "token",
            "private_key_passphrase",
            "client_secret",
            "refresh_token",
            "secret_access_key",
        ],
    );
    // A key written into the file itself, as dbt allows for a service
    // account, either inline or as an indented YAML block scalar.
    let lines: Vec<_> = text.lines().collect();
    let keys = lines.iter().enumerate().filter_map(|(i, raw)| {
        let (name, value) = raw.trim().split_once([':', '='])?;
        let key = name.trim().trim_matches('"');
        if key != "private_key" {
            return None;
        }
        let trimmed = value.trim();
        let inline = trimmed
            .trim_start_matches(['"', '\''])
            .starts_with("-----BEGIN ");
        let block = block_scalar_indicator(trimmed) && {
            let indent = raw
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            lines[i + 1..]
                .iter()
                .find(|l| !l.trim().is_empty())
                .is_some_and(|l| {
                    l.bytes().take_while(|b| *b == b' ' || *b == b'\t').count() > indent
                        && l.trim().starts_with("-----BEGIN ")
                })
        };
        (inline || block).then(|| Hit::line(i + 1))
    });
    capped_hits(hits.into_iter().chain(keys), 100)
}

fn mycnf_hits(bytes: &[u8]) -> Hits {
    utf8_lines(bytes, |text| {
        ini_hits_by(text, &["password"], |value, _| mycnf_literal(value))
    })
}

/// A value in a MySQL option file, which expands nothing: what is there,
/// quoted or up to a comment, is the password, "$" and "!" included. Only a
/// template's "${...}" is passed over.
fn mycnf_literal(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    let value = match raw.chars().next() {
        Some(quote @ ('"' | '\'')) => raw[1..].find(quote).map_or("", |end| &raw[1..=end]),
        _ => raw.split_once('#').map_or(raw, |(value, _)| value).trim(),
    };
    (!value.is_empty() && !value.starts_with("${")).then_some(value)
}

/// One word of a netrc file.
struct NetrcWord<'a> {
    line: usize,
    /// As written, without the quotes around a quoted word.
    text: &'a str,
    /// Only blanks stand before it on its line.
    opens_line: bool,
    /// An empty line stands before it, which is where a macro ends.
    after_empty_line: bool,
    /// Where it ends cannot be told. A quote opened it and none closed it, so
    /// that it runs to the end of the file, or one closed it with no blank
    /// after, as where a second word that opens with a quote ends the first.
    unended: bool,
}

/// The words of a netrc file, each byte passed once. Blanks, tabs and line
/// ends part words, and nothing else does. A word that opens with a quote
/// runs to the next quote, over blanks and lines, and a backslash anywhere
/// takes the byte after it into the word. That is how Python reads the file;
/// where curl reads less into a word, the longer word is the safe one, since
/// a word may be a password.
struct NetrcWords<'a> {
    text: &'a str,
    at: usize,
    line: usize,
}

impl<'a> NetrcWords<'a> {
    /// The next word. Where a directive is expected (`directive`), one that
    /// opens with "#" is a comment to the end of its line and is passed.
    /// Where a value is expected it is the value.
    fn next(&mut self, directive: bool) -> Option<NetrcWord<'a>> {
        let bytes = self.text.as_bytes();
        let mut opens_line = self.at == 0;
        let (mut ends, mut after_empty_line) = (0, false);
        loop {
            match *bytes.get(self.at)? {
                b'\n' => {
                    self.line += 1;
                    ends += 1;
                    opens_line = true;
                    after_empty_line |= ends == 2;
                }
                b'\r' => {}
                b' ' | b'\t' => ends = 0,
                b'#' if directive => {
                    let rest = &bytes[self.at..];
                    self.at += rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
                    ends = 0;
                    continue;
                }
                _ => break,
            }
            self.at += 1;
        }
        let line = self.line;
        let quoted = bytes[self.at] == b'"';
        let start = self.at + usize::from(quoted);
        let mut end = start;
        let mut open = quoted;
        while let Some(b) = bytes.get(end) {
            match b {
                b'"' if quoted => {
                    open = false;
                    break;
                }
                b' ' | b'\t' | b'\n' | b'\r' if !quoted => break,
                b'\\' => end += 1,
                _ => {}
            }
            end += 1;
        }
        // A backslash may be the last byte of the file.
        let end = end.min(bytes.len());
        self.line += bytes[start..end].iter().filter(|b| **b == b'\n').count();
        self.at = end + usize::from(quoted && !open);
        let parted = matches!(
            bytes.get(self.at),
            None | Some(b' ' | b'\t' | b'\n' | b'\r')
        );
        Some(NetrcWord {
            line,
            text: &self.text[start..end],
            opens_line,
            after_empty_line,
            unended: open || !parted,
        })
    }
}

/// Each password in a netrc file, labelled with its host, the word after
/// `machine`. A word of a value is never read as a directive, whatever it
/// says. So a file that leaves the format cannot be read on from there: the
/// word that stands where a directive should may be part of a password, and
/// a directive after it the value of one before. Nothing found in such a
/// file is all it holds, and no host in it is known, so the file is a gap,
/// not a list that stops short. It is one where a word that is no directive
/// stands for one, where a value opens a line, as the next directive does
/// when a value is missing, and where a word's end cannot be told. A macro
/// holds commands and runs to the next empty line: a password in one is
/// still listed, with no host, and no other word of it is questioned.
fn netrc_hits(bytes: &[u8]) -> Hits {
    utf8_text(bytes, netrc_passwords)
}

fn netrc_passwords(text: &str) -> Hits {
    let mut words = NetrcWords {
        text,
        at: 0,
        line: 1,
    };
    let mut in_macro = false;
    let mut machine = "";
    let mut out = Vec::new();
    while let Some(word) = words.next(true) {
        if word.unended {
            return Err("unreadable".into());
        }
        in_macro &= !word.after_empty_line;
        let takes_value = match word.text {
            "machine" | "login" | "account" | "password" => true,
            // In a macro it is a word of a command, and the word after it
            // may be a directive.
            "macdef" => !in_macro,
            _ => false,
        };
        if !takes_value {
            match word.text {
                "default" => machine = if in_macro { "" } else { "default" },
                _ if in_macro => {}
                _ => return Err("unreadable".into()),
            }
            continue;
        }
        // A file that ends here holds nothing more that could be missed.
        let before_value = (words.at, words.line);
        let Some(value) = words.next(false) else {
            break;
        };
        if in_macro && value.after_empty_line {
            // The macro ended before this word. Read it again as a
            // directive, not as the last macro command's argument.
            words.at = before_value.0;
            words.line = before_value.1;
            in_macro = false;
            continue;
        }
        if value.unended || (value.opens_line && !in_macro) {
            return Err("unreadable".into());
        }
        match word.text {
            // No references in this format either; "<password>" is a template.
            "password" => {
                if !value.text.is_empty() && !value.text.starts_with('<') {
                    out.push(Hit::line(word.line).about(machine));
                }
            }
            "machine" => machine = if in_macro { "" } else { value.text },
            "macdef" => {
                in_macro = true;
                machine = "";
            }
            _ => {}
        }
    }
    capped_hits(out, 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commented_out_poetry_token_is_not_a_finding() {
        let commented = "[pypi-token]\n# fixture-repository = \"synthetic-only-value\"\n  #other = 'synthetic-only-value'\n";
        assert!(pypi_hits(commented.as_bytes()).unwrap().is_empty());

        // Comments neither use up the 100 findings nor count as omitted.
        let many = format!(
            "[pypi-token]\n{}live-repository = \"synthetic-only-value\"\n",
            "# fixture = \"synthetic-only-value\"\n".repeat(150)
        );
        let hits = pypi_hits(many.as_bytes()).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            (hits[0].line, hits[0].subject.as_deref()),
            (Some(152), Some("live-repository"))
        );
    }

    #[test]
    fn hits_name_their_section_or_host_and_never_the_value() {
        let hits = ini_hits(
            "[pypi]\npassword = synthetic-one\n[testpypi]\npassword: synthetic-two\n",
            &["password"],
        );
        assert_eq!(hits[0].subject.as_deref(), Some("pypi"));
        assert_eq!(
            (hits[1].line, hits[1].subject.as_deref()),
            (Some(4), Some("testpypi"))
        );

        let hits = netrc_hits(
            b"machine a.example.invalid login x password synthetic-one\nmachine b.example.invalid\nlogin x\npassword synthetic-two\n",
        )
        .unwrap();
        assert_eq!(hits[0].subject.as_deref(), Some("a.example.invalid"));
        assert_eq!(
            (hits[1].line, hits[1].subject.as_deref()),
            (Some(4), Some("b.example.invalid"))
        );
    }

    /// libpq escapes `:` and `\` inside a field with a backslash, as an IPv6
    /// host must be written. An escaped colon does not end a field, so it
    /// cannot move another field into the password's place.
    #[test]
    fn an_escaped_colon_in_pgpass_stays_in_its_field() {
        let file = concat!(
            "\\:\\:1:5432:shop:shop_user:\n",
            "db.example.invalid:5432:shop:us\\:er:\n",
            "\\:\\:1:5432:shop:shop_user:synthetic\\:only-value\n",
        );
        let hits = pgpass_hits(file.as_bytes()).unwrap();
        let found: Vec<_> = hits
            .iter()
            .map(|h| (h.line, h.subject.as_deref()))
            .collect();
        assert_eq!(found, [(Some(3), Some("::1"))]);
    }

    /// RubyGems keeps the key for rubygems.org, and one named with --key,
    /// under a symbol, and the key for another host under that host's URL,
    /// as RubyGems 3.0's `set_api_key` writes it. Only the host is shown: a
    /// URL can carry a user name and password.
    #[test]
    fn a_gem_key_for_another_host_is_found_by_its_host() {
        let file = concat!(
            "---\n",
            ":rubygems_api_key: synthetic-only-value\n",
            "https://gems.example.invalid: synthetic-only-value\n",
            "http://fixture:synthetic-sensitive-fragment@gems.private.invalid:8443/org: synthetic-only-value\n",
            "https://gems.empty.invalid:\n",
            ":fixture_named: synthetic-only-value\n",
        );
        let hits = gem_hits(file.as_bytes()).unwrap();
        let found: Vec<_> = hits
            .iter()
            .map(|h| (h.line, h.subject.as_deref()))
            .collect();
        assert_eq!(
            found,
            [
                (Some(2), Some("rubygems_api_key")),
                (Some(3), Some("gems.example.invalid")),
                (Some(4), Some("gems.private.invalid:8443")),
                (Some(6), Some("fixture_named")),
            ]
        );
        assert!(hits
            .iter()
            .filter_map(|h| h.subject.as_deref())
            .all(|s| !s.contains("synthetic") && !s.contains("fixture:")));
    }

    /// The line and the host of each password found in a netrc file.
    fn netrc(file: &str) -> Vec<(usize, Option<String>)> {
        let hits = netrc_hits(file.as_bytes()).unwrap();
        hits.into_iter()
            .map(|hit| (hit.line.unwrap(), hit.subject))
            .collect()
    }

    fn host(name: &str) -> Option<String> {
        Some(name.to_string())
    }

    #[test]
    fn a_netrc_password_is_one_word_whatever_words_it_holds() {
        let secret = "prefix machine synthetic-sensitive-fragment password suffix";
        for value in [
            // In quotes, as curl and Python read it.
            format!("\"{secret}\""),
            // A quote written with a backslash does not end it.
            "\"pre\\\" machine synthetic-sensitive-fragment password suf\"".to_string(),
            // Blanks written with a backslash, in a word with no quotes.
            secret.replace(' ', "\\ "),
            // Over several lines.
            secret.replace(' ', "\n").replace("prefix", "\"prefix") + "\"",
            // Only a blank, a tab or a line end parts two words.
            secret.replace(' ', "\u{2003}"),
        ] {
            let file = format!("machine fixture.invalid login fixture password {value}\n");
            assert_eq!(netrc(&file), [(1, host("fixture.invalid"))], "{file}");
        }
        // What follows a password over two lines keeps its own line and host.
        assert_eq!(
            netrc("machine a.example.invalid password \"synthetic\none\"\nmachine b.example.invalid password synthetic-two\n"),
            [(1, host("a.example.invalid")), (3, host("b.example.invalid"))]
        );
    }

    #[test]
    fn a_netrc_value_is_never_read_as_a_directive() {
        for login in ["password", "machine", "\"machine other.invalid password\""] {
            let file = format!("machine fixture.invalid login {login} password synthetic-only\n");
            assert_eq!(netrc(&file), [(1, host("fixture.invalid"))], "{file}");
        }
        assert_eq!(
            netrc("machine password account machine password synthetic-only\n"),
            [(1, host("password"))]
        );
        // Several entries on a line, and the entry for any other host.
        assert_eq!(
            netrc("machine a.example.invalid password synthetic-one machine b.example.invalid password synthetic-two\ndefault login anonymous password synthetic-three\n"),
            [
                (1, host("a.example.invalid")),
                (1, host("b.example.invalid")),
                (2, host("default"))
            ]
        );
        // A template or nothing, in quotes or not, is no password.
        for value in ["<password>", "\"<password>\"", "\"\"", ""] {
            let file = format!("machine fixture.invalid login fixture password {value}\n");
            assert_eq!(netrc(&file), [], "{file}");
        }
    }

    #[test]
    fn a_netrc_file_that_leaves_the_format_names_no_host_from_what_follows() {
        for file in [
            // A password with blanks and no quotes: its later words stand
            // where directives do. Which of the words after them are values
            // cannot be told, so no host is taken from them and no password
            // either.
            "machine a.example.invalid login fixture password prefix more machine synthetic-sensitive-fragment password suffix\nmachine b.example.invalid login fixture password synthetic-two\n",
            // A word that is no directive may be the rest of a value, or a
            // key some other tool reads, with a value after it or none.
            "machine a.example.invalid port 443 user fixture password synthetic-only\n",
            // A quote that never closes takes in all that follows it, which
            // may be more passwords or the rest of one.
            "machine a.example.invalid password \"prefix\nmachine synthetic-sensitive-fragment password suffix\n",
            "machine a.example.invalid login \"fixture\nmachine synthetic-sensitive-fragment password suffix\n",
            "machine a.example.invalid password synthetic-one\nmachine \"synthetic-sensitive-fragment\npassword suffix\n",
            "machine a.example.invalid password synthetic-one\n\"machine synthetic-sensitive-fragment password suffix\n",
        ] {
            // Nothing is listed, so that nothing is taken to be all there
            // is: the file is a gap.
            assert_eq!(
                netrc_hits(file.as_bytes()).err().map(|e| e.reason),
                Some("unreadable"),
                "{file}"
            );
        }
    }

    #[test]
    fn a_netrc_file_out_of_step_with_the_format_is_a_gap_and_swallows_no_password() {
        for file in [
            // Two passwords that each open with a quote and close none: the
            // first would run to the second's quote, and take its entry in.
            "machine a.example.invalid login fixture password \"synthetic-one\nmachine b.example.invalid login fixture password \"synthetic-two\n",
            // The same, where what is left of the second is a directive.
            "machine a.example.invalid password \"synthetic-one\nmachine b.example.invalid password \"default\n",
            "machine a.example.invalid password \"synthetic\"one\n",
            // A login with no value: `password` is taken for it, on its
            // line or the next, and the password stands where a directive
            // should.
            "machine a.example.invalid login password synthetic-one\n",
            "machine a.example.invalid login\npassword synthetic-one\n",
            "machine a.example.invalid\n  login\n  password synthetic-one\nmachine b.example.invalid login fixture password synthetic-two\n",
            // A password with none: the next entry's first word is taken for
            // it, and its password would be listed under this host.
            "machine a.example.invalid login fixture password\ndefault login fixture password synthetic-two\n",
            "machine a.example.invalid login fixture password\nmachine b.example.invalid login fixture password synthetic-two\n",
            // A backslash at a line's end takes the next line's first word
            // into the password, and the host after it is no directive's.
            "machine a.example.invalid password synthetic-one\\\nmachine b.example.invalid password synthetic-two\n",
            "machine a.example.invalid password synthetic-one\\\nmachine b.example.invalid\n  password synthetic-two\n",
            // A quote left open in a macro runs past its end, to the quote
            // that opens a password, and the password is a word of no entry.
            "macdef init\necho \"synthetic\n\nmachine b.example.invalid login fixture password \"synthetic-two\n",
        ] {
            assert_eq!(
                netrc_hits(file.as_bytes()).err().map(|e| e.reason),
                Some("unreadable"),
                "{file}"
            );
        }
        // What the format allows is still read: a login that is a
        // directive's name, a password over two lines, and a file that ends
        // where a value would stand, which holds nothing more to miss.
        assert_eq!(
            netrc("machine a.example.invalid\n  login password\n  password \"synthetic\none\"\nmachine b.example.invalid login login password synthetic\\ two\n"),
            [(3, host("a.example.invalid")), (5, host("b.example.invalid"))]
        );
        assert_eq!(
            netrc("machine a.example.invalid login fixture password synthetic-one\nmachine b.example.invalid login\n"),
            [(1, host("a.example.invalid"))]
        );
    }

    #[test]
    fn netrc_comments_and_macros_are_not_entries() {
        assert_eq!(
            netrc("# machine synthetic-sensitive-fragment password synthetic-only\nmachine a.example.invalid login fixture # password synthetic-only\n  password synthetic-one\n"),
            [(3, host("a.example.invalid"))]
        );
        // Where a value is expected, a word that opens with "#" is the value.
        assert_eq!(
            netrc("machine a.example.invalid password #synthetic-only\n"),
            [(1, host("a.example.invalid"))]
        );
        // A macro runs to the next empty line and is not in this format: a
        // word in it names no host, here or after it.
        assert_eq!(
            netrc("machine a.example.invalid login fixture password synthetic-one\nmacdef init\ncd machine synthetic-sensitive-fragment\nput password synthetic-two\n\nmachine b.example.invalid password synthetic-three\n"),
            [
                (1, host("a.example.invalid")),
                (4, None),
                (6, host("b.example.invalid"))
            ]
        );
    }

    #[test]
    fn a_netrc_macro_cannot_take_a_value_past_its_empty_line() {
        for word in ["machine", "login", "account", "password"] {
            let file = format!(
                "macdef init\n{word}\n\nmachine fixture.invalid login fixture password synthetic-only\n"
            );
            assert_eq!(netrc(&file), [(4, host("fixture.invalid"))], "{word}");
            let malformed = format!(
                "macdef init\n{word}\n\nunknown fixture\nmachine fixture.invalid password synthetic-only\n"
            );
            assert_eq!(
                netrc_hits(malformed.as_bytes()).err().map(|e| e.reason),
                Some("unreadable")
            );
            let commented = format!(
                "macdef init\n{word}\n\n# fixture comment\nmachine fixture.invalid password synthetic-only\n"
            );
            assert_eq!(netrc(&commented), [(5, host("fixture.invalid"))]);
        }
    }

    #[test]
    fn a_netrc_file_is_read_once_however_it_is_written() {
        let size = 1000 * 1024;
        for file in [
            "\"".repeat(size),
            "\\".repeat(size),
            "password \"".repeat(size / 10),
            "macdef x\n\n".repeat(size / 10),
            "#\n".repeat(size / 2),
        ] {
            let started = std::time::Instant::now();
            let _ = netrc_hits(file.as_bytes());
            let took = started.elapsed();
            assert!(
                took < std::time::Duration::from_secs(10),
                "reading {} bytes took {took:?}",
                file.len()
            );
        }
    }

    #[test]
    fn cargo_dotted_keys_and_inline_tables_are_found() {
        for (toml, expected_subject) in [
            ("registry.token = \"synthetic-only\"\n", "registry"),
            (
                "registries.corp.token = \"synthetic-only\"\n",
                "registries.corp",
            ),
            ("registry = { token = \"synthetic-only\" }\n", "registry"),
            (
                "registries = { corp = { token = \"synthetic-only\" } }\n",
                "registries.corp",
            ),
        ] {
            let hits = cargo_hits(toml.as_bytes()).unwrap();
            assert_eq!(hits.len(), 1, "{toml}");
            assert_eq!(hits[0].subject.as_deref(), Some(expected_subject), "{toml}");
        }
        let ref_toml = "registry = { token = \"${CARGO_TOKEN}\" }\n";
        assert!(cargo_hits(ref_toml.as_bytes()).unwrap().is_empty());
        let commented = "foo # registry.token = \"synthetic-only\"\n";
        assert!(cargo_hits(commented.as_bytes()).unwrap().is_empty());
    }

    #[test]
    fn warehouse_block_scalar_private_key_is_found_and_fingerprinted() {
        let profile = |body: &str| {
            format!(
                "prod:\n  outputs:\n    sf:\n      type: snowflake\n      private_key: |\n        {}\n        {body}\n        {}\n",
                concat!("-----BEGIN ", "PRIVATE KEY-----"),
                concat!("-----END ", "PRIVATE KEY-----"),
            )
        };
        let first = profile("c3ludGhldGljLWZpcnN0");
        let second = profile("c3ludGhldGljLXNlY29uZA");
        assert_eq!(warehouse_hits(first.as_bytes()).unwrap().len(), 1);
        assert_ne!(
            crate::rules::material("dev.warehouse.inline-password", first.as_bytes()),
            crate::rules::material("dev.warehouse.inline-password", second.as_bytes()),
        );
    }

    #[test]
    fn warehouse_quoted_bom_and_commented_block_scalar_private_keys() {
        let begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let end = concat!("-----END ", "PRIVATE KEY-----");
        for (prefix, key_line) in [
            ("", "\"private_key\": |"),
            ("\u{feff}", "private_key: |"),
            ("", "private_key: | # service account"),
        ] {
            let doc = |body: &str| {
                format!(
                    "{prefix}prod:\n  outputs:\n    sf:\n      type: snowflake\n      {key_line}\n        {begin}\n        {body}\n        {end}\n"
                )
            };
            let first = doc("c3ludGhldGljLWZpcnN0");
            let second = doc("c3ludGhldGljLXNlY29uZA");
            assert_eq!(
                warehouse_hits(first.as_bytes()).unwrap().len(),
                1,
                "{key_line}"
            );
            assert_ne!(
                crate::rules::material("dev.warehouse.inline-password", first.as_bytes()),
                crate::rules::material("dev.warehouse.inline-password", second.as_bytes()),
                "{key_line}"
            );
        }
    }
}
