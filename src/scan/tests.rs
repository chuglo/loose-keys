use super::paths::in_home;
use super::recheck::recheck_values;
use super::*;
use crate::fsutil::{list_dir, FOLDER_ENTRIES};
use crate::rules::browser::CHROMIUM;
use std::fs;
use std::sync::{Arc, Mutex};

mod credential_files;
mod encoded_images;

struct Fixture(PathBuf);
impl Fixture {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(std::env::var_os("TMPDIR").expect("set TMPDIR"))
            .join(format!("credential-progress-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn only_the_home_as_given_is_renamed() {
    let (given, home) = (Path::new("/link/home"), Path::new("/real/home"));
    let named = |path: &str| in_home(Path::new(path), Some(given), home);
    assert_eq!(named("/link/home/notes"), Path::new("/real/home/notes"));
    assert_eq!(named("/link/home/"), home);
    // A name that only begins with the same letters is another folder.
    assert_eq!(named("/link/homework"), Path::new("/link/homework"));
    assert_eq!(named("/elsewhere/notes"), Path::new("/elsewhere/notes"));
    assert_eq!(named("notes"), Path::new("notes"));
    // What follows is kept as it is, for `selected_root` to refuse.
    assert_eq!(named("/link/home/../x"), Path::new("/real/home/../x"));
    assert_eq!(in_home(Path::new("/link/home"), None, home), given);
}

#[test]
fn matcher_limits_retain_hits_and_make_rechecks_unknown() {
    for (name, rule, limit) in [
        (".env", "secret.env-assignment", 100),
        ("passwords.txt", "export.password-note", 20),
        (".mcp.json", "dev.mcp.inline-secret", 100),
        (".pypirc", "dev.pypi.inline-credentials", 100),
        (".rclone.conf", "app.rclone.stored-secret", 100),
        (".config/rclone/rclone.conf", "app.rclone.stored-login", 100),
        (".dbt/profiles.yml", "dev.warehouse.inline-password", 100),
        ("profile.ovpn", "app.openvpn.embedded-key", 100),
        ("terraform.tfstate", "dev.terraform.state-secret", 100),
        (".zsh_history", "secret.service-token", 100),
        (".claude/session.jsonl", "secret.agent-record", 50),
        (".git-credentials", "dev.git.inline-credentials", 100),
        (".gitconfig", "dev.url.inline-password", 100),
        (".kube/config", "dev.kube.inline-credentials", 100),
        (".config/gh/hosts.yml", "dev.gh.inline-token", 100),
        (".npmrc", "dev.npm.inline-credentials", 100),
        (".pgpass", "dev.postgres.pgpass", 100),
        (".gem/credentials", "dev.rubygems.inline-key", 100),
        (".bundle/config", "dev.bundler.inline-credentials", 100),
        (".m2/settings.xml", "dev.maven.settings-password", 100),
        (
            ".config/filezilla/sitemanager.xml",
            "app.filezilla.saved-password",
            100,
        ),
        (".aws/credentials", "dev.aws.inline-credentials", 100),
        (".netrc", "dev.netrc.inline-password", 100),
        (".continue/config.yaml", "dev.mcp.inline-secret", 100),
        (
            "Library/Application Support/pypoetry/auth.toml",
            "dev.pypi.inline-credentials",
            100,
        ),
        (".snowsql/config", "dev.warehouse.inline-password", 100),
    ] {
        let f = Fixture::new("matcher-limits");
        let path = f.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        for count in [limit, limit + 1, 201] {
            let body = match name {
                ".mcp.json" => {
                    let servers: serde_json::Map<String, serde_json::Value> = (0..count)
                        .map(|i| {
                            (
                                format!("server{i}"),
                                serde_json::json!({"env": {"API_TOKEN": "synthetic-value"}}),
                            )
                        })
                        .collect();
                    serde_json::json!({"mcpServers": servers}).to_string()
                }
                "terraform.tfstate" => {
                    let outputs: serde_json::Map<String, serde_json::Value> = (0..count)
                        .map(|i| (format!("output{i}"), serde_json::json!({"value": "synthetic-value", "sensitive": true})))
                        .collect();
                    serde_json::json!({"terraform_version": "1.9.0", "outputs": outputs})
                        .to_string()
                }
                _ => (0..count)
                    .map(|i| match name {
                        ".env" => format!("SERVICE_{i}_TOKEN=synthetic-value-{i}\n"),
                        "passwords.txt" => {
                            format!("service {i} password: synthetic-value-{i}\n")
                        }
                        ".pypirc" => format!("[pypi-token]\nrepo{i}=synthetic-value-{i}\n"),
                        ".rclone.conf" => {
                            format!("[remote{i}]\ntype=sftp\npass=synthetic-value-{i}\n")
                        }
                        ".config/rclone/rclone.conf" => format!(
                            "[remote{i}]\ntype=drive\ntoken={{\"refresh_token\":\"synthetic-value-{i}\"}}\n"
                        ),
                        ".dbt/profiles.yml" => format!(
                            "private_key: \"-----BEGIN {}-----\\nsynthetic-{i}\\n\"\n",
                            "PRIVATE KEY"
                        ),
                        "profile.ovpn" => format!(
                            "<key>\n-----BEGIN {}-----\nsynthetic-{i}\n</key>\n",
                            "PRIVATE KEY"
                        ),
                        ".git-credentials" => {
                            format!("https://fixture:synthetic-value-{i}@host{i}.invalid\n")
                        }
                        ".gitconfig" => format!(
                            "[url \"https://fixture:synthetic-value-{i}@host{i}.invalid/\"]\n"
                        ),
                        ".kube/config" => format!("    password: synthetic-value-{i}\n"),
                        ".config/gh/hosts.yml" => {
                            format!("host{i}.invalid:\n    oauth_token: synthetic-value-{i}\n")
                        }
                        ".npmrc" => format!("//host{i}.invalid/:_authToken=synthetic-value-{i}\n"),
                        ".pgpass" => format!("host{i}.invalid:5432:db:user:synthetic-value-{i}\n"),
                        ".gem/credentials" => format!(":key{i}: synthetic-value-{i}\n"),
                        ".bundle/config" => {
                            format!("BUNDLE_HOST{i}__INVALID: \"fixture:synthetic-value-{i}\"\n")
                        }
                        ".m2/settings.xml" => format!(
                            "<server><id>s{i}</id><password>synthetic-value-{i}</password></server>\n"
                        ),
                        ".config/filezilla/sitemanager.xml" => format!(
                            "<Server><Host>h{i}.invalid</Host><Pass>synthetic-value-{i}</Pass></Server>\n"
                        ),
                        ".aws/credentials" => {
                            format!("[p{i}]\naws_secret_access_key=synthetic-value-{i}\n")
                        }
                        ".netrc" => format!(
                            "machine host{i}.invalid login fixture password synthetic-value-{i}\n"
                        ),
                        ".continue/config.yaml" => format!("apiKey: synthetic-value-{i}\n"),
                        "Library/Application Support/pypoetry/auth.toml" => {
                            format!("[repo{i}]\npassword = synthetic-value-{i}\n")
                        }
                        ".snowsql/config" => {
                            format!("[connections.c{i}]\npassword = synthetic-value-{i}\n")
                        }
                        _ => format!("{}abcdeABCDE{i:026}\n", "ghp_"),
                    })
                    .collect(),
            };
            fs::write(&path, body).unwrap();
            let scan = Scan::run(&f.0, std::slice::from_ref(&f.0));
            let hits: Vec<_> = scan
                .findings
                .iter()
                .filter(|hit| hit.rule == rule)
                .collect();
            assert_eq!(hits.len(), count.min(limit), "{name}: {count}");
            let limited = count > limit;
            let gaps: Vec<_> = scan
                .not_checked
                .iter()
                .filter(|gap| gap.reason == "scan-limit")
                .collect();
            assert_eq!(gaps.len(), usize::from(limited), "{name}: {count}");
            if limited {
                assert_eq!(gaps[0].path, format!("~/{name}"));
            }
            // Streamed rechecks can inspect more than the 50 reported
            // values, but must be unknown once their own matcher truncates.
            let recheck_limited = count
                > if name == ".claude/session.jsonl" {
                    100
                } else {
                    limit
                };
            assert_eq!(
                recheck(rule, &path, &f.0, None).is_none(),
                recheck_limited,
                "{name}: {count}"
            );
        }
    }
}

/// An AWS access key ID does nothing without its secret access key, so its
/// token finding says so, under the same rule, kind and severity: in a
/// file's words for a file, and in a record's words for an agent's record.
#[test]
fn aws_key_ids_have_their_own_wording() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("aws-key-id-wording");
    let github = ["gh", "p_", "0123456789abcdefghijABCDEFGHIJ012345"].concat();
    let (key, temporary) = (
        ["AKIA", "QRSTUVWXYZ234567"].concat(),
        ["ASIA", "QRSTUVWXYZ234567"].concat(),
    );
    let env = f.0.join(".env");
    fs::write(&env, format!("A={github}\nB={key}\n")).unwrap();
    fs::set_permissions(&env, fs::Permissions::from_mode(0o600)).unwrap();
    let records = f.0.join(".claude/projects/fixture");
    fs::create_dir_all(&records).unwrap();
    let record = records.join("session.jsonl");
    fs::write(&record, format!("{{\"output\":\"{temporary}\"}}\n")).unwrap();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
    let scan = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let found = |rule: &str, token: &str| {
        scan.findings
            .iter()
            .find(|hit| hit.rule == rule && hit.token_type == Some(token))
            .unwrap_or_else(|| panic!("no {token} finding for {rule}"))
    };
    let other = found("secret.service-token", "GitHub personal access token");
    let (file, record) = (
        crate::rules::wordings().nth(1).unwrap(),
        crate::rules::wordings().nth(2).unwrap(),
    );
    assert!(file.explanation.starts_with("This file has"));
    assert!(record.explanation.contains("session record"));
    for (id, wording) in [
        (found("secret.service-token", "AWS access key"), file),
        (
            found("secret.agent-record", "AWS temporary access key"),
            record,
        ),
    ] {
        assert_eq!(id.explanation, wording.explanation);
        assert_eq!(id.reason.as_deref(), wording.reason);
        assert_eq!(id.next_step, wording.next_step);
        assert_eq!(id.steps, wording.advice.steps);
        assert_eq!(id.link, wording.advice.link);
        let rule = RULES.iter().find(|r| r.id == id.rule).unwrap();
        assert_eq!(
            (id.kind, id.severity, id.title),
            (rule.kind, rule.severity, rule.title)
        );
        assert_eq!((id.kind, id.severity), (other.kind, other.severity));
    }
    assert_eq!(other.steps, crate::rules::token_steps());
    assert_ne!(other.explanation, file.explanation);
}

/// Keys with a session token expire on their own, and IAM can't deactivate
/// them: their finding says so, under the same rule, kind and severity.
#[test]
fn temporary_aws_keys_are_reported_as_temporary() {
    let f = Fixture::new("temporary-aws-keys");
    fs::create_dir(f.0.join(".aws")).unwrap();
    let path = f.0.join(".aws/credentials");
    fs::write(
        &path,
        "[static]\naws_secret_access_key=synthetic-value\n[sts]\naws_secret_access_key=synthetic-value\naws_session_token=synthetic-value\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let scan = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let found: Vec<_> = scan
        .findings
        .iter()
        .filter(|hit| hit.rule == "dev.aws.inline-credentials")
        .collect();
    assert_eq!(found.len(), 2);
    let (fixed, temporary) = (found[0], found[1]);
    assert_eq!(fixed.subject.as_deref(), Some("profile static"));
    assert_eq!(temporary.subject.as_deref(), Some("profile sts"));
    let rule = RULES.iter().find(|r| r.id == fixed.rule).unwrap();
    assert_eq!(fixed.explanation, rule.explanation);
    assert_eq!(fixed.next_step, rule.next_step);
    let wording = crate::rules::wordings().next().unwrap();
    assert_eq!(temporary.explanation, wording.explanation);
    assert_eq!(temporary.reason.as_deref(), wording.reason);
    assert_eq!(temporary.next_step, wording.next_step);
    assert_eq!(temporary.steps, wording.advice.steps);
    assert_eq!(temporary.link, wording.advice.link);
    assert_eq!(
        (temporary.kind, temporary.severity, temporary.title),
        (fixed.kind, fixed.severity, fixed.title)
    );
}

#[test]
fn streamed_match_limits_report_one_gap_across_pieces() {
    let f = Fixture::new("streamed-match-limits");
    fs::create_dir(f.0.join(".claude")).unwrap();
    // Keep tokens beyond the discovery head: otherwise the separate
    // whole-file token rule also reports this >1 MiB file as too large.
    let mut body = "ordinary record\n".repeat(300);
    for start in [0, 200] {
        for i in start..start + 200 {
            body.push_str(&format!("{}abcdeABCDE{i:026}\n", "ghp_"));
        }
        body.push_str(&"ordinary record\n".repeat(80_000));
    }
    fs::write(f.0.join(".claude/session.jsonl"), body).unwrap();
    let scan = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(
        scan.findings
            .iter()
            .filter(|f| f.rule == "secret.agent-record")
            .count(),
        50
    );
    assert_eq!(scan.not_checked.len(), 1);
    assert_eq!(scan.not_checked[0].path, "~/.claude/session.jsonl");
    assert_eq!(scan.not_checked[0].reason, "scan-limit");
}

#[test]
fn terraform_nested_limits_report_unexamined_values() {
    let f = Fixture::new("terraform-nested-limits");
    let path = f.0.join("terraform.tfstate");
    for instances_limit in [false, true] {
        for over in [false, true] {
            let count = if instances_limit { 1000 } else { 100 } + usize::from(over);
            let instances = if instances_limit {
                let mut instances = vec![serde_json::json!({}); count];
                instances[count - 1] =
                    serde_json::json!({"attributes": {"password": "synthetic-value"}});
                instances
            } else {
                let names: Vec<_> = (0..count)
                    .map(|i| serde_json::json!([{"value": format!("field{i}")}]))
                    .collect();
                let attributes =
                    serde_json::json!({format!("field{}", count - 1): "synthetic-value"});
                vec![serde_json::json!({"sensitive_attributes": names, "attributes": attributes})]
            };
            let body = serde_json::json!({"terraform_version": "1.9.0", "resources": [{
                "type": "fixture", "name": "last", "instances": instances
            }]})
            .to_string();
            fs::write(&path, body).unwrap();
            let scan = Scan::run(&f.0, std::slice::from_ref(&f.0));
            assert_eq!(scan.findings.len(), usize::from(!over));
            assert_eq!(scan.not_checked.len(), usize::from(over));
            if over {
                assert_eq!(scan.not_checked[0].reason, "scan-limit");
                assert_eq!(scan.not_checked[0].path, "~/terraform.tfstate");
            }
            assert_eq!(
                recheck("dev.terraform.state-secret", &path, &f.0, None).is_none(),
                over
            );
        }
    }
}

#[test]
fn completed_overlap_does_not_repeat_header_reads() {
    let f = Fixture::new("overlap");
    let nested = f.0.join("nested");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("a.csv"), "url,username,password\n").unwrap();
    fs::write(nested.join("b"), "ordinary synthetic data").unwrap();
    let s = Scan::run(&f.0, &[f.0.clone(), nested]);
    assert_eq!(s.counts.header_attempts, 2);
    assert_eq!(s.counts.entries, 3);
    assert_eq!(s.findings.len(), 1);
    assert!(s.not_checked.is_empty());
    assert!(s.traversal.completed.contains_key(&f.0));
}

#[test]
fn interrupted_visit_with_existing_gap_is_not_cached_as_complete() {
    let f = Fixture::new("interrupted-visit-full-gaps");
    let sub = f.0.join("sub");
    files(&sub, 9);
    fs::write(
        sub.join("z_key.pem"),
        concat!("-----BEGIN RSA ", "PRIVATE KEY-----\nsynthetic\n"),
    )
    .unwrap();
    let mut s = Scan::new(&f.0, None, Some(Arc::new(AtomicBool::new(false))), None, 3);
    for n in 0..MAX_GAPS {
        s.list_gap(&f.0.join(format!("gap-{n}")), "unreadable");
    }
    assert_eq!(s.not_checked.len(), MAX_GAPS);
    s.discover(&f.0, vec![(f.0.clone(), 0)]);
    assert!(!s.traversal.completed.contains_key(&sub));
    s.traversal.remaining = 100;
    s.discover(&sub, vec![(sub.clone(), 0)]);
    assert_eq!(paths(&s), ["~/sub/z_key.pem"]);
}

fn files(dir: &Path, count: usize) {
    fs::create_dir_all(dir).unwrap();
    for i in 0..count {
        fs::write(dir.join(format!("file-{i:02}")), "ordinary synthetic data").unwrap();
    }
}

fn paths(s: &Scan) -> Vec<&str> {
    s.findings.iter().map(|f| f.path.as_str()).collect()
}

#[test]
fn a_large_early_folder_does_not_starve_later_ones() {
    let f = Fixture::new("fair");
    // Sorted first and far larger than the budget.
    let mut deep = f.0.join("aaa");
    for level in 0..6 {
        files(&deep, 10);
        deep.push(format!("d{level}"));
    }
    files(&f.0.join("zzz"), 0);
    fs::write(f.0.join("zzz/export.csv"), "url,username,password\n").unwrap();
    let s = Scan::run_budgeted(&f.0, std::slice::from_ref(&f.0), &[], None, None, None, 30);
    assert_eq!(paths(&s), ["~/zzz/export.csv"]);
    // What was left is reported under the large folder only: the folder
    // whose listing was cut short, and one gap for anything still queued.
    assert!(!s.not_checked.is_empty() && s.not_checked.len() <= 2);
    assert!(s
        .not_checked
        .iter()
        .all(|g| g.reason == "scan-limit" && g.path.starts_with("~/aaa")));

    // Selecting the limited folder spends a new budget on what is left.
    let again = Scan::run_budgeted(
        &f.0,
        &[f.0.clone(), f.0.join("aaa")],
        &[],
        None,
        None,
        None,
        30,
    );
    assert!(again.counts.entries > s.counts.entries);
}

#[test]
fn library_and_media_folders_are_reached_after_everything_else() {
    let f = Fixture::new("last");
    files(&f.0.join("Library/App"), 50);
    files(&f.0.join("Pictures"), 50);
    files(&f.0.join("work/a/b/c"), 0);
    fs::write(f.0.join("work/a/b/c/export.csv"), "url,username,password\n").unwrap();
    let s = Scan::run_budgeted(&f.0, std::slice::from_ref(&f.0), &[], None, None, None, 20);
    assert_eq!(paths(&s), ["~/work/a/b/c/export.csv"]);
    let gaps: Vec<_> = s.not_checked.iter().map(|g| g.path.as_str()).collect();
    assert!(
        gaps.contains(&"~/Library") && gaps.contains(&"~/Pictures"),
        "{gaps:?}"
    );

    // A folder named Library elsewhere, or chosen as a root, is not deferred.
    let s = Scan::run_budgeted(&f.0, &[f.0.join("Library")], &[], None, None, None, 100);
    assert_eq!(s.counts.header_attempts, 50);
}

fn digest(_: &str, _: &[u8], _: bool) -> String {
    "synthetic-digest".into()
}

fn limits(entries: usize) -> Limits {
    Limits {
        entries,
        time: Duration::from_secs(30),
    }
}

#[test]
fn one_credential_has_one_identity_wherever_it_is() {
    let f = Fixture::new("identity");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let other = format!("gh{}_{}", "p", "ZYXWVUTSRQzyxwvutsrq9876543210987654");
    fs::create_dir_all(f.0.join(".claude/projects/p")).unwrap();
    fs::write(
        f.0.join(".env"),
        format!("GITHUB_TOKEN={token}\nDB_PASSWORD=synthetic-only-value\n"),
    )
    .unwrap();
    fs::write(f.0.join("notes.md"), format!("use {token}\n")).unwrap();
    fs::write(
        f.0.join(".claude/projects/p/s.jsonl"),
        format!("{{\"out\":\"{token}\"}}\n{{\"out\":\"{other}\"}}\n"),
    )
    .unwrap();
    // A stand-in for the keyed digest: it only has to be a function of its input.
    let digest = |rule: &str, bytes: &[u8], _: bool| {
        format!("{rule}:{}", String::from_utf8_lossy(bytes).len())
    };
    let exact = move |rule: &str, bytes: &[u8], shared: bool| {
        if rule.is_empty() {
            format!("value:{}", String::from_utf8_lossy(bytes))
        } else {
            digest(rule, bytes, shared)
        }
    };
    let r = Scan::report_controlled(
        &f.0,
        &[],
        &[],
        Arc::new(AtomicBool::new(false)),
        exact,
        |_| {},
    );
    let secret_of = |path: &str, line: usize| {
        r.findings
            .iter()
            .find(|x| x.path == path && x.line == Some(line))
            .unwrap_or_else(|| panic!("no finding at {path}:{line}"))
            .secret
            .clone()
    };
    // The same token in a settings file, a note and an agent record.
    let same = Some(format!("value:{token}"));
    assert_eq!(secret_of("~/.env", 1), same);
    assert_eq!(secret_of("~/notes.md", 1), same);
    assert_eq!(secret_of("~/.claude/projects/p/s.jsonl", 1), same);
    // A different token, and a different variable in the same file.
    assert_eq!(
        secret_of("~/.claude/projects/p/s.jsonl", 2),
        Some(format!("value:{other}"))
    );
    assert_eq!(
        secret_of("~/.env", 2),
        Some("value:synthetic-only-value".into())
    );
    // Nothing of it reaches an export.
    let export = crate::report::to_ascii_json(&r);
    assert!(!export.contains("value:gh") && !export.contains(&token));
}

/// Two tokens of one type on one line were one finding: the second had
/// the first one's rule, path, line and subject, and was passed over.
#[test]
fn two_tokens_of_one_type_on_a_line_are_two_findings_found_once() {
    let f = Fixture::new("same-line");
    let token = |last: char| format!("gh{}_0123456789abcdefghijABCDEFGHIJ01234{last}", "p");
    let (one, two) = (token('A'), token('B'));
    // In a note discovery reads, and in a file a rule names and discovery
    // then passes again.
    put(&f.0, "notes.txt", format!("{one} {two} {one}\n").as_bytes());
    put(&f.0, ".env", format!("{two} {one}\n").as_bytes());
    // A stand-in for the keyed digest: it only has to tell values apart.
    let digest = |rule: &str, bytes: &[u8], _: bool| format!("{rule}:{:?}", bytes.last());
    let scan = |roots: &[PathBuf]| {
        let digest: Fingerprint = Box::new(digest);
        Scan::run_observed(&f.0, roots, None, None, Some(digest))
    };
    let secrets = |s: &Scan, path: &str| -> Vec<(Option<usize>, Option<String>)> {
        let at = s.findings.iter().filter(|x| x.path == path);
        at.filter(|x| x.rule == "secret.service-token")
            .map(|x| (x.line, x.secret.clone()))
            .collect()
    };
    let (a, b) = (Some(":Some(65)".to_string()), Some(":Some(66)".to_string()));
    // The home folder given twice is read once.
    for roots in [vec![f.0.clone()], vec![f.0.clone(), f.0.clone()]] {
        let s = scan(&roots);
        assert_eq!(
            secrets(&s, "~/notes.txt"),
            [(Some(1), a.clone()), (Some(1), b.clone())]
        );
        assert_eq!(
            secrets(&s, "~/.env"),
            [(Some(1), b.clone()), (Some(1), a.clone())]
        );
    }
}

#[test]
fn a_credential_in_a_url_has_the_identity_of_its_value() {
    let f = Fixture::new("url-identity");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    fs::create_dir_all(f.0.join("project/.git")).unwrap();
    fs::write(
        f.0.join("project/.git/config"),
        format!("[remote \"origin\"]\n\turl = https://fixture:{token}@git.example.invalid/p.git\n"),
    )
    .unwrap();
    fs::write(
        f.0.join(".git-credentials"),
        format!("https://fixture:{token}@git.example.invalid\nhttps://fixture:synthetic-only@other.example.invalid\n"),
    )
    .unwrap();
    // A stand-in for the keyed digest that shows which bytes it was given.
    let exact = |rule: &str, bytes: &[u8], _: bool| {
        if rule.is_empty() {
            format!("value:{}", String::from_utf8_lossy(bytes))
        } else {
            "file".to_string()
        }
    };
    let r = Scan::report_controlled(
        &f.0,
        &[],
        &[],
        Arc::new(AtomicBool::new(false)),
        exact,
        |_| {},
    );
    // Named, so a failure here does not print the token.
    let secrets = |rule: &str| {
        r.findings
            .iter()
            .filter(|x| x.rule == rule)
            .map(|x| match x.secret.as_deref() {
                Some(s) if s == format!("value:{token}") => "the token",
                Some("value:synthetic-only") => "the password",
                Some(_) => "something else",
                None => "none",
            })
            .collect::<Vec<_>>()
    };
    // The same token under three rules is one credential.
    assert_eq!(secrets("dev.url.inline-password"), ["the token"]);
    assert_eq!(
        secrets("dev.git.inline-credentials"),
        ["the token", "the password"]
    );
    assert_eq!(secrets("secret.service-token"), ["the token", "the token"]);
}

/// A known file's own rule and the service-token rule found the same token
/// in it, and the window listed it twice: only the token rule's finding had
/// the digest of the value that groups copies of one credential.
#[test]
fn a_token_in_a_known_file_has_one_identity_under_every_rule_that_finds_it() {
    let f = Fixture::new("known-file-identity");
    let run = |n: usize, set: &str| -> String { set.chars().cycle().take(n).collect() };
    let (alnum, hex) = (
        "0123456789abcdefghijABCDEFGHIJklmnopKLMNOP",
        "0123456789abcdef",
    );
    // Each file holds a token of its own, put together here from pieces.
    let files: Vec<(&str, String, String)> = [
        (".npmrc", format!("{}{}", concat!("np", "m_"), run(36, alnum)), "//registry.npmjs.org/:_authToken=@T@\n"),
        (".yarnrc.yml", format!("{}{}", concat!("np", "m_"), run(36, &alnum[1..])), "npmScopes:\n  fixture:\n    npmAuthToken: \"@T@\"\n"),
        (".gem/credentials", format!("{}{}", concat!("ruby", "gems_"), run(48, hex)), "---\n:rubygems_api_key: @T@\n"),
        (".pypirc", format!("{}{}", concat!("pypi-", "AgEIcHlwaS5vcmc"), run(60, alnum)), "[pypi]\nusername = __token__\npassword = @T@\n"),
        ("Library/Application Support/pypoetry/auth.toml", format!("{}{}", concat!("pypi-", "AgEIcHlwaS5vcmc"), run(60, &alnum[2..])), "[pypi-token]\npypi = \"@T@\"\n"),
        (".config/gh/hosts.yml", format!("{}{}", concat!("gh", "o_"), run(36, alnum)), "github.com:\n    user: fixture\n    oauth_token: @T@\n    git_protocol: https\n"),
        (".vault-token", format!("{}{}", concat!("hv", "s."), run(95, alnum)), "@T@\n"),
        (".kube/config", format!("{}{}", concat!("dop", "_v1_"), run(64, hex)), "apiVersion: v1\nkind: Config\nusers:\n- name: fixture\n  user:\n    token: @T@\n"),
        (".cargo/credentials.toml", format!("{}{}", concat!("gh", "p_"), run(36, alnum)), "[registries.fixture]\ntoken = \"@T@\"\n"),
        (".dbt/profiles.yml", format!("{}{}", concat!("da", "pi"), run(32, hex)), "fixture:\n  outputs:\n    prod:\n      type: databricks\n      token: @T@\n"),
        ("Library/Application Support/Claude/claude_desktop_config.json", format!("{}{}", concat!("gh", "p_"), run(36, &alnum[3..])), "{\"mcpServers\":{\"github\":{\"command\":\"npx\",\"env\":{\"GITHUB_PERSONAL_ACCESS_TOKEN\":\"@T@\"}}}}"),
        (".cursor/mcp.json", format!("{}{}", concat!("gh", "p_"), run(36, &alnum[4..])), "{\"mcpServers\":{\"remote\":{\"url\":\"https://mcp.example.invalid\",\"headers\":{\"Authorization\":\"Bearer @T@\"}}}}"),
        (".continue/config.yaml", format!("{}{}", concat!("sk-", "ant-"), run(90, alnum)), "models:\n  - name: fixture\n    apiKey: @T@\n"),
    ]
    .into_iter()
    .map(|(path, token, form)| (path, form.replace("@T@", &token), token))
    .collect();
    for (path, body, _) in &files {
        put(&f.0, path, body.as_bytes());
    }
    // A stand-in for the keyed digest that shows which bytes it was given.
    let exact = |rule: &str, bytes: &[u8], _: bool| {
        if rule.is_empty() {
            format!("value:{}", String::from_utf8_lossy(bytes))
        } else {
            "file".to_string()
        }
    };
    let r = Scan::report_controlled(
        &f.0,
        &[],
        &[],
        Arc::new(AtomicBool::new(false)),
        exact,
        |_| {},
    );
    // Named, so a failure here does not print the token.
    let named = |at: &str, token: &str| -> Vec<(&str, &str)> {
        let mut found: Vec<(&str, &str)> = r
            .findings
            .iter()
            .filter(|x| x.path == at)
            .map(|x| match x.secret.as_deref() {
                Some(s) if s == format!("value:{token}") => (x.rule, "the token"),
                Some(_) => (x.rule, "something else"),
                None => (x.rule, "none"),
            })
            .collect();
        found.sort();
        found.dedup();
        found
    };
    let mut wrong = Vec::new();
    for (path, _, token) in &files {
        let at = format!("~/{path}");
        let found = named(&at, token);
        // Found by the file's own rule and by the token rule, as that value.
        let both = found
            .iter()
            .any(|(rule, _)| *rule == "secret.service-token")
            && found.iter().any(|(rule, _)| !rule.starts_with("secret."));
        if !both || found.iter().any(|(_, value)| *value != "the token") {
            wrong.push((at, found));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
    let export = crate::report::to_ascii_json(&r);
    assert!(files.iter().all(|(_, _, token)| !export.contains(token)));
}

#[test]
fn a_sweep_in_slices_covers_everything_once() {
    let f = Fixture::new("sweep");
    for name in ["a", "b", "c", "d"] {
        files(&f.0.join(name).join("deep/deeper"), 5);
        fs::write(
            f.0.join(name).join("deep/deeper/export.csv"),
            "url,username,password\n",
        )
        .unwrap();
    }
    fs::write(f.0.join(".npmrc"), "_authToken=synthetic-only\n").unwrap();
    let cancel = || Arc::new(AtomicBool::new(false));
    let (mut found, mut slices) = (Vec::new(), 0);
    let mut resume = None;
    loop {
        let first = resume.is_none();
        let (r, pending) = Scan::sweep(&f.0, &[], resume, limits(8), cancel(), digest);
        // Known locations are checked in the first slice only.
        assert_eq!(
            r.findings.iter().any(|x| x.path == "~/.npmrc"),
            first,
            "slice {slices}"
        );
        found.extend(r.findings.into_iter().map(|x| x.path));
        slices += 1;
        if pending.is_empty() {
            break;
        }
        resume = Some(pending);
        assert!(slices < 50);
    }
    assert!(slices > 2, "the budget must force several slices");
    // A folder cut short by the budget is visited again, so a file in it
    // can be reported by two slices.
    found.sort();
    found.dedup();
    assert_eq!(
        found,
        [
            "~/.npmrc",
            "~/a/deep/deeper/export.csv",
            "~/b/deep/deeper/export.csv",
            "~/c/deep/deeper/export.csv",
            "~/d/deep/deeper/export.csv",
        ]
    );
}

/// A listing the budget cuts is listed again from its start in a later
/// slice, which passes on all its subfolders then. Those passed on from
/// the cut listing were walked a second time, with all they hold.
#[test]
fn a_listing_cut_by_the_budget_passes_on_no_subfolder_twice() {
    let f = Fixture::new("sweep-cut");
    for n in 0..6 {
        put(&f.0, &format!("plain-{n}.txt"), b"fixture\n");
    }
    for n in 0..8 {
        put(
            &f.0,
            &format!("D/S{n}/export.csv"),
            b"url,username,password\n",
        );
    }
    let cancel = || Arc::new(AtomicBool::new(false));
    let (mut found, mut slices, mut resume) = (Vec::new(), 0, None);
    loop {
        let (r, pending) = Scan::sweep(&f.0, &[], resume, limits(8), cancel(), digest);
        found.extend(r.findings.into_iter().map(|x| x.path));
        let mut folders: Vec<_> = pending
            .iter()
            .filter_map(|step| match step {
                Step::Folder(dir, _) | Step::Rest { dir, .. } => Some(dir.clone()),
                _ => None,
            })
            .collect();
        let listed = folders.len();
        folders.sort();
        folders.dedup();
        assert_eq!(folders.len(), listed, "slice {slices} left a folder twice");
        slices += 1;
        if pending.is_empty() {
            break;
        }
        resume = Some(pending);
        assert!(slices < 50);
    }
    assert!(slices > 2, "the budget must force several slices");
    // Each subfolder holds one entry, so none is cut: each is read once.
    found.sort();
    let expected: Vec<_> = (0..8).map(|n| format!("~/D/S{n}/export.csv")).collect();
    assert_eq!(found, expected);
}

#[test]
fn resumed_sweeps_agree_with_an_uninterrupted_pass() {
    let f = Fixture::new("resume-parity");
    put(&f.0, ".npmrc", b"_authToken=synthetic-only\n");
    for folder in ["a", "b/deep", "c", "Library/fixture"] {
        put(
            &f.0,
            &format!("{folder}/export.csv"),
            b"url,username,password\n",
        );
    }
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    put(
        &f.0,
        ".claude/projects/fixture/record.jsonl",
        record(&token).as_bytes(),
    );
    let canonical = |findings: Vec<Finding>| -> std::collections::BTreeSet<String> {
        findings
            .into_iter()
            .map(|f| serde_json::to_string(&f).unwrap())
            .collect()
    };
    let (baseline, pending) = Scan::sweep(
        &f.0,
        &[],
        None,
        limits(1000),
        Arc::new(AtomicBool::new(false)),
        digest,
    );
    assert!(pending.is_empty() && baseline.not_checked.is_empty());
    let expected = canonical(baseline.findings);
    assert!(!expected.is_empty());
    for budget in [8, 13, 1000] {
        for interrupt in [false, true] {
            let cancel = Arc::new(AtomicBool::new(false));
            let stop = cancel.clone();
            let first_digest = move |rule: &str, bytes: &[u8], shared: bool| {
                if interrupt {
                    stop.store(true, Ordering::SeqCst);
                }
                digest(rule, bytes, shared)
            };
            let (first, mut pending) =
                Scan::sweep(&f.0, &[], None, limits(budget), cancel, first_digest);
            let mut found = first.findings;
            let mut gaps = first.not_checked;
            let mut passes = 1;
            while !pending.is_empty() {
                assert!(passes < 50, "resume failed to finish: {pending:?}");
                // A Known cursor can stop after a fully checked file,
                // before establishing whether later locations exist.
                if !pending.iter().any(|step| matches!(step, Step::Known(_))) {
                    assert!(gaps.iter().any(|g| g.reason == "scan-limit"));
                }
                let (next, rest) = Scan::sweep(
                    &f.0,
                    &[],
                    Some(pending),
                    limits(budget),
                    Arc::new(AtomicBool::new(false)),
                    digest,
                );
                found.extend(next.findings);
                gaps = next.not_checked;
                pending = rest;
                passes += 1;
            }
            assert_eq!(
                canonical(found),
                expected,
                "budget {budget}, cancel {interrupt}"
            );
            assert!(gaps.is_empty(), "completed pass must not invent gaps");
        }
    }
}

/// A record whose token only a full read finds: it is past the first 4 KiB.
fn record(token: &str) -> String {
    format!(
        "{}{{\"out\":\"{token}\"}}\n",
        "{\"type\":\"filler\"}\n".repeat(400)
    )
}

#[test]
fn a_known_step_cut_short_is_finished_by_a_later_slice() {
    let f = Fixture::new("known-resume");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    // Neither is found by discovery: one needs a full read, and the
    // other is in a folder discovery passes over.
    fs::create_dir_all(f.0.join(".codex/sessions")).unwrap();
    fs::write(f.0.join(".codex/sessions/s.jsonl"), record(&token)).unwrap();
    fs::create_dir_all(f.0.join(".cache/huggingface")).unwrap();
    fs::write(f.0.join(".cache/huggingface/token"), &token).unwrap();
    let places = ["~/.cache/huggingface/token", "~/.codex/sessions/s.jsonl"];
    let pass = |first: Limits, cancelled: bool| {
        let cancel = Arc::new(AtomicBool::new(cancelled));
        let (r, mut pending) = Scan::sweep(&f.0, &[], None, first, cancel, digest);
        let mut found: Vec<_> = r.findings.into_iter().map(|x| x.path).collect();
        let mut slices = 1;
        while !pending.is_empty() {
            let cancel = Arc::new(AtomicBool::new(false));
            let (r, left) = Scan::sweep(&f.0, &[], Some(pending), limits(1000), cancel, digest);
            found.extend(r.findings.into_iter().map(|x| x.path));
            pending = left;
            slices += 1;
            assert!(slices < 50);
        }
        found.sort();
        (found, slices)
    };
    // The slice's time is up before the trees are read, as when a large
    // one comes first.
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let (found, slices) = pass(none, false);
    assert_eq!(found, places, "after {slices} slices");
    // The first slice is cancelled before it reads anything, as when the
    // Mac goes to sleep.
    let (found, slices) = pass(limits(1000), true);
    assert_eq!(found, places, "after {slices} slices");
    assert!(slices > 1);
}

#[test]
fn what_a_record_holds_after_the_slice_s_time_is_up_is_still_reported() {
    // A record that is started is read to its end. Its later tokens must
    // not be dropped on the way, or no slice would ever report them.
    let f = Fixture::new("records-late");
    let first = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let second = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    fs::create_dir_all(f.0.join(".claude/projects/p")).unwrap();
    fs::write(
        f.0.join(".claude/projects/p/s.jsonl"),
        format!("{}{{\"out\":\"{second}\"}}\n", record(&first)),
    )
    .unwrap();
    // The first finding takes longer than the whole slice is given.
    let slow = |_: &str, _: &[u8], _: bool| {
        std::thread::sleep(Duration::from_millis(60));
        "synthetic-digest".to_string()
    };
    let short = Limits {
        entries: 1000,
        time: Duration::from_millis(20),
    };
    let mut types = Vec::new();
    let mut pending = None;
    for slice in 0.. {
        let cancel = Arc::new(AtomicBool::new(false));
        let (r, left) = Scan::sweep(&f.0, &[], pending, short, cancel, slow);
        types.extend(r.findings.into_iter().filter_map(|x| x.token_type));
        if left.is_empty() {
            break;
        }
        pending = Some(left);
        assert!(slice < 50, "the pass did not end");
    }
    types.sort();
    types.dedup();
    assert_eq!(types, ["AWS access key", "Hugging Face token"]);
}

#[test]
fn a_record_with_a_dropped_hit_is_read_again() {
    // The first slice is cancelled while its first finding is recorded,
    // so the second token of the same record is dropped. The record is
    // then not finished, however far it was read.
    let f = Fixture::new("records-dropped");
    let first = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let second = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    fs::create_dir_all(f.0.join(".claude/projects/p")).unwrap();
    fs::write(
        f.0.join(".claude/projects/p/s.jsonl"),
        format!("{}{{\"out\":\"{second}\"}}\n", record(&first)),
    )
    .unwrap();
    let mut types = Vec::new();
    let mut pending = None;
    for slice in 0.. {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = (slice == 0).then(|| cancel.clone());
        let digest = move |_: &str, _: &[u8], _: bool| {
            if let Some(stop) = &stop {
                stop.store(true, Ordering::SeqCst);
            }
            "synthetic-digest".to_string()
        };
        let (r, left) = Scan::sweep(&f.0, &[], pending, limits(1000), cancel, digest);
        types.extend(r.findings.into_iter().filter_map(|x| x.token_type));
        if left.is_empty() {
            break;
        }
        pending = Some(left);
        assert!(slice < 50, "the pass did not end");
    }
    types.sort();
    types.dedup();
    assert_eq!(types, ["AWS access key", "Hugging Face token"]);
}

#[test]
fn a_known_file_with_more_findings_than_a_scan_keeps_does_not_hold_the_pass() {
    let f = Fixture::new("known-full");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    // Composer lists each host, with no limit of its own below a scan's.
    let hosts: serde_json::Map<String, serde_json::Value> = (0..5000)
        .map(|n| {
            (
                format!("h{n}.invalid"),
                format!("synthetic-value-{n}").into(),
            )
        })
        .collect();
    let auth = serde_json::json!({ "github-oauth": hosts });
    put(&f.0, ".composer/auth.json", auth.to_string().as_bytes());
    put(&f.0, ".codex/sessions/s.jsonl", record(&token).as_bytes());
    put(&f.0, "docs/export.csv", b"url,username,password\n");
    let mut found = HashSet::new();
    let mut pending = None;
    for slice in 0.. {
        let cancel = Arc::new(AtomicBool::new(false));
        let (r, left) = Scan::sweep(&f.0, &[], pending, limits(1000), cancel, digest);
        found.extend(r.findings.into_iter().map(|x| x.path));
        if left.is_empty() {
            break;
        }
        pending = Some(left);
        assert!(slice < 50, "the pass did not end");
    }
    for path in [
        "~/.composer/auth.json",
        "~/.codex/sessions/s.jsonl",
        "~/docs/export.csv",
    ] {
        assert!(found.contains(path), "{path} was never reported");
    }
}

/// Every slice of a pass over `home`, the first made by `first`: the
/// findings of each, and what each left.
fn slices(
    home: &Path,
    limits: Limits,
    first: impl FnOnce() -> (Report, Pending),
) -> (Vec<Finding>, Vec<Pending>) {
    let (r, mut pending) = first();
    let mut found = r.findings;
    let mut left = vec![pending.clone()];
    while !pending.is_empty() {
        let cancel = Arc::new(AtomicBool::new(false));
        let (r, rest) = Scan::sweep(home, &[], Some(pending), limits, cancel, digest);
        found.extend(r.findings);
        pending = rest;
        left.push(pending.clone());
        assert!(left.len() < 50, "the pass did not end");
    }
    (found, left)
}

#[test]
fn a_folder_stopped_in_its_last_file_is_finished_by_a_later_slice() {
    // The slice is cancelled while the first token of the folder's last
    // file is recorded, so the second is dropped. Nothing came after the
    // file to show that the folder was not finished.
    let f = Fixture::new("folder-last-file");
    let first = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let second = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    put(
        &f.0,
        "proj/.env",
        format!("A={first}\nB={second}\n").as_bytes(),
    );
    let (found, left) = slices(&f.0, limits(1000), || {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let digest = move |_: &str, _: &[u8], _: bool| {
            stop.store(true, Ordering::SeqCst);
            "synthetic-digest".to_string()
        };
        Scan::sweep(&f.0, &[], None, limits(1000), cancel, digest)
    });
    let mut types: Vec<_> = found.into_iter().filter_map(|x| x.token_type).collect();
    types.sort();
    types.dedup();
    assert_eq!(types, ["AWS access key", "Hugging Face token"], "{left:?}");
}

#[test]
fn a_slice_stopped_in_a_folder_goes_on_after_the_last_entry_it_finished() {
    let f = Fixture::new("folder-rest");
    let one = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let two = format!("hf{}{}", "_", "ABCDEFGHIJabcdefghijABCDEFGHIJabcd");
    let three = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    put(&f.0, "proj/.env", format!("A={one}\n").as_bytes());
    put(
        &f.0,
        "proj/.env.local",
        format!("A={two}\nB={three}\n").as_bytes(),
    );
    put(&f.0, "proj/sub/.env", format!("A={one}\n").as_bytes());
    put(&f.0, "proj/z-export.csv", b"url,username,password\n");
    let count = |found: &[Finding], path: &str| found.iter().filter(|x| x.path == path).count();
    let whole = slices(&f.0, limits(1000), || {
        let cancel = Arc::new(AtomicBool::new(false));
        Scan::sweep(&f.0, &[], None, limits(1000), cancel, digest)
    });
    assert_eq!(whole.1, [vec![]], "one slice reads it all");
    // Cancelled while the first token of the second file is recorded.
    let (found, left) = slices(&f.0, limits(1000), || {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let at = two.clone();
        let digest = move |_: &str, value: &[u8], _: bool| {
            if value == at.as_bytes() {
                stop.store(true, Ordering::SeqCst);
            }
            "synthetic-digest".to_string()
        };
        Scan::sweep(&f.0, &[], None, limits(1000), cancel, digest)
    });
    // The folder is left with the place reached in it: the first file
    // was finished and the second was not.
    let rest = Step::Rest {
        dir: f.0.join("proj"),
        depth: 1,
        after: f.0.join("proj/.env"),
    };
    assert_eq!(left[0], [rest]);
    assert_eq!(left.len(), 2, "{left:?}");
    // So the first file is not read a second time, the second is read
    // again from its start, and what comes after it once.
    for path in ["~/proj/.env", "~/proj/sub/.env", "~/proj/z-export.csv"] {
        assert_eq!(count(&found, path), count(&whole.0, path), "{path}");
        assert!(count(&found, path) > 0, "{path}");
    }
    let mut types: Vec<_> = found.iter().filter_map(|x| x.token_type).collect();
    types.sort();
    types.dedup();
    assert_eq!(types, ["AWS access key", "Hugging Face token"]);
}

#[test]
fn a_folder_with_more_findings_than_a_scan_keeps_does_not_hold_the_pass() {
    // Read from its start by every slice, it would fill each one before
    // its last files were reached.
    let f = Fixture::new("folder-full");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let lines: String = (0..100).map(|n| format!("K{n}={token}\n")).collect();
    for n in 0..60 {
        put(&f.0, &format!("proj/.env.{n:02}"), lines.as_bytes());
    }
    put(&f.0, "proj/z-export.csv", b"url,username,password\n");
    put(&f.0, "proj/sub/export.csv", b"url,username,password\n");
    let (found, left) = slices(&f.0, limits(1000), || {
        let cancel = Arc::new(AtomicBool::new(false));
        Scan::sweep(&f.0, &[], None, limits(1000), cancel, digest)
    });
    // More than one slice keeps, so it took more than one.
    assert!(found.len() > 4096 && left.len() > 1, "{}", found.len());
    let paths: HashSet<_> = found.iter().map(|x| x.path.as_str()).collect();
    for path in [
        "~/proj/.env.00",
        "~/proj/.env.59",
        "~/proj/z-export.csv",
        "~/proj/sub/export.csv",
    ] {
        assert!(paths.contains(path), "{path} was never reported");
    }
}

#[test]
fn a_file_with_more_findings_than_a_scan_keeps_does_not_hold_the_pass() {
    // Alone in a slice it still fills it, so checking it again would end
    // the same way every time. Wherever it is in its folder.
    let lines: String = (0..5000)
        .map(|n| format!("//registry.example.invalid/:_authToken=synthetic-only-{n}\n"))
        .collect();
    for (name, others) in [
        ("file-full-last", &["proj/-export.csv"][..]),
        ("file-full-only", &[]),
        ("file-full-first", &["proj/z-export.csv"]),
        (
            "file-full-middle",
            &["proj/-export.csv", "proj/z-export.csv"],
        ),
    ] {
        let f = Fixture::new(name);
        put(&f.0, "proj/.npmrc", lines.as_bytes());
        put(&f.0, "zzz/export.csv", b"url,username,password\n");
        for other in others {
            put(&f.0, other, b"url,username,password\n");
        }
        let mut found = HashSet::new();
        let mut gaps = HashSet::new();
        let mut pending = None;
        for slice in 0.. {
            let cancel = Arc::new(AtomicBool::new(false));
            let (r, left) = Scan::sweep(&f.0, &[], pending, limits(1000), cancel, digest);
            found.extend(r.findings.into_iter().map(|x| x.path));
            gaps.extend(r.not_checked.into_iter().map(|g| (g.path, g.reason)));
            if left.is_empty() {
                break;
            }
            assert!(slice < 8, "{name}: the pass did not end, left {left:?}");
            pending = Some(left);
        }
        for path in others
            .iter()
            .copied()
            .chain(["proj/.npmrc", "zzz/export.csv"])
        {
            assert!(found.contains(&format!("~/{path}")), "{name}: {path}");
        }
        // What the file holds beyond that is said to be unread.
        assert!(gaps.contains(&("~/proj/.npmrc".to_string(), "scan-limit")));
    }
}

/// Where findings are kept, a report keeps 4,096 rows of what it did not
/// check. Those past them were dropped with nothing to say so.
#[test]
fn a_full_list_of_what_was_not_checked_says_it_is_full() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("gaps-full");
    for n in 0..4100 {
        put(&f.0, &format!("g/u{n:04}"), b"plain");
        let none = fs::Permissions::from_mode(0o000);
        fs::set_permissions(f.0.join(format!("g/u{n:04}")), none).unwrap();
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let r = Scan::report_controlled(&f.0, &[], &[], cancel, digest, |_| {});
    assert_eq!(r.not_checked.len(), 4096);
    let last = r.not_checked.last().map(|g| (g.path.as_str(), g.reason));
    assert_eq!(last, Some(("~/", "scan-limit")));
    // A scan that keeps no findings lists every one.
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(s.not_checked.len(), 4100);
}

/// A folder selected inside the home is reached from both roots. What could
/// not be checked there is listed once, as what was found there is.
/// A selected folder inside a skipped one is left out with it, and the
/// report does not name it among the places scanned.
#[test]
fn a_selected_folder_in_a_skipped_one_is_not_listed_as_scanned() {
    let f = Fixture::new("selected-in-skipped");
    put(&f.0, "skip/sel/export.csv", b"url,username,password\n");
    let r = Scan::report_excluding(&f.0, &[f.0.join("skip/sel")], &[f.0.join("skip")]);
    assert!(r.findings.is_empty());
    assert_eq!(r.coverage.roots, ["~/"]);
    assert_eq!(r.coverage.excluded_by_user, ["~/skip"]);
}

#[test]
fn a_place_reached_from_two_roots_is_listed_once_as_not_checked() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("gaps-two-roots");
    put(&f.0, "Documents/sub/a.csv", b"url,username,password\n");
    put(&f.0, "Documents/locked.csv", b"plain");
    let none = fs::Permissions::from_mode(0o000);
    fs::set_permissions(f.0.join("Documents/locked.csv"), none).unwrap();
    let selected = [f.0.join("Documents")];
    let cancel = Arc::new(AtomicBool::new(false));
    for r in [
        Scan::report_excluding(&f.0, &selected, &[]),
        Scan::report_controlled(&f.0, &selected, &[], cancel, digest, |_| {}),
    ] {
        let gaps: Vec<_> = r
            .not_checked
            .iter()
            .map(|g| (g.path.as_str(), g.reason))
            .collect();
        assert_eq!(gaps, [("~/Documents/locked.csv", "permission-denied")]);
        let csv = r
            .findings
            .iter()
            .filter(|x| x.rule == "export.password-csv");
        assert_eq!(csv.count(), 1);
    }
}

/// A full list ends with `~/` and `scan-limit`, though the home was listed
/// for that reason already, as when its own listing was cut: what was
/// dropped past it is said, and the list is seen to be full.
#[test]
fn a_full_list_ends_with_its_row_though_the_home_was_listed_before() {
    let f = Fixture::new("gaps-full-home");
    let cancel = Arc::new(AtomicBool::new(false));
    let mut s = Scan::new(&f.0, None, Some(cancel), Some(Box::new(digest)), 1000);
    s.gap(&f.0, "scan-limit");
    for n in 0..4100 {
        s.gap(&f.0.join(format!("u{n:04}")), "permission-denied");
    }
    assert_eq!(s.not_checked.len(), 4096);
    let last = s.not_checked.last().map(|g| (g.path.as_str(), g.reason));
    assert_eq!(last, Some(("~/", "scan-limit")));
}

#[test]
fn a_file_given_up_for_time_is_checked_again_when_no_gap_could_say_so() {
    // The slice already holds the 4,096 gap rows a report keeps when it
    // comes to a file whose first token takes until the time is up. Its
    // own row cannot be added, so nothing would say what was dropped.
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("folder-gaps-full");
    for n in 0..4100 {
        put(&f.0, &format!("g/u{n:04}"), b"plain");
        let none = fs::Permissions::from_mode(0o000);
        fs::set_permissions(f.0.join(format!("g/u{n:04}")), none).unwrap();
    }
    let one = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let two = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    put(&f.0, "g/zz.env", format!("A={one}\nB={two}\n").as_bytes());
    put(&f.0, "g/zzz-export.csv", b"url,username,password\n");
    let slice = Limits {
        entries: 100_000,
        time: Duration::from_secs(6),
    };
    let mut types = HashSet::new();
    let mut pending = None;
    for n in 0.. {
        let cancel = Arc::new(AtomicBool::new(false));
        let began = Instant::now();
        let at = one.clone();
        let slow = move |_: &str, value: &[u8], _: bool| {
            // Slow once, in the first slice only.
            while n == 0 && value == at.as_bytes() && began.elapsed() < slice.time {
                std::thread::sleep(Duration::from_millis(50));
            }
            "synthetic-digest".to_string()
        };
        let (r, left) = Scan::sweep(&f.0, &[], pending, slice, cancel, slow);
        if n == 0 {
            assert_eq!(r.not_checked.len(), 4096, "the gap list is not full");
            assert!(r.not_checked.iter().all(|g| g.path != "~/g/zz.env"));
            assert!(r.findings.iter().any(|x| x.path == "~/g/zz.env"));
        }
        types.extend(r.findings.iter().filter_map(|x| x.token_type));
        if left.is_empty() {
            break;
        }
        assert!(n < 6, "the pass did not end");
        pending = Some(left);
    }
    assert!(
        types.contains("AWS access key"),
        "the second token: {types:?}"
    );
}

#[test]
fn a_scan_stopped_inside_a_file_still_names_the_folder_it_did_not_finish() {
    // The file is not its folder's last entry: the folder's own row
    // says the rest of it is unread, beside the file's and the row of
    // the folder at the top of the walk.
    let f = Fixture::new("folder-row");
    let one = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let two = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    let both = format!("A={one}\nB={two}\n");
    put(&f.0, "proj/sub/deep/.env", both.as_bytes());
    put(
        &f.0,
        "proj/sub/deep/z-export.csv",
        b"url,username,password\n",
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    let stopping = move |_: &str, _: &[u8], _: bool| {
        stop.store(true, Ordering::SeqCst);
        "synthetic-digest".to_string()
    };
    let paths = [f.0.join("proj")];
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, stopping);
    assert_eq!(left.cancelled, paths);
    let rows = |gaps: &[NotChecked]| -> Vec<(String, &'static str)> {
        gaps.iter().map(|g| (g.path.clone(), g.reason)).collect()
    };
    let all = |paths: [&str; 3]| paths.map(|p| (p.to_string(), "scan-limit")).to_vec();
    let deep = "~/proj/sub/deep";
    let expected = all(["~/proj/sub/deep/.env", deep, "~/proj/sub"]);
    assert_eq!(rows(&r.not_checked), expected);

    // The same when the findings one scan keeps are reached inside a
    // file, in a change check and in a whole scan that can be cancelled.
    let f = Fixture::new("folder-row-full");
    let lines: String = (0..100).map(|n| format!("K{n}={one}\n")).collect();
    for n in 0..42 {
        put(&f.0, &format!("big/p/.env.{n:02}"), lines.as_bytes());
    }
    let expected = all(["~/big/p/.env.40", "~/big/p", "~/big"]);
    let cancel = Arc::new(AtomicBool::new(false));
    let paths = [f.0.clone()];
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(100_000), cancel, digest);
    assert_eq!(r.findings.len(), 4096);
    assert_eq!(left.cut_short, paths);
    assert_eq!(rows(&r.not_checked), expected);
    let cancel = Arc::new(AtomicBool::new(false));
    let s = Scan::run_budgeted(
        &f.0,
        std::slice::from_ref(&f.0),
        &[],
        None,
        Some(cancel),
        Some(Box::new(digest)),
        100_000,
    );
    assert_eq!(s.findings.len(), 4096);
    assert_eq!(rows(&s.not_checked), expected);
}

#[test]
fn a_stop_in_a_folder_s_last_file_adds_no_row_outside_a_sweep() {
    // Only a sweep comes back to the folder. A change check or a whole
    // scan says what it said before sweeps kept a place: the file's own
    // row, and none for a folder with nothing else left in it. A row
    // more could push another out of a full list.
    let f = Fixture::new("folder-row-last");
    let one = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let two = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    put(
        &f.0,
        "a/b/c/one.env",
        format!("A={one}\nB={two}\n").as_bytes(),
    );
    let stopping = || {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let fingerprint = move |_: &str, _: &[u8], _: bool| {
            stop.store(true, Ordering::SeqCst);
            "synthetic-digest".to_string()
        };
        (cancel, fingerprint)
    };
    let file = ["~/a/b/c/one.env"];
    let (cancel, fingerprint) = stopping();
    let paths = [f.0.join("a")];
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, fingerprint);
    assert_eq!(left.cancelled, paths);
    let rows: Vec<_> = r.not_checked.iter().map(|g| g.path.as_str()).collect();
    assert_eq!(rows, file);
    let (cancel, fingerprint) = stopping();
    let roots = std::slice::from_ref(&f.0);
    let s = Scan::run_observed(&f.0, roots, None, Some(cancel), Some(Box::new(fingerprint)));
    let rows: Vec<_> = s.not_checked.iter().map(|g| g.path.as_str()).collect();
    assert_eq!(rows[..1], file);
    assert!(!rows.contains(&"~/a"), "{rows:?}");
}

#[test]
fn a_file_begun_late_in_every_slice_does_not_hold_the_pass() {
    // A folder whose listing alone takes more than half of a slice's
    // time, and in it a file that outlasts the rest of the slice. Every
    // slice that comes back lists the folder again first, so the file
    // never begins in the first half of one.
    let f = Fixture::new("folder-late");
    for n in 0..9_999 {
        fs::create_dir_all(f.0.join(format!("wide/d{n:05}"))).unwrap();
    }
    let first = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let second = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    put(
        &f.0,
        "wide/zz.env",
        format!("A={first}\nB={second}\n").as_bytes(),
    );
    // How long the folder takes to list here: a slice gets less than
    // twice that.
    let mut listing: Vec<Duration> = (0..9)
        .map(|_| {
            let mut budget = 100_000;
            let began = Instant::now();
            list_dir(&f.0.join("wide"), false, &mut budget).unwrap();
            began.elapsed()
        })
        .collect();
    listing.sort();
    let slice = Limits {
        entries: 100_000,
        time: listing[4] * 17 / 10,
    };
    let mut pending = None;
    let mut unchanged = 0;
    for n in 0.. {
        let cancel = Arc::new(AtomicBool::new(false));
        let began = Instant::now();
        let at = first.clone();
        let slow = move |_: &str, value: &[u8], _: bool| {
            // Recording the file's first token takes until the time is up.
            let late = slice.time + Duration::from_millis(5);
            while value == at.as_bytes() && began.elapsed() < late {
                std::thread::sleep(Duration::from_millis(1));
            }
            "synthetic-digest".to_string()
        };
        let before = pending.clone();
        let (_, left) = Scan::sweep(&f.0, &[], pending, slice, cancel, slow);
        if left.is_empty() {
            break;
        }
        // The agent gives a pass up after three such slices in a row.
        unchanged = if before.as_ref() == Some(&left) {
            unchanged + 1
        } else {
            0
        };
        assert!(
            n < 400,
            "the pass did not end: the last {unchanged} slices left it as it was, with {} steps",
            left.len()
        );
        pending = Some(left);
    }
}

#[test]
fn only_a_sweep_goes_on_from_the_place_a_stop_left_in_a_folder() {
    // A change check or a whole scan that meets the folder again reads
    // it from its start: the subfolders before the place were handed to
    // nothing. The second walk is not stopped here because the cancel
    // was taken back, which is the only stop that can be.
    let f = Fixture::new("folder-place");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    put(
        &f.0,
        "par/a-sub/inner/.env",
        format!("A={token}\n").as_bytes(),
    );
    for file in [
        "par/a-sub/x.csv",
        "par/a-sub/y.csv",
        "par/b.csv",
        "par/c.csv",
    ] {
        put(&f.0, file, b"url,username,password\n");
    }
    let all = [
        "~/par/a-sub/inner/.env",
        "~/par/a-sub/x.csv",
        "~/par/a-sub/y.csv",
        "~/par/b.csv",
        "~/par/c.csv",
    ];
    for (first, second) in [("par", "par"), ("par", ""), ("par/a-sub", "par")] {
        let cancel = Arc::new(AtomicBool::new(false));
        let (stop, done) = (cancel.clone(), AtomicBool::new(false));
        // Cancelled the first time a password export is recorded.
        let stopping = move |rule: &str, _: &[u8], _: bool| {
            if rule == "export.password-csv" && !done.swap(true, Ordering::SeqCst) {
                stop.store(true, Ordering::SeqCst);
            }
            "synthetic-digest".to_string()
        };
        let fingerprint: Fingerprint = Box::new(stopping);
        let mut s = Scan::new(&f.0, None, Some(cancel.clone()), Some(fingerprint), 100_000);
        let left = s.changes(&[f.0.join(first)]);
        assert_eq!(left.cancelled, [f.0.join(first)], "{first:?}");
        cancel.store(false, Ordering::SeqCst);
        let left = s.changes(&[f.0.join(second)]);
        assert_eq!(left, Unreached::default(), "the second walk was stopped");
        let mut found: Vec<_> = s.findings.iter().map(|x| x.path.as_str()).collect();
        found.sort();
        assert_eq!(found, all, "{first:?} then {second:?}");
    }
}

#[test]
fn a_file_slower_than_a_slice_does_not_hold_the_pass() {
    let f = Fixture::new("folder-slow");
    let first = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let second = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    put(
        &f.0,
        "proj/.env",
        format!("A={first}\nB={second}\n").as_bytes(),
    );
    put(&f.0, "proj/z-export.csv", b"url,username,password\n");
    // Recording the file's first token takes longer than a slice has.
    let short = Limits {
        entries: 1000,
        time: Duration::from_millis(200),
    };
    let mut found = HashSet::new();
    let mut pending = None;
    for slice in 0.. {
        let cancel = Arc::new(AtomicBool::new(false));
        let at = first.clone();
        let slow = move |_: &str, value: &[u8], _: bool| {
            if value == at.as_bytes() {
                std::thread::sleep(Duration::from_millis(400));
            }
            "synthetic-digest".to_string()
        };
        let (r, left) = Scan::sweep(&f.0, &[], pending, short, cancel, slow);
        found.extend(r.findings.into_iter().map(|x| x.path));
        if left.is_empty() {
            break;
        }
        pending = Some(left);
        assert!(slice < 12, "the pass did not end");
    }
    for path in ["~/proj/.env", "~/proj/z-export.csv"] {
        assert!(found.contains(path), "{path} was never reported");
    }
}

#[test]
fn a_record_is_read_as_long_as_it_was_when_opened() {
    // A file that grows while it is read is not followed to its new end:
    // what is added later is another change, and a read with no end
    // would be a loop over scanned data with no limit.
    let f = Fixture::new("records-growing");
    let first = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let second = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    let path = f.0.join(".claude/projects/p/s.jsonl");
    put(
        &f.0,
        ".claude/projects/p/s.jsonl",
        record(&first).as_bytes(),
    );
    let (grow, added) = (path.clone(), format!("{{\"out\":\"{second}\"}}\n"));
    let digest = move |_: &str, _: &[u8], _: bool| {
        let mut file = fs::OpenOptions::new().append(true).open(&grow).unwrap();
        file.write_all(added.as_bytes()).unwrap();
        "synthetic-digest".to_string()
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let r = Scan::report_controlled(&f.0, &[], &[], cancel, digest, |_| {});
    let types: Vec<_> = r
        .findings
        .iter()
        .filter(|x| x.rule == "secret.agent-record")
        .filter_map(|x| x.token_type)
        .collect();
    assert_eq!(types, ["Hugging Face token"]);
}

#[test]
fn a_record_that_takes_too_long_is_left_with_a_gap_and_not_tried_again() {
    // Text can be made slow to check. One file must not hold a pass.
    let f = Fixture::new("records-slow");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let path = f.0.join(".claude/s.jsonl");
    let body = format!("{}{{\"out\":\"{token}\"}}\n", " ".repeat(3 * 1024 * 1024));
    put(&f.0, ".claude/s.jsonl", body.as_bytes());
    let cancel = Arc::new(AtomicBool::new(false));
    let mut s = Scan::new(&f.0, None, Some(cancel), Some(Box::new(digest)), 1000);
    s.record_time = Duration::ZERO;
    let rule = RULES
        .iter()
        .find(|r| r.id == "secret.agent-record")
        .unwrap();
    // Done with, so that a sweep goes on to the next file.
    assert!(s.stream(rule, &path));
    assert!(s.findings.is_empty());
    let gaps: Vec<_> = s
        .not_checked
        .iter()
        .map(|g| (g.path.as_str(), g.reason))
        .collect();
    assert_eq!(gaps, [("~/.claude/s.jsonl", "scan-limit")]);
    // A scan with nothing to cancel it, as the command line's, has no such limit.
    let mut s = Scan::new(&f.0, None, None, None, 1000);
    s.record_time = Duration::ZERO;
    assert!(s.stream(rule, &path));
    assert_eq!(s.findings.len(), 1);
}

/// Once a tree of records has listed all the entries it may, the folders
/// still queued are not listed, and that is said once, as for its depth.
#[test]
fn a_tree_out_of_entries_is_one_gap() {
    let f = Fixture::new("records-entries");
    // Seven folders: the first five list the whole budget, with the root's
    // own seven entries spent before them.
    for name in ["a", "b", "c", "d", "e", "f", "g"] {
        let dir = f.0.join(".claude").join(name);
        fs::create_dir_all(&dir).unwrap();
        let files = if name < "f" { FOLDER_ENTRIES } else { 1 };
        for n in 0..files {
            fs::File::create(dir.join(format!("{n:05}"))).unwrap();
        }
    }
    let mut s = Scan::new(&f.0, None, None, None, 1000);
    let rule = RULES
        .iter()
        .find(|r| r.id == "secret.agent-record")
        .unwrap();
    s.tree(rule, ".claude");
    let gaps: Vec<_> = s
        .not_checked
        .iter()
        .map(|g| (g.path.as_str(), g.reason))
        .collect();
    assert_eq!(gaps, [("~/.claude/e", "scan-limit")]);
}

#[test]
fn a_step_in_a_folder_skipped_since_is_dropped() {
    let f = Fixture::new("skip-step");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    put(
        &f.0,
        ".claude/projects/client/a.jsonl",
        record(&token).as_bytes(),
    );
    put(&f.0, "work/client/export.csv", b"url,username,password\n");
    let skip = [f.0.join(".claude/projects/client"), f.0.join("work/client")];
    let resume = vec![
        Step::Records {
            rule: "secret.agent-record",
            dir: skip[0].clone(),
            depth: 2,
            after: None,
        },
        Step::Folder(skip[1].clone(), 2),
    ];
    let cancel = Arc::new(AtomicBool::new(false));
    let (r, left) = Scan::sweep(&f.0, &skip, Some(resume), limits(1000), cancel, digest);
    assert!(r.findings.is_empty(), "read in a skipped folder");
    assert!(left.is_empty());
    // The root of an agent's folder is a known location, which a skip
    // does not cover: a slice reads it as a scan made at once does.
    put(&f.0, ".claude/history.jsonl", record(&token).as_bytes());
    let skip = [f.0.join(".claude")];
    let resume = vec![Step::Records {
        rule: "secret.agent-record",
        dir: skip[0].clone(),
        depth: 0,
        after: None,
    }];
    let cancel = Arc::new(AtomicBool::new(false));
    let (r, _) = Scan::sweep(&f.0, &skip, Some(resume), limits(1000), cancel, digest);
    let slice: Vec<_> = r.findings.iter().map(|x| x.path.as_str()).collect();
    let whole = Scan::run_budgeted(
        &f.0,
        std::slice::from_ref(&f.0),
        &skip,
        None,
        None,
        None,
        1000,
    );
    assert_eq!(slice, ["~/.claude/history.jsonl"]);
    let mut at_once = paths(&whole);
    at_once.retain(|path| path.starts_with("~/.claude"));
    assert_eq!(slice, at_once);
}

/// A scan reads some known locations in a folder the person skipped, and
/// the app looks again at an item only where it does. `read_when_skipped`
/// names a place found with no skip exactly when a scan with the skip
/// still finds it there.
#[test]
fn what_a_scan_reads_in_a_skipped_folder_is_what_read_when_skipped_names() {
    let f = Fixture::new("read-when-skipped");
    let matching = |target: Target| {
        let rule = RULES.iter().find(|r| r.targets.contains(&target)).unwrap();
        rule.samples.iter().find(|sample| sample.1).unwrap().0
    };
    let key = ["-----BEGIN RSA ", "PRIVATE KEY-----\nsynthetic\n"].concat();
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let chrome = "Library/Application Support/Google/Chrome";
    let firefox = "Library/Application Support/Firefox/Profiles";
    let id = "nkbihfbeogaeaoehlefnkodbefgpgknn";
    let hosts = ".config/gh/hosts.yml";
    let logins = crate::rules::browser::CHROMIUM_LOGINS.samples[0].0;
    // One of each kind of known location.
    put(&f.0, hosts, matching(Target::File(hosts)));
    put(&f.0, ".ssh/id_fixture", key.as_bytes());
    put(&f.0, ".claude/history.jsonl", record(&token).as_bytes());
    let saved = matching(Target::Each(firefox, "logins.json"));
    put(&f.0, &format!("{firefox}/x/logins.json"), saved);
    put(&f.0, &format!("{chrome}/Login Data"), logins);
    put(&f.0, &format!("{chrome}/Default/Login Data"), logins);
    let store = format!("{chrome}/Default/Local Extension Settings/{id}");
    fs::create_dir_all(f.0.join(store)).unwrap();
    fs::create_dir_all(f.0.join(".electrum/wallets")).unwrap();
    // And beside or below them, what only discovery or a deeper walk reads.
    put(&f.0, ".config/gh/export.csv", b"url,username,password\n");
    put(&f.0, ".ssh/old/id_fixture", key.as_bytes());
    put(
        &f.0,
        ".claude/projects/client/a.jsonl",
        record(&token).as_bytes(),
    );
    let found = full(&f.0).0;
    let skip = [".config", ".ssh", ".claude", "Library", ".electrum"].map(|s| f.0.join(s));
    let home = std::slice::from_ref(&f.0);
    let skipped = Scan::run_budgeted(&f.0, home, &skip, None, None, None, 1000);
    let still: Vec<_> = skipped.findings.iter().map(|x| (x.rule, &x.path)).collect();
    let mut named = 0;
    for (rule, path) in &found {
        let rel = Path::new(path.strip_prefix("~/").unwrap());
        let read = still.contains(&(*rule, path));
        assert_eq!(read_when_skipped(rule, rel), read, "{rule} {path}");
        named += usize::from(read);
    }
    assert_eq!((named, found.len() - named), (8, 3), "{found:?}");
}

#[test]
fn a_folder_of_records_is_resumed_at_the_file_it_had_reached() {
    let f = Fixture::new("records-resume");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    fs::create_dir_all(f.0.join(".claude/projects/p/sub")).unwrap();
    for name in ["a.jsonl", "b.jsonl", "c.jsonl", "sub/d.jsonl"] {
        fs::write(f.0.join(".claude/projects/p").join(name), record(&token)).unwrap();
    }
    // Each slice is cancelled by its first finding, so it reads one record.
    let mut found = Vec::new();
    let mut pending = None;
    let mut slices = 0;
    loop {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let digest = move |_: &str, _: &[u8], _: bool| {
            stop.store(true, Ordering::SeqCst);
            "synthetic-digest".to_string()
        };
        let before = pending.clone();
        let (r, left) = Scan::sweep(&f.0, &[], pending, limits(1000), cancel, digest);
        found.extend(r.findings.into_iter().map(|x| x.path));
        slices += 1;
        if left.is_empty() {
            break;
        }
        // The agent gives up on a pass whose list stops changing.
        assert_ne!(before.as_ref(), Some(&left), "slice {slices} did nothing");
        pending = Some(left);
        assert!(slices < 50);
    }
    // Every record once: none is missed, and none is read by two slices.
    assert_eq!(
        found,
        [
            "~/.claude/projects/p/a.jsonl",
            "~/.claude/projects/p/b.jsonl",
            "~/.claude/projects/p/c.jsonl",
            "~/.claude/projects/p/sub/d.jsonl",
        ]
    );
    assert!(slices >= 4, "{slices} slices");
}

#[test]
fn resumed_record_step_before_first_file_does_not_skip_files_when_skip_list_is_nonempty() {
    let f = Fixture::new("records-resume-before-first-with-skip");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let sessions = f.0.join(".claude/sessions");
    fs::create_dir_all(&sessions).unwrap();
    fs::create_dir_all(f.0.join("ignored")).unwrap();
    // Filename "0001.jsonl" sorts before the directory's own name "sessions".
    fs::write(sessions.join("0001.jsonl"), record(&token)).unwrap();
    let step = Step::Records {
        rule: "secret.agent-record",
        dir: sessions.clone(),
        depth: 1,
        after: Some(sessions),
    };
    let (r, left) = Scan::sweep(
        &f.0,
        &[f.0.join("ignored")],
        Some(vec![step]),
        limits(1000),
        Arc::new(AtomicBool::new(false)),
        |_, _, _| String::new(),
    );
    assert!(left.is_empty());
    let paths: Vec<_> = r.findings.iter().map(|x| x.path.as_str()).collect();
    assert_eq!(paths, ["~/.claude/sessions/0001.jsonl"]);
}

fn rules_at<'a>(s: &'a Scan, path: &str) -> Vec<&'a str> {
    let mut rules: Vec<_> = s
        .findings
        .iter()
        .filter(|x| x.path == path)
        .map(|x| x.rule)
        .collect();
    rules.sort_unstable();
    rules.dedup();
    rules
}

fn put(home: &Path, rel: &str, body: &[u8]) {
    let p = home.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

#[test]
fn terraform_state_secrets_past_the_head_are_found() {
    let f = Fixture::new("tfstate");
    let state = format!(
        "{{\"version\":4,\"terraform_version\":\"1.9.0\",\"serial\":1,\"lineage\":\"{}\",\"outputs\":{{}},\"resources\":[{{\"mode\":\"managed\",\"type\":\"aws_db_instance\",\"name\":\"fixture\",\"instances\":[{{\"attributes\":{{\"password\":\"synthetic-only-value\"}},\"sensitive_attributes\":[[{{\"type\":\"get_attr\",\"value\":\"password\"}}]]}}]}}]}}",
        "0".repeat(5000)
    );
    put(&f.0, "infra/terraform.tfstate", state.as_bytes());
    put(&f.0, "infra/terraform.tfstate.backup", state.as_bytes());
    put(
        &f.0,
        "infra/empty/terraform.tfstate",
        b"{\"version\":4,\"terraform_version\":\"1.9.0\",\"resources\":[]}",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(
        paths(&s),
        [
            "~/infra/terraform.tfstate",
            "~/infra/terraform.tfstate.backup"
        ]
    );
    assert!(s.not_checked.is_empty());
    // A state file too large to read is said to be unread.
    put(&f.0, "large/prod.tfstate", &vec![b' '; 2 * 1024 * 1024]);
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let gaps: Vec<_> = s
        .not_checked
        .iter()
        .map(|g| (g.path.as_str(), g.reason))
        .collect();
    assert_eq!(gaps, [("~/large/prod.tfstate", "too-large")]);
}

#[test]
fn mcp_remote_tokens_are_listed() {
    let f = Fixture::new("mcp-remote");
    let tokens = b"{\"access_token\":\"synthetic-only-value-1234\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"refresh_token\":\"synthetic-only-value-5678\"}";
    put(&f.0, ".mcp-auth/mcp-remote-v1/0123abcd_tokens.json", tokens);
    put(
        &f.0,
        ".mcp-auth/mcp-remote-0.1.37/0123abcd_tokens.json",
        tokens,
    );
    // A design-tokens file with a similar name is not a sign-in.
    put(
        &f.0,
        "work/site/color_tokens.json",
        b"{\"color\":{\"primary\":{\"value\":\"#0055ff\"}}}",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(
        paths(&s),
        [
            "~/.mcp-auth/mcp-remote-0.1.37/0123abcd_tokens.json",
            "~/.mcp-auth/mcp-remote-v1/0123abcd_tokens.json"
        ]
    );
    assert!(s.findings.iter().all(|x| x.rule == "dev.oauth.token-file"));
    assert!(s.not_checked.is_empty());
}

#[test]
fn a_kubeconfig_outside_dot_kube_is_found() {
    let f = Fixture::new("kube-download");
    put(
        &f.0,
        "Downloads/prod-kubeconfig.yaml",
        b"apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: c3ludGhldGlj\n    server: https://k8s.example.invalid\n  name: fixture\nkind: Config\nusers:\n- name: fixture\n  user:\n    token: synthetic-only-value-abcdef\n",
    );
    // A manifest with a token-named field is not a kubeconfig.
    put(
        &f.0,
        "work/app/deploy.yaml",
        b"apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers: []\n      token: synthetic-only-value-abcdef\n",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(paths(&s), ["~/Downloads/prod-kubeconfig.yaml"]);
    assert_eq!(s.findings[0].rule, "dev.kube.inline-credentials");
}

#[test]
fn rclone_remotes_with_stored_secrets_are_found() {
    let f = Fixture::new("rclone");
    put(
        &f.0,
        ".config/rclone/rclone.conf",
        b"[nas]\ntype = sftp\nhost = sftp.example.invalid\nuser = fixture\npass = c3ludGhldGljLW9ubHk\n\n[drive]\ntype = drive\nscope = drive\ntoken = {\"access_token\":\"synthetic-only-value-1234\",\"token_type\":\"Bearer\",\"refresh_token\":\"synthetic-only-value-5678\",\"expiry\":\"2026-01-01T00:00:00Z\"}\n\n[local]\ntype = local\n\n[agent]\ntype = sftp\nhost = sftp.example.invalid\npass = \nkey_file = ~/.ssh/id_ed25519\n",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let subjects: Vec<_> = s
        .findings
        .iter()
        .filter(|x| x.path == "~/.config/rclone/rclone.conf")
        .map(|x| x.subject.as_deref().unwrap_or(""))
        .collect();
    assert_eq!(subjects, ["nas", "drive"]);
}

#[test]
fn dotenv_and_history_siblings_are_read_whole() {
    assert!(Target::Name("*.env").names("prod.env".as_ref()));
    assert!(!Target::Name("*.env").names(".env".as_ref()));
    // A name that is not UTF-8, which APFS refuses but another volume may
    // keep, is matched too.
    use std::os::unix::ffi::OsStrExt;
    let odd = std::ffi::OsStr::from_bytes(b"prod\xff.env");
    assert!(Target::Name("*.env").names(odd));
    assert!(Target::Name("*.env").names_loosely(odd));
    assert!(Target::Name(".env*").names(std::ffi::OsStr::from_bytes(b".env.\xff")));
    let f = Fixture::new("env-siblings");
    // The secret sits past the first 4 KiB, and has no issuer format.
    let late = format!(
        "{}DATABASE_PASSWORD=synthetic-only-value\n",
        "PORT=8080\n".repeat(500)
    );
    put(&f.0, "work/app/prod.env", late.as_bytes());
    put(&f.0, "work/app/.dev.vars", late.as_bytes());
    put(
        &f.0,
        "work/app/.streamlit/secrets.toml",
        b"db_password = \"synthetic-only-value\"\n",
    );
    put(
        &f.0,
        ".bash_sessions/A1B2.history",
        b"export API_TOKEN=synthetic-only-value\n",
    );
    put(
        &f.0,
        ".histfile",
        b"export API_TOKEN=synthetic-only-value\n",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let mut found = paths(&s);
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "~/.bash_sessions/A1B2.history",
            "~/.histfile",
            "~/work/app/.dev.vars",
            "~/work/app/.streamlit/secrets.toml",
            "~/work/app/prod.env",
        ]
    );
    assert!(s.findings.iter().all(|x| x.rule == "secret.env-assignment"));
}

#[test]
fn settings_with_comments_and_continue_yaml_are_read() {
    let f = Fixture::new("jsonc");
    // As Zed creates it: comment lines first, trailing commas allowed.
    put(
        &f.0,
        ".config/zed/settings.json",
        b"// Zed settings\n//\n// For information on how to configure Zed, see the Zed\n// documentation: https://zed.dev/docs/configuring-zed\n{\n  \"ui_font_size\": 16,\n  \"context_servers\": {\n    \"fixture\": {\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"fixture-server\"],\n      \"env\": {\"FIXTURE_TOKEN\": \"synthetic-only-value\"},\n    },\n  },\n}\n",
    );
    put(
        &f.0,
        ".continue/config.yaml",
        b"name: fixture\nversion: 1.0.0\nmodels:\n  - name: fixture\n    provider: openai\n    model: fixture-model\n    apiKey: synthetic-only-value\n  - name: referenced\n    provider: openai\n    model: fixture-model\n    apiKey: ${{ secrets.FIXTURE_KEY }}\n",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert!(
        s.not_checked.is_empty(),
        "a healthy Zed settings file is a gap"
    );
    assert_eq!(
        rules_at(&s, "~/.config/zed/settings.json"),
        ["dev.mcp.inline-secret"]
    );
    assert_eq!(
        rules_at(&s, "~/.continue/config.yaml"),
        ["dev.mcp.inline-secret"]
    );
    assert_eq!(s.findings.len(), 2);
}

#[test]
fn a_1password_export_is_found_whatever_its_first_member() {
    let f = Fixture::new("1pux");
    // Layout of a real export with attachments: files/ members come
    // first, so export.attributes and export.data are past the head.
    let mut zip = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    zip.extend_from_slice(&[0; 20]);
    zip.extend_from_slice(b"files/fixture.png");
    zip.extend_from_slice(&[b'x'; 6000]);
    zip.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x08\x00");
    zip.extend_from_slice(&[0; 20]);
    zip.extend_from_slice(b"export.attributes{}");
    put(&f.0, "Downloads/fixture.1pux", &zip);
    // An ordinary archive is not reported.
    let mut other = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
    other.extend_from_slice(&[0; 20]);
    other.extend_from_slice(b"word/document.xml");
    put(&f.0, "Downloads/fixture.docx", &other);
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(paths(&s), ["~/Downloads/fixture.1pux"]);
}

#[test]
fn newer_cli_sign_ins_are_listed() {
    let f = Fixture::new("cli-logins");
    put(
        &f.0,
        ".expo/state.json",
        b"{\"auth\": {\"sessionSecret\": \"{\\\"id\\\":\\\"synthetic-only-value\\\",\\\"version\\\":1}\", \"userId\": \"fixture\", \"username\": \"fixture\"}}",
    );
    put(
        &f.0,
        ".local/share/uv/credentials/credentials.toml",
        b"[[credential]]\nservice = \"https://pypi.example.invalid/simple\"\nusername = \"fixture\"\nscheme = \"basic\"\npassword = \"synthetic-only-value\"\n",
    );
    put(
        &f.0,
        ".modal.toml",
        b"[default]\ntoken_id = \"ak-fixture\"\ntoken_secret = \"as-synthetic-only-value\"\n",
    );
    put(
        &f.0,
        ".kaggle/kaggle.json",
        b"{\"username\":\"fixture\",\"key\":\"0123456789abcdef0123456789abcdef\"}",
    );
    put(
        &f.0,
        ".aws/login/cache/0123abcd.json",
        b"{\"accessToken\":{\"accessKeyId\":\"fixture\",\"secretAccessKey\":\"synthetic-only-value-1234\",\"sessionToken\":\"synthetic-only-value-5678\",\"accountId\":\"000000000000\",\"expiresAt\":\"2026-01-01T00:00:00Z\"},\"refreshToken\":\"synthetic-only-value-9999\",\"clientId\":\"fixture\",\"dpopKey\":\"fixture\"}",
    );
    // A folder with a name like a known one is not read as that one.
    put(
        &f.0,
        ".expo-staging/state.json",
        b"{\"auth\": null, \"uuid\": \"fixture\"}",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let mut found: Vec<_> = s
        .findings
        .iter()
        .map(|x| (x.path.as_str(), x.rule))
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("~/.aws/login/cache/0123abcd.json", "dev.aws.session-cache"),
            ("~/.expo/state.json", "dev.cli.stored-login"),
            ("~/.kaggle/kaggle.json", "dev.cli.stored-login"),
            (
                "~/.local/share/uv/credentials/credentials.toml",
                "dev.cli.stored-login"
            ),
            ("~/.modal.toml", "dev.cli.stored-login"),
        ]
    );
}

#[test]
fn warehouse_passwords_are_found_and_key_paths_are_not() {
    let f = Fixture::new("warehouse");
    put(
        &f.0,
        ".dbt/profiles.yml",
        b"fixture:\n  target: prod\n  outputs:\n    prod:\n      type: redshift\n      host: warehouse.example.invalid\n      user: fixture\n      password: synthetic-only-value\n    dev:\n      type: postgres\n      host: localhost\n      user: fixture\n      password: \"{{ env_var('DBT_PASSWORD') }}\"\n      sslkey: /Users/fixture/certs/client.key\n      sslcert: /Users/fixture/certs/client.crt\n",
    );
    put(
        &f.0,
        ".snowsql/config",
        b"[connections.fixture]\naccountname = fixture\nusername = fixture\npassword = synthetic-only-value\n",
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let found: Vec<_> = s
        .findings
        .iter()
        .map(|x| (x.path.as_str(), x.line))
        .collect();
    // One hit per file: the literal password, not the env_var reference
    // and not the path to a client key.
    assert_eq!(
        found,
        [
            ("~/.dbt/profiles.yml", Some(8)),
            ("~/.snowsql/config", Some(4))
        ]
    );
}

#[test]
fn changed_paths_are_checked_alone() {
    let f = Fixture::new("changed");
    let cancel = || Arc::new(AtomicBool::new(false));
    files(&f.0.join("old"), 20);
    fs::write(f.0.join("old/export.csv"), "url,username,password\n").unwrap();
    files(&f.0.join("new/inner"), 3);
    fs::write(f.0.join("new/inner/export.csv"), "url,username,password\n").unwrap();
    files(&f.0.join("node_modules/pkg"), 0);
    fs::write(
        f.0.join("node_modules/pkg/export.csv"),
        "url,username,password\n",
    )
    .unwrap();
    fs::write(f.0.join(".npmrc"), "_authToken=synthetic-only\n").unwrap();
    fs::create_dir(f.0.join(".ssh")).unwrap();
    fs::write(
        f.0.join(".ssh/id_fixture"),
        "-----BEGIN RSA PRIVATE KEY-----\nsynthetic\n",
    )
    .unwrap();
    let check = |paths: &[&str]| {
        let paths: Vec<_> = paths.iter().map(|p| f.0.join(p)).collect();
        let r = Scan::changed(&f.0, &[], &paths, limits(1000), cancel(), digest).0;
        let mut found: Vec<_> = r.findings.into_iter().map(|x| x.path).collect();
        found.sort();
        found
    };
    // A file, a folder that was moved in, and a known location.
    assert_eq!(check(&["new/inner/export.csv"]), ["~/new/inner/export.csv"]);
    assert_eq!(check(&["new"]), ["~/new/inner/export.csv"]);
    assert_eq!(check(&[".npmrc"]), ["~/.npmrc"]);
    assert_eq!(check(&[".ssh/id_fixture"]), ["~/.ssh/id_fixture"]);
    assert_eq!(check(&[".ssh"]), ["~/.ssh/id_fixture"]);
    // Nothing else is read: not the unchanged folder, a skipped folder,
    // a deleted file, or anything outside the home.
    assert!(check(&["old/file-00", "node_modules/pkg/export.csv", "gone"]).is_empty());
    let outside = f.0.parent().unwrap().join("elsewhere.csv");
    let r = Scan::changed(&f.0, &[], &[outside], limits(1000), cancel(), digest).0;
    assert!(r.findings.is_empty());

    // A known location that is a link is checked when its real file changes.
    fs::create_dir(f.0.join("dotfiles")).unwrap();
    fs::rename(f.0.join(".npmrc"), f.0.join("dotfiles/npmrc")).unwrap();
    std::os::unix::fs::symlink(f.0.join("dotfiles/npmrc"), f.0.join(".npmrc")).unwrap();
    assert_eq!(check(&["dotfiles/npmrc"]), ["~/dotfiles/npmrc"]);
    assert_eq!(check(&[".npmrc"]), ["~/dotfiles/npmrc"]);
}

/// What a full scan finds, and what a check of these changed paths
/// finds, as rule and place, with what each lists as not checked.
type Seen = (Vec<(&'static str, String)>, Vec<(String, &'static str)>);
fn seen(r: Report) -> Seen {
    let mut found: Vec<_> = r.findings.into_iter().map(|x| (x.rule, x.path)).collect();
    found.sort();
    let gaps = r.not_checked.into_iter().map(|g| (g.path, g.reason));
    (found, gaps.collect())
}
fn full(home: &Path) -> Seen {
    let cancel = Arc::new(AtomicBool::new(false));
    seen(Scan::report_controlled(
        home,
        &[],
        &[],
        cancel,
        digest,
        |_| {},
    ))
}
fn change(home: &Path, skip: &[&str], path: &str) -> Seen {
    let cancel = Arc::new(AtomicBool::new(false));
    let skip: Vec<_> = skip.iter().map(|s| home.join(s)).collect();
    let (r, left) = Scan::changed(
        home,
        &skip,
        &[home.join(path)],
        limits(1000),
        cancel,
        digest,
    );
    assert_eq!(left, Unreached::default(), "{path}");
    seen(r)
}

/// A known location behind a link that could not be resolved, as one that
/// loops or one into a folder the person cannot open, was a "symlink" gap,
/// which says the link leads out of the home folder. Both lead inside it,
/// and the gap now says why they were not checked.
#[test]
fn a_link_that_cannot_be_resolved_is_not_said_to_leave_the_home() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new("link-unresolved");
    let aws = b"[default]\nregion = fixture\n";
    put(&f.0, "locked/aws/credentials", aws);
    symlink(f.0.join("locked/aws"), f.0.join(".aws")).unwrap();
    symlink(f.0.join(".npmrc"), f.0.join(".npmrc")).unwrap();
    let locked = f.0.join("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let scanned = full(&f.0);
    let changed = change(&f.0, &[], ".npmrc");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    let (found, mut gaps) = scanned;
    assert!(found.is_empty());
    gaps.sort();
    let denied = |p: &str| (format!("~/{p}"), "permission-denied");
    assert_eq!(
        gaps,
        [
            denied(".aws/cli/cache"),
            denied(".aws/config"),
            denied(".aws/credentials"),
            denied(".aws/login/cache"),
            denied(".aws/sso/cache"),
            ("~/.npmrc".to_string(), "unreadable"),
            denied("locked"),
        ]
    );
    // A check of a change says the same of each, but of the folder no
    // change was in.
    let (found, mut said) = changed;
    assert!(found.is_empty());
    said.sort();
    assert_eq!(said, gaps[..gaps.len() - 1]);
}

/// A known location below a folder that cannot be looked in was taken to
/// be absent where only its presence is asked: a place whose presence is
/// the finding, a browser extension's storage, or a sweep's tree of
/// records. Each is now a gap, as a known file read there is.
/// A sweep's slice can begin at the extensions' storage, with no other rule
/// listing the browser's folder in it: that the folder could not be listed
/// is still said.
#[test]
fn a_browser_folder_the_extension_check_cannot_list_is_a_gap() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("extensions-denied");
    let chrome = f.0.join(CHROMIUM[0]);
    fs::create_dir_all(&chrome).unwrap();
    fs::set_permissions(&chrome, fs::Permissions::from_mode(0o000)).unwrap();
    let dirs: HashSet<_> = RULES
        .iter()
        .flat_map(|r| r.targets)
        .filter_map(|t| match *t {
            Target::Dir(d) => Some(d),
            _ => None,
        })
        .collect();
    let targets: usize = RULES.iter().map(|r| r.targets.len()).sum();
    let extensions = Step::Known(dirs.len() + targets);
    // Left out of discovery, which would say so of the folder itself.
    let skip = [f.0.join("Library")];
    let cancel = Arc::new(AtomicBool::new(false));
    let resume = Some(vec![extensions]);
    let (r, _) = Scan::sweep(&f.0, &skip, resume, limits(100_000), cancel, digest);
    fs::set_permissions(&chrome, fs::Permissions::from_mode(0o700)).unwrap();
    let gaps: Vec<_> = r
        .not_checked
        .iter()
        .map(|g| (g.path.as_str(), g.reason))
        .collect();
    let path = format!("~/{}", CHROMIUM[0]);
    assert_eq!(gaps, [(path.as_str(), "permission-denied")]);
}

#[test]
fn a_known_location_whose_presence_cannot_be_told_is_a_gap() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("presence-denied");
    let telegram = "Library/Containers/org.telegram.desktop/Data";
    let chrome = "Library/Application Support/Google/Chrome";
    let settings = format!("{chrome}/Default/Local Extension Settings");
    let locked = [f.0.join(telegram), f.0.join(&settings), f.0.join(".cursor")];
    let lock = |mode| {
        for dir in &locked {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    // Left out of discovery, which would say so of the folders themselves.
    let skip = [f.0.join(chrome), f.0.join(".cursor")];
    let cancel = || Arc::new(AtomicBool::new(false));
    lock(0o000);
    let scanned = Scan::report_controlled(&f.0, &[], &skip, cancel(), digest, |_| {});
    let (_, scanned) = seen(scanned);
    let (_, changed) = change(&f.0, &[], &settings);
    let mut swept = Vec::new();
    let mut resume = None;
    loop {
        let (r, pending) = Scan::sweep(&f.0, &skip, resume, limits(100_000), cancel(), digest);
        swept.extend(seen(r).1);
        if pending.is_empty() {
            break;
        }
        resume = Some(pending);
    }
    lock(0o700);
    let denied = |p: &str| (format!("~/{p}"), "permission-denied");
    let present = denied(&format!(
        "{telegram}/Library/Application Support/Telegram Desktop/tdata/key_datas"
    ));
    let stores: Vec<_> = RULES
        .iter()
        .flat_map(|r| r.targets)
        .filter_map(|t| match *t {
            Target::Extension(id, _) => Some(denied(&format!("{settings}/{id}"))),
            _ => None,
        })
        .collect();
    assert!(!stores.is_empty());
    for (gaps, check) in [(&scanned, "scan"), (&swept, "sweep")] {
        assert!(gaps.contains(&present), "{check}: {gaps:?}");
        for store in &stores {
            assert!(gaps.contains(store), "{check}: {store:?} in {gaps:?}");
        }
    }
    for store in &stores {
        assert!(changed.contains(store), "change: {store:?} in {changed:?}");
    }
    // A full scan lists the tree's root and says why; so does a sweep.
    let records = denied(".cursor/projects");
    assert!(scanned.contains(&records), "{scanned:?}");
    assert!(swept.contains(&records), "{swept:?}");
}

/// Nothing can be below a link to a file, as an entry of a browser's folder
/// that links to a socket. A known location there was a gap, as if the
/// link could not be resolved.
#[test]
fn a_known_location_below_a_link_to_a_file_is_not_a_gap() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("link-to-file");
    let outside = Fixture::new("link-to-file-out");
    let chrome = "Library/Application Support/Google/Chrome";
    fs::create_dir_all(f.0.join(chrome).join("Default")).unwrap();
    fs::write(outside.0.join("SingletonSocket"), b"").unwrap();
    let socket = f.0.join(chrome).join("SingletonSocket");
    symlink(outside.0.join("SingletonSocket"), socket).unwrap();
    put(&f.0, "dotfiles/aws", b"synthetic");
    symlink(f.0.join("dotfiles/aws"), f.0.join(".aws")).unwrap();
    let nothing = (vec![], vec![]);
    assert_eq!(full(&f.0), nothing);
    assert_eq!(change(&f.0, &[], chrome), nothing);
}

/// A folder of sign-ins was compared with a changed path as it is named
/// only. Where the folder, or an account in it, is a link, macOS reports
/// a change at the real place, and the check of that change read nothing:
/// no finding, no gap, nothing left to do.
#[test]
fn a_change_behind_a_linked_folder_of_sign_ins_is_checked_as_a_scan_checks_it() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("each-changed");
    let signed_in = br#"{"type": "authorized_user", "refresh_token": "synthetic-only-value"}"#;
    let rule = "dev.gcloud.stored-login";
    let known = ".config/gcloud/legacy_credentials";
    // The folder is a link.
    put(&f.0, "actual/account/adc.json", signed_in);
    fs::create_dir_all(f.0.join(".config/gcloud")).unwrap();
    symlink(f.0.join("actual"), f.0.join(known)).unwrap();
    let found = (
        vec![(rule, "~/actual/account/adc.json".to_string())],
        vec![],
    );
    assert_eq!(full(&f.0), found);
    // The file, the account's folder, the folder moved into place, and
    // the location as it is named.
    for path in ["actual/account/adc.json", "actual/account", "actual", known] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
    // Nothing but what the scan reads there: one named file for each account.
    put(&f.0, "actual/account/deeper/adc.json", signed_in);
    put(&f.0, "actual/account/other.json", signed_in);
    put(&f.0, "beside/account/adc.json", signed_in);
    assert_eq!(full(&f.0), found);
    for path in [
        "actual/account/deeper/adc.json",
        "actual/account/deeper",
        "actual/account/other.json",
        "beside/account/adc.json",
        "beside",
    ] {
        assert_eq!(change(&f.0, &[], path), (vec![], vec![]), "{path}");
    }
    // Nothing is read for a change in a folder the person skipped.
    let skipped = change(&f.0, &["actual"], "actual/account/adc.json");
    assert_eq!(skipped, (vec![], vec![]));

    // One account in the folder is a link.
    fs::remove_file(f.0.join(known)).unwrap();
    fs::remove_dir_all(f.0.join("actual")).unwrap();
    fs::remove_dir_all(f.0.join("beside")).unwrap();
    put(&f.0, "dotfiles/gcloud/acct/adc.json", signed_in);
    fs::create_dir(f.0.join(known)).unwrap();
    symlink(
        f.0.join("dotfiles/gcloud/acct"),
        f.0.join(known).join("acct"),
    )
    .unwrap();
    let found = (
        vec![(rule, "~/dotfiles/gcloud/acct/adc.json".to_string())],
        vec![],
    );
    assert_eq!(full(&f.0), found);
    for path in [
        "dotfiles/gcloud/acct/adc.json",
        "dotfiles/gcloud/acct",
        "dotfiles",
    ] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
    // It leads into a folder discovery passes over. A check stopped
    // before it got there says the change is still to be checked.
    let passed = "build/node_modules/acct";
    put(&f.0, &format!("{passed}/adc.json"), signed_in);
    fs::remove_file(f.0.join(known).join("acct")).unwrap();
    symlink(f.0.join(passed), f.0.join(known).join("acct")).unwrap();
    let found = (vec![(rule, format!("~/{passed}/adc.json"))], vec![]);
    assert_eq!(full(&f.0), found);
    assert_eq!(change(&f.0, &[], &format!("{passed}/adc.json")), found);
    // And as the agent hands it on: a change of the folder passed over.
    let at = change_at(&f.0, &f.0.join(passed).join("adc.json"));
    assert_eq!(at, f.0.join("build/node_modules"));
    assert_eq!(change(&f.0, &[], "build/node_modules"), found);
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let changed = [f.0.join(passed).join("adc.json")];
    let cancel = Arc::new(AtomicBool::new(false));
    let (r, left) = Scan::changed(&f.0, &[], &changed, none, cancel, digest);
    assert!(r.findings.is_empty());
    assert_eq!(left.out_of_budget, changed);
    fs::remove_dir_all(f.0.join("build")).unwrap();

    // A link that leads out of the home folder is followed by neither,
    // and both say so.
    let outside = Fixture::new("each-changed-outside");
    put(&outside.0, "account/adc.json", signed_in);
    fs::remove_dir_all(f.0.join(known)).unwrap();
    fs::remove_dir_all(f.0.join("dotfiles")).unwrap();
    symlink(&outside.0, f.0.join(known)).unwrap();
    let gap = (vec![], vec![(format!("~/{known}"), "symlink")]);
    assert_eq!(full(&f.0), gap);
    assert_eq!(change(&f.0, &[], known), gap);
    assert_eq!(change(&f.0, &[], ".config/gcloud"), gap);
}

/// The agent hands on a change inside a folder discovery passes over as
/// a change of the outermost such folder. Checked, that folder reads what
/// the change itself would: here a known file that is a link into it.
#[test]
fn a_change_where_discovery_does_not_go_is_one_of_the_folder_it_passes_over() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("change-at");
    let home = &f.0;
    let at = |p: &str| change_at(home, &home.join(p));
    assert_eq!(at("proj/target/debug/a.o"), home.join("proj/target"));
    assert_eq!(at("proj/.git/objects/ab/cd"), home.join("proj/.git"));
    assert_eq!(at("proj/.git/config"), home.join("proj/.git"));
    assert_eq!(
        at("app/node_modules/pkg/.git/x"),
        home.join("app/node_modules")
    );
    // Not as far as a folder holding a known location the change is not
    // in: checked, that would read the location too.
    assert_eq!(at("Library/Caches/app/x"), home.join("Library/Caches/app"));
    assert_eq!(
        at(".cache/huggingface/hub/models/x"),
        home.join(".cache/huggingface/hub")
    );
    let log = "Library/Caches/claude-cli-nodejs/p/mcp.log";
    assert_eq!(at(log), home.join(log));
    assert_eq!(
        at(".cache/huggingface/token"),
        home.join(".cache/huggingface/token")
    );
    assert_eq!(at("proj/target"), home.join("proj/target"));
    assert_eq!(at("proj/src/main.rs"), home.join("proj/src/main.rs"));
    assert_eq!(
        change_at(home, Path::new("/elsewhere/target/x")),
        PathBuf::from("/elsewhere/target/x")
    );

    let real = "dotfiles/vendor/git/config";
    let url = b"[url \"https://fixture:synthetic-only@git.example.invalid/\"]\n\tinsteadOf = https://git.example.invalid/\n";
    put(home, real, url);
    symlink(home.join(real), home.join(".gitconfig")).unwrap();
    let found = (
        vec![("dev.url.inline-password", format!("~/{real}"))],
        vec![],
    );
    assert_eq!(full(home), found);
    assert_eq!(at(real), home.join("dotfiles/vendor"));
    assert_eq!(change(home, &[], "dotfiles/vendor"), found);

    // An app's cache changing reads no agent's records beside it, and a
    // record changing reads that record, not every other one.
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let record = format!("{{\"out\":\"{token}\"}}\n");
    let other = "Library/Caches/claude-cli-nodejs/q/mcp.log";
    put(home, log, record.as_bytes());
    put(home, other, record.as_bytes());
    put(home, "Library/Caches/app/x", b"synthetic");
    let changed = |p: &str| {
        change(
            home,
            &[],
            at(p).strip_prefix(home).unwrap().to_str().unwrap(),
        )
    };
    assert_eq!(changed("Library/Caches/app/x"), (vec![], vec![]));
    let read: Vec<_> = changed(log).0.into_iter().map(|(_, path)| path).collect();
    assert_eq!(read, [format!("~/{log}")]);
}

/// A record is read through by its own rule for the same tokens, at any
/// size. A long one with a token near its start was also said to be too
/// large for the token rule, so every scan of such a Mac was partial.
#[test]
fn a_long_record_with_a_token_at_its_start_is_not_too_large_to_check() {
    let f = Fixture::new("long-record");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let mut record = format!("{{\"out\":\"{token}\"}}\n").into_bytes();
    while record.len() <= 1024 * 1024 + 4096 {
        record.extend_from_slice(b"{\"type\":\"synthetic\",\"text\":\"fixture line\"}\n");
    }
    put(&f.0, ".claude/projects/p/session.jsonl", &record);
    // Programs a tool keeps beside its records are not records.
    put(&f.0, ".claude/plugins/p/bundle.js", &record);
    // Nor is a folder passed over by a name of two parts, which a scan
    // reads only when it is asked to scan it.
    let passed = ".claude/p/Library/Caches";
    put(&f.0, &format!("{passed}/session.log"), &record);
    let s = Scan::run(&f.0, &[f.0.clone(), f.0.join(passed)]);
    let record = "~/.claude/projects/p/session.jsonl";
    assert_eq!(rules_at(&s, record), ["secret.agent-record"]);
    let mut gaps: Vec<_> = s
        .not_checked
        .iter()
        .map(|g| (g.path.as_str(), g.reason))
        .collect();
    gaps.sort_unstable();
    assert_eq!(
        gaps,
        [
            ("~/.claude/p/Library/Caches/session.log", "too-large"),
            ("~/.claude/plugins/p/bundle.js", "too-large")
        ]
    );
}

/// The same for a tree whose folder, or a folder above it, is a link
/// inside the home. Its records are read where the link leads, and there
/// the token rule said each long one was too large to check, so every
/// scan, check of changes and pass of the helper was partial.
#[test]
fn a_long_record_in_a_linked_tree_is_not_too_large_to_check() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("long-record-linked");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let mut record = format!("{{\"out\":\"{token}\"}}\n").into_bytes();
    while record.len() <= 1024 * 1024 + 4096 {
        record.extend_from_slice(b"{\"type\":\"synthetic\",\"text\":\"fixture line\"}\n");
    }
    // One tree's own folder is a link, and a folder above another's.
    let codex = "dotfiles/codex/sessions/s.jsonl";
    let code = "dotfiles/code/User/workspaceStorage/w/s.jsonl";
    put(&f.0, codex, &record);
    put(&f.0, code, &record);
    symlink(f.0.join("dotfiles/codex"), f.0.join(".codex")).unwrap();
    fs::create_dir_all(f.0.join("Library/Application Support")).unwrap();
    let linked = f.0.join("Library/Application Support/Code");
    symlink(f.0.join("dotfiles/code"), linked).unwrap();
    let rule = "secret.agent-record";
    let found = |paths: &[&str]| {
        let found = paths.iter().map(|p| (rule, format!("~/{p}"))).collect();
        (found, vec![])
    };
    assert_eq!(full(&f.0), found(&[code, codex]));
    for path in [codex, code] {
        assert_eq!(change(&f.0, &[], path), found(&[path]), "{path}");
        let folder = Path::new(path).parent().unwrap().to_str().unwrap();
        assert_eq!(change(&f.0, &[], folder), found(&[path]), "{folder}");
    }
    // A pass in slices, with discovery reaching them after the slice
    // that read the trees.
    let cancel = || Arc::new(AtomicBool::new(false));
    let (mut gaps, mut resume, mut slices) = (Vec::new(), None, 0);
    loop {
        let (r, pending) = Scan::sweep(&f.0, &[], resume, limits(4), cancel(), digest);
        let gap = r.not_checked.into_iter();
        gaps.extend(gap.filter(|g| g.reason == "too-large").map(|g| g.path));
        slices += 1;
        if pending.is_empty() {
            break;
        }
        resume = Some(pending);
        assert!(slices < 50, "the pass did not end");
    }
    assert!(slices > 2, "the budget must force several slices");
    assert_eq!(gaps, Vec::<String>::new());
}

/// A file matched by its head is read whole only for its fingerprint.
/// One too large for that was still found, and was also said to be too
/// large to check, so the app's scans were never complete.
#[test]
fn a_large_file_matched_by_its_head_is_not_a_gap_where_findings_are_kept() {
    let f = Fixture::new("large-head-match");
    let mut database = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x04\x00synthetic".to_vec();
    database.resize(2 * 1024 * 1024, 0);
    put(&f.0, "Documents/vault.kdbx", &database);
    let found = (
        vec![(
            "export.keepass-database",
            "~/Documents/vault.kdbx".to_string(),
        )],
        vec![],
    );
    assert_eq!(full(&f.0), found);
    assert_eq!(change(&f.0, &[], "Documents/vault.kdbx"), found);
}

/// Discovery passes over folders by these names, and reads files by
/// them. A check of a changed file once passed it over too, so a value
/// replaced in it was taken to be gone and its item marked fixed.
#[test]
fn a_changed_file_named_like_a_folder_discovery_passes_over_is_read() {
    let f = Fixture::new("named-like-passed-over");
    let names = ["proj/.cache", "proj/target", "proj/vendor", "proj/venv"];
    let export = b"url,username,password\nhttps://fixture.invalid,fixture,synthetic-only\n";
    for name in names {
        put(&f.0, name, export);
    }
    let found = |name: &str| (vec![("export.password-csv", format!("~/{name}"))], vec![]);
    let every: Vec<_> = names.iter().flat_map(|n| found(n).0).collect();
    assert_eq!(full(&f.0), (every, vec![]));
    for name in names {
        assert_eq!(change(&f.0, &[], name), found(name), "{name}");
    }
    // A file inside such a folder is still passed over.
    put(&f.0, "other/target/export.csv", export);
    assert_eq!(
        change(&f.0, &[], "other/target/export.csv"),
        (vec![], vec![])
    );
}

/// The same for a known folder whose files are each read: one of them
/// is a link, and the change is at the file it leads to.
#[test]
fn a_change_behind_a_linked_file_of_a_known_folder_is_checked_as_a_scan_checks_it() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("dir-changed");
    let known = ".aws/sso/cache";
    let reads = |r: &&Rule| r.targets.contains(&Target::Dir(known));
    let rule = RULES.iter().find(reads).unwrap();
    let session = rule.samples.iter().find(|sample| sample.1).unwrap().0;
    put(&f.0, "elsewhere/session.json", session);
    fs::create_dir_all(f.0.join(known)).unwrap();
    let link = format!("{known}/session.json");
    symlink(f.0.join("elsewhere/session.json"), f.0.join(&link)).unwrap();
    let found = (
        vec![(rule.id, "~/elsewhere/session.json".to_string())],
        vec![],
    );
    assert_eq!(full(&f.0), found);
    for path in ["elsewhere/session.json", "elsewhere", link.as_str(), known] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
    // A file beside it that no link leads to is read by neither.
    put(&f.0, "elsewhere/other.json", session);
    assert_eq!(full(&f.0), found);
    assert_eq!(change(&f.0, &[], "elsewhere/other.json"), (vec![], vec![]));
    // A link that leads out of the home folder is followed by neither.
    // The scan says so, and so does a check of the folder it is in; a
    // check of another change has nothing to say of it.
    let outside = Fixture::new("dir-changed-outside");
    put(&outside.0, "session.json", session);
    let out = format!("{known}/outside.json");
    symlink(outside.0.join("session.json"), f.0.join(&out)).unwrap();
    let gap = (found.0.clone(), vec![(format!("~/{out}"), "symlink")]);
    assert_eq!(full(&f.0), gap);
    assert_eq!(change(&f.0, &[], known), gap);
    assert_eq!(change(&f.0, &[], "elsewhere/session.json"), found);
}

/// Chrome keeps the passwords a signed-in profile saves to the Google
/// account, without sync, in a second database beside the first.
#[test]
fn passwords_saved_to_the_account_are_found_beside_the_profiles() {
    let f = Fixture::new("account-logins");
    let samples = crate::rules::browser::CHROMIUM_LOGINS.samples;
    let (logins, none) = (samples[0].0, samples[1].0);
    let profile = "Library/Application Support/Google/Chrome/Default";
    put(&f.0, &format!("{profile}/Login Data"), none);
    let account = format!("{profile}/Login Data For Account");
    put(&f.0, &account, logins);
    let rule = "browser.chromium.saved-logins";
    assert_eq!(full(&f.0), (vec![(rule, format!("~/{account}"))], vec![]));
    assert_eq!(change(&f.0, &[], &account), full(&f.0));
}

/// A browser's sign-in database was checked only when a change named the
/// file itself. A profile moved in as a whole is one change, of its
/// folder, and its saved passwords and its wallet were not found.
#[test]
fn a_changed_browser_profile_folder_is_checked_as_a_scan_checks_it() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("profile-changed");
    let logins = crate::rules::browser::CHROMIUM_LOGINS.samples[0].0;
    let rule = "browser.chromium.saved-logins";
    let chrome = "Library/Application Support/Google/Chrome";
    let profile = format!("{chrome}/Profile 1");
    let database = format!("{profile}/Login Data");
    put(&f.0, &database, logins);
    let found = (vec![(rule, format!("~/{database}"))], vec![]);
    assert_eq!(full(&f.0), found);
    // The file, its profile, the browser's folder and a folder above it.
    let above = "Library/Application Support/Google";
    for path in [database.as_str(), profile.as_str(), chrome, above] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
    // Nothing but what the scan reads there: the named file in a
    // profile, not one deeper in it, and not a profile kept elsewhere.
    put(&f.0, &format!("{profile}/Snapshots/Login Data"), logins);
    put(&f.0, "Documents/Profile 1/Login Data", logins);
    assert_eq!(full(&f.0), found);
    for path in [
        format!("{profile}/Snapshots/Login Data"),
        "Documents/Profile 1/Login Data".to_string(),
        "Documents/Profile 1".to_string(),
    ] {
        assert_eq!(change(&f.0, &[], &path), (vec![], vec![]), "{path}");
    }
    assert_eq!(change(&f.0, &[], &profile), found);
    // A file beside the profiles, which a browser writes all the time.
    put(&f.0, &format!("{chrome}/Local State"), b"{}");
    let beside = format!("{chrome}/Local State");
    assert_eq!(change(&f.0, &[], &beside), (vec![], vec![]));
    // A profile kept at the top of the browser's folder, and a wallet
    // extension's storage in a profile.
    let id = "nkbihfbeogaeaoehlefnkodbefgpgknn";
    let store = format!("{profile}/Local Extension Settings/{id}");
    fs::create_dir_all(f.0.join(&store)).unwrap();
    put(&f.0, &format!("{chrome}/Login Data"), logins);
    let wallet = "wallet.extension.vault";
    let found = (
        vec![
            (rule, format!("~/{chrome}/Login Data")),
            (rule, format!("~/{database}")),
            (wallet, format!("~/{store}")),
        ],
        vec![],
    );
    assert_eq!(full(&f.0), found);
    assert_eq!(change(&f.0, &[], chrome), found);
    assert_eq!(change(&f.0, &[], above), found);
    let in_profile = (found.0[1..].to_vec(), vec![]);
    assert_eq!(change(&f.0, &[], &profile), in_profile);
    let settings = format!("{profile}/Local Extension Settings");
    assert_eq!(
        change(&f.0, &[], &settings),
        (found.0[2..].to_vec(), vec![])
    );
    let top = (found.0[..1].to_vec(), vec![]);
    assert_eq!(change(&f.0, &[], &format!("{chrome}/Login Data")), top);

    // The browser's folder is a link, and so is one profile in it.
    fs::remove_dir_all(f.0.join("Library")).unwrap();
    fs::remove_dir_all(f.0.join("Documents")).unwrap();
    put(&f.0, "Moved/Chrome/Profile 1/Login Data", logins);
    put(&f.0, "Sync/profile/Login Data", logins);
    fs::create_dir_all(f.0.join(above)).unwrap();
    symlink(f.0.join("Moved/Chrome"), f.0.join(chrome)).unwrap();
    symlink(f.0.join("Sync/profile"), f.0.join("Moved/Chrome/Profile 2")).unwrap();
    let moved = (rule, "~/Moved/Chrome/Profile 1/Login Data".to_string());
    let synced = (rule, "~/Sync/profile/Login Data".to_string());
    assert_eq!(full(&f.0), (vec![moved.clone(), synced.clone()], vec![]));
    for path in [
        "Moved/Chrome/Profile 1/Login Data",
        "Moved/Chrome/Profile 1",
    ] {
        assert_eq!(change(&f.0, &[], path), (vec![moved.clone()], vec![]));
    }
    for path in ["Sync/profile/Login Data", "Sync/profile", "Sync"] {
        assert_eq!(change(&f.0, &[], path), (vec![synced.clone()], vec![]));
    }
    let both = (vec![moved, synced], vec![]);
    for path in ["Moved/Chrome", "Moved", chrome] {
        assert_eq!(change(&f.0, &[], path), both, "{path}");
    }
}

/// A check of these changed paths with these limits, cancelled before it
/// began or not: the entries it listed, what it found and did not check,
/// and the paths it did not finish.
fn checked(
    home: &Path,
    paths: &[&str],
    limits: Limits,
    cancelled: bool,
) -> (usize, Seen, Unreached) {
    let cancel = Arc::new(AtomicBool::new(cancelled));
    let mut s = Scan::new(
        home,
        None,
        Some(cancel),
        Some(Box::new(digest)),
        limits.entries,
    );
    s.limit = limits.time;
    let paths: Vec<_> = paths.iter().map(|p| home.join(p)).collect();
    let left = s.changes(&paths);
    let listed = s.counts.entries;
    let report = s.finish().into_report(&[home.to_path_buf()]);
    (listed, seen(report), left)
}

/// A home with one known folder, of sessions each read as a file. One of
/// them is a link to a file kept elsewhere, and a file no rule reads is
/// in a folder discovery passes over. Returns the rule and the folder.
fn linked_session(home: &Path) -> (&'static str, &'static str) {
    let known = ".aws/sso/cache";
    let reads = |r: &&Rule| r.targets.contains(&Target::Dir(known));
    let rule = RULES.iter().find(reads).unwrap();
    let session = rule.samples.iter().find(|sample| sample.1).unwrap().0;
    put(home, "elsewhere/session.json", session);
    put(home, &format!("{known}/other.json"), b"{}");
    std::os::unix::fs::symlink(
        home.join("elsewhere/session.json"),
        home.join(known).join("session.json"),
    )
    .unwrap();
    put(home, "build/node_modules/pkg/data.json", b"{}");
    (rule.id, known)
}

/// To learn whether a link in a known folder leads to a changed path, a
/// check listed every known folder, 10,000 names of each, whatever it was
/// given to spend and also once it had been cancelled.
#[test]
fn a_cancelled_change_check_lists_no_known_folder_to_look_for_links() {
    let f = Fixture::new("links-cancelled");
    let (rule, known) = linked_session(&f.0);
    std::os::unix::fs::symlink(f.0.join("elsewhere"), f.0.join("link")).unwrap();
    let paths = [
        "elsewhere/session.json",
        "build/node_modules/pkg/data.json",
        "gone.json",
        "link",
    ];
    // Not stopped, the folder is listed once for all of them.
    let (listed, found, left) = checked(&f.0, &paths, limits(1000), false);
    assert_eq!(listed, 2);
    let session = (rule, "~/elsewhere/session.json".to_string());
    assert_eq!(found, (vec![session], vec![]));
    assert_eq!(left, Unreached::default());
    // Cancelled, nothing is listed and nothing read. The folder is said
    // not to have been looked at, and a path a link in it may lead to is
    // still to be checked: not one that is gone or is itself a link.
    let (listed, found, left) = checked(&f.0, &paths, limits(1000), true);
    assert_eq!(listed, 0, "a folder was listed after the cancel");
    let gaps = [known, paths[0], paths[1]].map(|p| (format!("~/{p}"), "scan-limit"));
    assert_eq!(found, (vec![], gaps.to_vec()));
    assert_eq!(left.cancelled, [f.0.join(paths[0]), f.0.join(paths[1])]);
    assert!(left.out_of_budget.is_empty() && left.cut_short.is_empty());
}

#[test]
fn a_wide_known_folder_is_listed_out_of_the_entries_a_change_check_may_list() {
    let f = Fixture::new("links-budget");
    let (rule, known) = linked_session(&f.0);
    for n in 0..39 {
        put(&f.0, &format!("{known}/plain-{n:02}.json"), b"{}");
    }
    put(&f.0, "notes/readme.txt", b"ordinary synthetic data");
    let paths = ["notes/readme.txt", "elsewhere/session.json"];
    let limited = vec![(format!("~/{known}"), "scan-limit")];
    // With entries enough for it, the folder is listed in full, once.
    let (listed, found, left) = checked(&f.0, &paths, limits(1000), false);
    let session = (rule, "~/elsewhere/session.json".to_string());
    assert_eq!((listed, found), (41, (vec![session], vec![])));
    assert_eq!(left, Unreached::default());
    // With fewer, no more of it than those. A link past them may lead
    // to either path, so the folder is a gap and neither is finished.
    for entries in [5, 0] {
        let (listed, found, left) = checked(&f.0, &paths, limits(entries), false);
        assert_eq!(listed, entries, "more entries listed than the check had");
        assert_eq!(found.1, limited);
        // The first path had the check to itself; the second only what
        // the first left of it, so a check of its own may finish it.
        assert_eq!(left.cut_short, [f.0.join(paths[0])]);
        assert_eq!(left.out_of_budget, [f.0.join(paths[1])]);
        assert!(left.cancelled.is_empty());
    }
    // More names than any scan lists of one folder: said as a scan says
    // it, and nothing a full pass would finish.
    for n in 0..10_000 {
        fs::write(f.0.join(known).join(format!("wide-{n:05}")), "").unwrap();
    }
    let (listed, found, left) = checked(&f.0, &paths[..1], limits(20_000), false);
    assert_eq!((listed, found), (10_000, (vec![], limited)));
    assert_eq!(left, Unreached::default());
}

#[test]
fn a_change_is_not_finished_while_a_link_that_may_lead_to_it_was_not_looked_for() {
    let f = Fixture::new("links-unfinished");
    let (_, known) = linked_session(&f.0);
    std::os::unix::fs::symlink(f.0.join("elsewhere"), f.0.join("link")).unwrap();
    let unrelated = "build/node_modules/pkg/data.json";
    // Out of time before the first path: nothing says where the links in
    // the folder lead, so a path no rule reads may be one they lead to.
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let paths = [unrelated, "gone.json", "link"];
    let (listed, found, left) = checked(&f.0, &paths, none, false);
    assert_eq!(listed, 0);
    let gaps = [known, unrelated].map(|p| (format!("~/{p}"), "scan-limit"));
    assert_eq!(found, (vec![], gaps.to_vec()));
    assert_eq!(left.out_of_budget, [f.0.join(unrelated)]);
    assert!(left.cancelled.is_empty() && left.cut_short.is_empty());
    // Cancelled while the folder itself was read, before any path asked
    // where its links lead: the same for the paths after it.
    let paths = [known, "elsewhere/session.json", unrelated, "gone.json"].map(|p| f.0.join(p));
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    let digest = move |_: &str, _: &[u8], _: bool| {
        stop.store(true, Ordering::SeqCst);
        "synthetic-digest".to_string()
    };
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, digest);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(left.cancelled, paths[..3]);
    assert!(left.out_of_budget.is_empty() && left.cut_short.is_empty());
    // With no known folder there, no link leads anywhere, and a stopped
    // check says so only of what it would have read: not of a path no
    // rule reads.
    let bare = Fixture::new("links-none");
    put(&bare.0, unrelated, b"{}");
    put(&bare.0, "project/.git/config", b"[core]\n\tbare = false\n");
    put(&bare.0, "project/.git/index", b"synthetic");
    for (path, said) in [
        ("project/.git/config", 1),
        ("project/.git", 1),
        ("project/.git/index", 0),
        (unrelated, 0),
    ] {
        let (listed, found, left) = checked(&bare.0, &[path], none, false);
        assert_eq!((listed, found.1.len()), (0, said), "{path}");
        assert_eq!(left.out_of_budget.len(), said, "{path}");
    }
}

/// What is found, as rule and place.
type Found = Vec<(&'static str, String)>;

/// A home with two browsers. The first has two profiles with saved
/// sign-ins and a wallet extension's storage in one of them; the other
/// has the wallet's storage in its one profile. Returns each browser's
/// folder, what a scan finds in the first, and what it finds in both.
fn two_browsers(home: &Path) -> ([&'static str; 2], [Found; 2]) {
    let logins = crate::rules::browser::CHROMIUM_LOGINS.samples[0].0;
    let browsers = [
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Chromium",
    ];
    let store = "Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn";
    let stores = [
        format!("{}/Profile 1/{store}", browsers[0]),
        format!("{}/Default/{store}", browsers[1]),
    ];
    let saved = ["Profile 1", "Profile 2"].map(|p| format!("{}/{p}/Login Data", browsers[0]));
    for database in &saved {
        put(home, database, logins);
    }
    for store in &stores {
        fs::create_dir_all(home.join(store)).unwrap();
    }
    let [first, second] = saved.map(|p| ("browser.chromium.saved-logins", format!("~/{p}")));
    let [wallet, other] = stores.map(|p| ("wallet.extension.vault", format!("~/{p}")));
    let one = vec![first, second, wallet];
    let mut both = one.clone();
    both.push(other);
    both.sort();
    (browsers, [one, both])
}

/// For a browser's folder that changed, or a folder above it, a check
/// listed every browser's folder for the extensions in its profiles,
/// 10,000 names of each, whatever it was given to spend and also once
/// it had been stopped, and then looked in every profile listed.
#[test]
fn a_stopped_change_check_lists_no_browser_folder_for_its_profiles() {
    let f = Fixture::new("profiles-stopped");
    let ([chrome, other], [found, both]) = two_browsers(&f.0);
    let above = "Library/Application Support";
    assert_eq!(full(&f.0), (both.clone(), vec![]));
    // Not stopped, the changed browser's folder is listed once for
    // every rule that reads its profiles, and then walked: 2 names and
    // 6. The other browser's is listed only for a link that leads to
    // the change, its 1 name for each of the 3 files rules read in a
    // profile, and nothing is looked for in it.
    let (listed, saw, left) = checked(&f.0, &[chrome], limits(1000), false);
    assert_eq!((listed, saw), (11, (found, vec![])));
    assert_eq!(left, Unreached::default());
    // Above them both, what a scan finds in each.
    let (_, saw, left) = checked(&f.0, &[above], limits(1000), false);
    assert_eq!(saw, (both, vec![]));
    assert_eq!(left, Unreached::default());
    // Cancelled, nothing is listed and nothing read. The browser's
    // folder is said not to have been looked at, once, and the change
    // is still to be checked. So is the other's: a link in it may lead
    // to the change.
    let unread = |dir: &str| (format!("~/{dir}"), "scan-limit");
    let stopped = (vec![], vec![unread(chrome), unread(other)]);
    let (listed, saw, left) = checked(&f.0, &[chrome], limits(1000), true);
    assert_eq!(listed, 0, "a folder was listed after the cancel");
    assert_eq!(saw, stopped);
    assert_eq!(left.cancelled, [f.0.join(chrome)]);
    assert!(left.out_of_budget.is_empty() && left.cut_short.is_empty());
    // Out of time, the same of each browser's folder that is there.
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let (listed, saw, left) = checked(&f.0, &[above], none, false);
    assert_eq!(listed, 0, "a folder was listed after the time was up");
    assert_eq!(saw, stopped);
    assert_eq!(left.out_of_budget, [f.0.join(above)]);
    assert!(left.cancelled.is_empty() && left.cut_short.is_empty());
    // Cancelled while the first thing found is reported: no profile
    // after that one is looked in, and the folder says so, once.
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    let digest = move |_: &str, _: &[u8], _: bool| {
        stop.store(true, Ordering::SeqCst);
        "synthetic-digest".to_string()
    };
    let paths = [f.0.join(chrome)];
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, digest);
    let (found, gaps) = seen(r);
    assert_eq!((found.len(), gaps), (1, stopped.1));
    assert_eq!(left.cancelled, paths);
    assert!(left.out_of_budget.is_empty() && left.cut_short.is_empty());
}

#[test]
fn a_browser_folder_is_listed_out_of_the_entries_a_change_check_may_list() {
    let f = Fixture::new("profiles-budget");
    let ([chrome, other], [found, _]) = two_browsers(&f.0);
    let above = "Library/Application Support";
    for n in 0..40 {
        fs::create_dir(f.0.join(chrome).join(format!("Guest {n:02}"))).unwrap();
    }
    let limited = |dir: &str| (format!("~/{dir}"), "scan-limit");
    // With entries enough for it, the folder is listed in full, once
    // for its profiles, and then walked: 42 names and 46. The other 3
    // are the other browser's, looked at for a link that leads here.
    let (listed, saw, left) = checked(&f.0, &[chrome], limits(1000), false);
    assert_eq!((listed, saw), (91, (found, vec![])));
    assert_eq!(left, Unreached::default());
    // With fewer, no more of it than those. A profile past them may
    // hold what a rule names, so the folder is a gap, said once, and
    // the change is not finished. Nor was the other browser's folder
    // looked at for a link that leads here.
    for entries in [5, 0] {
        let (listed, saw, left) = checked(&f.0, &[chrome], limits(entries), false);
        assert_eq!(listed, entries, "more entries listed than the check had");
        assert_eq!(saw.1, [chrome, other].map(limited));
        assert_eq!(left.cut_short, [f.0.join(chrome)]);
        assert!(left.cancelled.is_empty() && left.out_of_budget.is_empty());
    }
    // The same above two browsers: one check's entries for them both.
    let (listed, saw, left) = checked(&f.0, &[above], limits(5), false);
    assert_eq!(listed, 5, "more entries listed than the check had");
    assert_eq!(saw.1, [chrome, other, above].map(limited));
    assert_eq!(left.cut_short, [f.0.join(above)]);
    assert!(left.cancelled.is_empty() && left.out_of_budget.is_empty());
    // More names than any scan lists of one folder: said as a scan says
    // it, once, though the listing for the profiles and the walk both
    // reach it, and nothing a full pass would finish.
    for n in 0..10_000 {
        fs::write(f.0.join(chrome).join(format!("wide-{n:05}")), "").unwrap();
    }
    let (listed, saw, left) = checked(&f.0, &[chrome], limits(100_000), false);
    assert!((20_000..100_000).contains(&listed), "{listed}");
    assert_eq!(saw.1, [limited(chrome)]);
    assert_eq!(left, Unreached::default());
}

/// The helper is told of every change under the home, also in the stores
/// macOS keeps for its own apps. Reading one there makes macOS ask the
/// person for their contacts or photos with nobody at the window.
#[test]
fn a_change_in_a_store_macos_guards_is_not_read() {
    let f = Fixture::new("changed-guarded");
    let cancel = || Arc::new(AtomicBool::new(false));
    let stores = [
        "Library/Calendars/a",
        "Library/Application Support/AddressBook/Metadata",
        "Library/Reminders/Container_v1",
        "Library/Photos/Libraries/Syndication.photoslibrary/database",
        "Pictures/Photos Library.photoslibrary/database",
    ];
    for store in stores {
        files(&f.0.join(store), 0);
        fs::write(
            f.0.join(store).join("export.csv"),
            "url,username,password\n",
        )
        .unwrap();
    }
    files(&f.0.join("Library/Preferences"), 0);
    for name in ["com.apple.AddressBook.plist", "com.example.plist"] {
        let settings = f.0.join("Library/Preferences").join(name);
        fs::write(settings, "url,username,password\n").unwrap();
    }
    let check = |path: &str| {
        let changed = [f.0.join(path)];
        let r = Scan::changed(&f.0, &[], &changed, limits(1000), cancel(), digest).0;
        let mut found: Vec<_> = r.findings.into_iter().map(|x| x.path).collect();
        found.sort();
        found
    };
    for store in stores {
        assert!(check(&format!("{store}/export.csv")).is_empty(), "{store}");
        assert!(check(store).is_empty(), "{store}");
    }
    assert!(check("Library/Preferences/com.apple.AddressBook.plist").is_empty());
    // The folders around them are read as before.
    let beside = ["~/Library/Preferences/com.example.plist"];
    assert_eq!(check("Library/Preferences/com.example.plist"), beside);
    assert_eq!(check("Library"), beside);
    assert_eq!(check("Pictures"), [""; 0]);
}

/// Listing other apps' data or the TV app's media makes macOS ask the person
/// mid-scan, or, from the helper, with nobody at the window. No rule reads
/// them. A known location inside one is still read.
#[test]
fn other_apps_data_and_media_stores_are_not_entered() {
    let f = Fixture::new("app-data-stores");
    let stores = [
        "Library/Group Containers/243LU875E5.groups.com.apple.podcasts",
        "Library/Containers/com.apple.weather.widget/Data",
        "Movies/TV/TV Library.tvlibrary",
        "Music/Music/Media.localized",
    ];
    for store in stores {
        files(&f.0.join(store), 0);
        fs::write(
            f.0.join(store).join("export.csv"),
            "url,username,password\n",
        )
        .unwrap();
    }
    files(&f.0.join("Library/Preferences"), 0);
    let tv = f.0.join("Library/Preferences/com.apple.TV.plist");
    fs::write(&tv, "url,username,password\n").unwrap();
    let music = f.0.join("Library/Preferences/com.apple.Music.plist");
    fs::write(&music, "url,username,password\n").unwrap();
    let telegram = "Library/Containers/org.telegram.desktop/Data/Library/Application Support/Telegram Desktop/tdata";
    files(&f.0.join(telegram), 0);
    fs::write(f.0.join(telegram).join("key_datas"), "synthetic-only-value").unwrap();
    let scan = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(paths(&scan), [format!("~/{telegram}/key_datas")]);
    let cancel = || Arc::new(AtomicBool::new(false));
    let changed = |p: PathBuf| Scan::changed(&f.0, &[], &[p], limits(1000), cancel(), digest).0;
    for store in stores {
        assert!(
            changed(f.0.join(store).join("export.csv"))
                .findings
                .is_empty(),
            "{store}"
        );
    }
    assert!(changed(tv).findings.is_empty());
    assert!(changed(music).findings.is_empty());
}

/// macOS refuses these to a program without Full Disk Access, which Loose
/// Keys never asks for, so each was a gap after every scan and hid the gaps
/// nobody expected. They are left out and said to be; a folder not listed
/// is still a gap.
#[test]
fn app_data_macos_protects_is_neither_read_nor_a_gap() {
    use std::os::unix::fs::PermissionsExt;
    let protected = [
        "Library/Mail",
        "Library/Messages",
        "Library/Safari",
        "Library/Cookies",
        "Library/HomeKit",
        "Library/IdentityServices",
        "Library/Suggestions",
        "Library/Biome",
        "Library/PersonalizationPortrait",
        "Library/Accounts",
        "Library/Sharing",
        "Library/Shortcuts",
        "Library/StatusKit",
        "Library/CoreFollowUp",
        "Library/DuetExpertCenter",
        "Library/Metadata/CoreSpotlight",
        "Library/Metadata/com.apple.IntelligentSuggestions",
        "Library/Assistant/SiriVocabulary",
        "Library/Application Support/CallHistoryDB",
        "Library/Application Support/CallHistoryTransactions",
        "Library/Application Support/Knowledge",
        "Library/Application Support/com.apple.TCC",
        "Library/Application Support/MobileSync",
        "Library/Application Support/com.apple.sharedfilelist",
        "Library/Application Support/com.apple.avfoundation/Frecents",
        "Library/Application Support/FileProvider",
        "Library/Application Support/CloudDocs/session/db",
        "Library/Application Support/FaceTime",
        "Library/DoNotDisturb",
        "Library/Trial",
        "Library/AppleMediaServices",
        "Library/IntelligencePlatform",
        "Library/com.apple.aiml.instrumentation",
        "Library/Weather",
        "Library/Daemon Containers",
        "Library/Application Support/DifferentialPrivacy",
        "Library/ContainerManager",
        "Library/WebDriver",
        ".Trash",
        "Library/Autosave Information",
    ];
    // No known location is inside one, so leaving them out hides none.
    for rule in RULES {
        for target in rule.targets {
            let at = match *target {
                Target::File(p)
                | Target::Dir(p)
                | Target::Tree(p)
                | Target::Each(p, _)
                | Target::Present(p, _) => p,
                _ => continue,
            };
            for folder in protected {
                assert!(!Path::new(at).starts_with(folder), "{}: {at}", rule.id);
            }
        }
    }
    for browser in CHROMIUM {
        for folder in protected {
            assert!(!Path::new(browser).starts_with(folder), "{browser}");
        }
    }
    let f = Fixture::new("protected-app-data");
    let locked: Vec<_> = protected
        .iter()
        .chain(["locked"].iter())
        .map(|p| f.0.join(p))
        .collect();
    let lock = |mode| {
        for dir in &locked {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    for dir in &locked {
        files(dir, 0);
        fs::write(dir.join("export.csv"), "url,username,password\n").unwrap();
    }
    let cancel = || Arc::new(AtomicBool::new(false));
    lock(0o000);
    let scanned = full(&f.0);
    let mut swept = (Vec::new(), Vec::new());
    let mut resume = None;
    loop {
        let (r, pending) = Scan::sweep(&f.0, &[], resume, limits(100_000), cancel(), digest);
        let (found, gaps) = seen(r);
        swept.0.extend(found);
        swept.1.extend(gaps);
        if pending.is_empty() {
            break;
        }
        resume = Some(pending);
    }
    let changed: Vec<_> = protected
        .iter()
        .map(|p| (p, change(&f.0, &[], &format!("{p}/export.csv"))))
        .collect();
    let unlisted = change(&f.0, &[], "locked");
    lock(0o700);
    let expected = [("~/locked".to_string(), "permission-denied")];
    for ((found, gaps), check) in [(scanned, "scan"), (swept, "sweep"), (unlisted, "change")] {
        assert!(found.is_empty(), "{check}: {found:?}");
        assert_eq!(gaps, expected, "{check}");
    }
    for (p, (found, gaps)) in changed {
        assert!(
            found.is_empty() && gaps.is_empty(),
            "{p}: {found:?} {gaps:?}"
        );
    }
    assert!(report::LIMITATIONS
        .contains("app data macOS protects, the Trash and unsaved document autosaves"));
}

/// Messages' and Home's settings files, which macOS refuses as it does their
/// apps' data, are passed by; a refused settings file beside them is a gap.
#[test]
fn messages_and_home_settings_macos_protects_are_not_a_gap() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("protected-settings");
    let settings = f.0.join("Library/Preferences");
    files(&settings, 0);
    let names = [
        "com.apple.MobileSMS.plist",
        "com.apple.madrid.plist",
        "com.apple.homed.plist",
        "com.apple.homed.notbackedup.plist",
        "com.example.locked.plist",
    ];
    let lock = |mode| {
        for name in names {
            fs::set_permissions(settings.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    for name in names {
        fs::write(settings.join(name), "url,username,password\n").unwrap();
    }
    lock(0o000);
    let scanned = full(&f.0);
    let changed = change(&f.0, &[], "Library/Preferences/com.apple.madrid.plist");
    lock(0o600);
    let expected = [(
        "~/Library/Preferences/com.example.locked.plist".to_string(),
        "permission-denied",
    )];
    assert!(scanned.0.is_empty(), "{:?}", scanned.0);
    assert_eq!(scanned.1, expected);
    assert!(changed.0.is_empty() && changed.1.is_empty(), "{changed:?}");
}

/// A place an older build's pass saved as refused, which this build no
/// longer tries: a folder left out, or a settings file passed by. A refused
/// file inside a left-out folder, as a known location is, still counts.
#[test]
fn places_this_build_does_not_try_are_known() {
    assert!(super::not_tried(Path::new("Library/Accounts")));
    assert!(super::not_tried(Path::new("Library/WebDriver")));
    assert!(super::not_tried(Path::new(
        "Library/Preferences/com.apple.madrid.plist"
    )));
    assert!(!super::not_tried(Path::new("Library/AccountsArchive")));
    assert!(!super::not_tried(Path::new("Library/Accounts/inside.json")));
    assert!(!super::not_tried(Path::new("project/.git/config")));
    assert!(super::not_tried(Path::new(".Trash")));
    assert!(!super::not_tried(Path::new("Library/Mobile Documents")));
}

#[test]
fn a_changed_repository_config_is_checked_and_the_rest_of_git_is_not() {
    let f = Fixture::new("repo-changed");
    let cancel = || Arc::new(AtomicBool::new(false));
    let git = f.0.join("project/.git");
    fs::create_dir_all(&git).unwrap();
    fs::write(
        git.join("config"),
        "[remote \"origin\"]\n\turl = https://fixture:synthetic-only@git.example.invalid/p.git\n",
    )
    .unwrap();
    fs::write(git.join("export.csv"), "url,username,password\n").unwrap();
    let check = |skip: &[PathBuf], path: &str| {
        let changed = [f.0.join(path)];
        let r = Scan::changed(&f.0, skip, &changed, limits(1000), cancel(), digest).0;
        r.findings.into_iter().map(|x| x.path).collect::<Vec<_>>()
    };
    // The file itself, its folder, and the repository around it.
    for path in ["project/.git/config", "project/.git", "project"] {
        assert_eq!(check(&[], path), ["~/project/.git/config"], "{path}");
    }
    // Nothing else in the folder is read, and a skipped repository is left alone.
    assert!(check(&[], "project/.git/export.csv").is_empty());
    assert!(check(&[f.0.join("project")], "project/.git/config").is_empty());
    // A repository inside an excluded folder is not reached by a full scan
    // either, so a change there is not checked.
    fs::create_dir_all(f.0.join("node_modules/pkg")).unwrap();
    fs::rename(&git, f.0.join("node_modules/pkg/.git")).unwrap();
    assert!(check(&[], "node_modules/pkg/.git/config").is_empty());
}

#[test]
fn a_change_is_checked_wherever_a_full_scan_reads() {
    let f = Fixture::new("changed-known");
    let cancel = || Arc::new(AtomicBool::new(false));
    // A home whose own path has a name that discovery passes over.
    let home = f.0.join("vendor");
    let token = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    // A token past the first 4 KiB, as in an agent's session record.
    let record = format!(
        "{}{{\"out\":\"{token}\"}}\n",
        "{\"type\":\"filler\"}\n".repeat(400)
    );
    for dir in [
        ".cache/huggingface",
        ".claude/projects/p",
        ".claude/plugins/x",
        "Library/Caches/claude-cli-nodejs/p",
    ] {
        fs::create_dir_all(home.join(dir)).unwrap();
    }
    fs::write(home.join(".npmrc"), "_authToken=synthetic-only\n").unwrap();
    fs::write(home.join(".cache/huggingface/token"), &token).unwrap();
    fs::write(home.join(".claude/projects/p/s.jsonl"), &record).unwrap();
    fs::write(home.join(".claude/plugins/x/s.jsonl"), &record).unwrap();
    fs::write(
        home.join("Library/Caches/claude-cli-nodejs/p/mcp.log"),
        &record,
    )
    .unwrap();
    let check = |path: &str| {
        let changed = [home.join(path)];
        let r = Scan::changed(&home, &[], &changed, limits(1000), cancel(), digest).0;
        let mut found: Vec<_> = r.findings.into_iter().map(|x| x.path).collect();
        found.sort();
        found
    };
    // Known locations, also inside a folder that discovery passes over.
    assert_eq!(check(".npmrc"), ["~/.npmrc"]);
    let cached = ["~/.cache/huggingface/token"];
    assert_eq!(check(".cache/huggingface/token"), cached);
    assert_eq!(check(".cache"), cached);
    let log = ["~/Library/Caches/claude-cli-nodejs/p/mcp.log"];
    assert_eq!(check("Library/Caches/claude-cli-nodejs/p/mcp.log"), log);
    assert_eq!(check("Library/Caches/claude-cli-nodejs/p"), log);
    // A folder of records that was moved in is read in full, like its files.
    let records = ["~/.claude/projects/p/s.jsonl"];
    assert_eq!(check(".claude/projects/p/s.jsonl"), records);
    assert_eq!(check(".claude/projects/p"), records);
    assert_eq!(check(".claude/projects"), records);
    // An agent's folder that is a link is read where it really is, and a
    // change is reported there.
    put(&home, "dotfiles/codex/sessions/s.jsonl", record.as_bytes());
    std::os::unix::fs::symlink(home.join("dotfiles/codex"), home.join(".codex")).unwrap();
    let linked = ["~/dotfiles/codex/sessions/s.jsonl"];
    assert_eq!(check("dotfiles/codex/sessions/s.jsonl"), linked);
    assert_eq!(check("dotfiles/codex/sessions"), linked);
    // Also when the change is reported for a folder above where it is.
    assert_eq!(check("dotfiles"), linked);
    // A known folder that is a link, the same.
    put(
        &home,
        "keys/zsh/a.history",
        b"export API_TOKEN=synthetic-only-value\n",
    );
    std::os::unix::fs::symlink(home.join("keys/zsh"), home.join(".zsh_sessions")).unwrap();
    let history = ["~/keys/zsh/a.history"];
    assert_eq!(check("keys/zsh/a.history"), history);
    assert_eq!(check("keys/zsh"), history);
    assert_eq!(check("keys"), history);
    // What a full scan leaves unread in an agent's folder stays unread.
    assert!(check(".claude/plugins/x/s.jsonl").is_empty());
    assert!(check(".claude/plugins/x").is_empty());
    // A record that is gone is not read, however deep it was.
    let gone = format!(".claude/{}gone.jsonl", "d/".repeat(18));
    let r = Scan::changed(
        &home,
        &[],
        &[home.join(gone)],
        limits(1000),
        cancel(),
        digest,
    )
    .0;
    assert!(r.findings.is_empty() && r.not_checked.is_empty());
    // Out of time, a check says so of what it would have read. This home
    // has a known folder, and the check did not look at where the links
    // in it lead. One may lead to a file no rule names, so that is said
    // of the folder and of such a file too. In a home with no known
    // folder nothing is said of one: see
    // `a_change_is_not_finished_while_a_link_that_may_lead_to_it_was_not_looked_for`.
    put(&home, "project/.git/config", b"[core]\n\tbare = false\n");
    put(&home, "project/.git/index", b"synthetic");
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let unread = |path: &str| {
        let r = Scan::changed(&home, &[], &[home.join(path)], none, cancel(), digest).0;
        let gaps = r.not_checked.into_iter().map(|g| g.path);
        gaps.collect::<Vec<_>>()
    };
    for path in ["project/.git/config", "project/.git", "project/.git/index"] {
        let said = ["~/keys/zsh".to_string(), format!("~/{path}")];
        assert_eq!(unread(path), said);
    }
    // A wallet extension is its storage folder in a browser profile, not
    // any folder that has the extension's name.
    let id = "nkbihfbeogaeaoehlefnkodbefgpgknn";
    let chrome = "Library/Application Support/Google/Chrome/Default";
    let stored = format!("{chrome}/Local Extension Settings/{id}");
    let program = format!("{chrome}/Extensions/{id}");
    let elsewhere = format!("Downloads/{id}");
    for dir in [&stored, &program, &elsewhere] {
        fs::create_dir_all(home.join(dir)).unwrap();
    }
    assert_eq!(check(&stored), [format!("~/{stored}")]);
    assert!(check(&program).is_empty());
    assert!(check(&elsewhere).is_empty());

    let full = Scan::report_controlled(&home, &[], &[], cancel(), digest, |_| {});
    let mut found: Vec<_> = full.findings.into_iter().map(|x| x.path).collect();
    found.sort();
    assert_eq!(
        found,
        [
            cached[0],
            records[0],
            "~/.npmrc",
            format!("~/{stored}").as_str(),
            log[0],
            linked[0],
            history[0],
        ],
        "the full scan finds the same places"
    );
}

#[test]
fn more_different_tokens_than_a_record_keeps_is_said() {
    // A record lists 50 different tokens. One more is a limit reached,
    // and a limit that is reached is reported, not passed over.
    let f = Fixture::new("records-many");
    let tokens = |count: usize| -> String {
        (0..count)
            .map(|n| format!("{{\"out\":\"gh{}_abcdeABCDE{n:026}\"}}\n", "p"))
            .collect()
    };
    put(
        &f.0,
        ".claude/full/s.jsonl",
        format!("{}{}", record("none"), tokens(50)).as_bytes(),
    );
    put(
        &f.0,
        ".claude/over/s.jsonl",
        format!("{}{}", record("none"), tokens(60)).as_bytes(),
    );
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let kept = |name: &str| s.findings.iter().filter(|x| x.path.contains(name)).count();
    assert_eq!((kept("full"), kept("over")), (50, 50));
    let gaps: Vec<_> = s
        .not_checked
        .iter()
        .map(|g| (g.path.as_str(), g.reason))
        .collect();
    assert_eq!(gaps, [("~/.claude/over/s.jsonl", "scan-limit")]);
}

#[test]
fn two_tokens_of_one_kind_in_a_record_are_two_findings_wherever_they_sit() {
    let f = Fixture::new("records-same-kind");
    let one = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    let two = format!("AK{}{}", "IA", "QRSTUVWXYZ234567");
    // On one line, as a record keeps what a command printed.
    let line = format!("{{\"out\":\"[a]\\nid = {one}\\n[b]\\nid = {two}\\n\"}}\n");
    put(
        &f.0,
        ".claude/projects/p/s.jsonl",
        format!("{}{line}", record("no token here")).as_bytes(),
    );
    // In a file that is not text, where no hit has a line.
    let mut store = vec![0u8; 8192];
    store.extend(format!("\n{one}\n\x00\n{two}\n").bytes());
    put(&f.0, ".claude/projects/p/state.db", &store);
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let records = |name: &str| {
        s.findings
            .iter()
            .filter(|x| x.rule == "secret.agent-record" && x.path.ends_with(name))
            .count()
    };
    assert_eq!((records("s.jsonl"), records("state.db")), (2, 2));
}

#[test]
fn a_pass_cut_before_the_trees_lists_only_the_ones_that_are_there() {
    let f = Fixture::new("trees-there");
    put(&f.0, ".claude/projects/p/s.jsonl", b"{}\n");
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let (r, left) = Scan::sweep(&f.0, &[], None, none, cancel, digest);
    let records = left
        .iter()
        .filter(|step| matches!(step, Step::Records { .. }));
    assert_eq!(records.count(), 1, "{left:?}");
    // And nothing is said to be unread in a folder that does not exist.
    let gaps: Vec<_> = r.not_checked.iter().map(|g| g.path.as_str()).collect();
    assert_eq!(gaps, ["~/.claude", "~/"]);
}

#[test]
fn a_long_line_is_not_cut_inside_a_colour_code() {
    // "[1;32m" before a token marks where the token starts. Cut after its
    // "[" or ";", the rest of the code would read as part of a word.
    let f = Fixture::new("long-line-colour");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let coloured = format!("\\u001b[1;32m{token}\\");
    let mut line = vec![b'x'; 6 * 1024 * 1024];
    let at = 5 * 1024 * 1024 - 200;
    line[at..at + coloured.len()].copy_from_slice(coloured.as_bytes());
    put(&f.0, ".claude/projects/p/s.json", &line);
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(s.findings.len(), 1);
}

#[test]
fn a_stopped_change_check_says_which_paths_it_did_not_reach() {
    let f = Fixture::new("changed-unreached");
    put(&f.0, ".npmrc", b"_authToken=synthetic-only\n");
    put(&f.0, "a/export.csv", b"url,username,password\n");
    put(
        &f.0,
        "node_modules/pkg/export.csv",
        b"url,username,password\n",
    );
    // Known places in folders discovery passes over would be read too. A
    // link would not, nor a file in such a folder that no rule knows.
    put(&f.0, ".cache/huggingface/token", b"synthetic");
    put(
        &f.0,
        "Library/Caches/claude-cli-nodejs/p/mcp.log",
        b"synthetic",
    );
    std::os::unix::fs::symlink(f.0.join("a/export.csv"), f.0.join("a/link")).unwrap();
    let paths = [
        ".npmrc",
        "a/export.csv",
        ".cache/huggingface/token",
        "Library/Caches/claude-cli-nodejs/p/mcp.log",
        "node_modules/pkg/export.csv",
        "a/link",
    ]
    .map(|p| f.0.join(p));
    let run = |limits: Limits, stop_at_first_finding: bool| {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = stop_at_first_finding.then(|| cancel.clone());
        let digest = move |_: &str, _: &[u8], _: bool| {
            if let Some(stop) = &stop {
                stop.store(true, Ordering::SeqCst);
            }
            "synthetic-digest".to_string()
        };
        Scan::changed(&f.0, &[], &paths, limits, cancel, digest).1
    };
    // Finished: nothing is left over.
    assert_eq!(run(limits(1000), false), Unreached::default());
    // Out of time before the first: all that it would have read.
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let left = run(none, false);
    assert_eq!(left.out_of_budget, paths[..4]);
    assert!(left.cancelled.is_empty());
    // Cancelled while the first was checked, with other rules still to
    // read it: that one and the ones after it.
    let left = run(limits(1000), true);
    assert_eq!(left.cancelled, paths[..4]);
    assert!(left.out_of_budget.is_empty() && left.cut_short.is_empty());
}

#[test]
fn a_known_folder_cut_short_by_a_cancel_is_read_again() {
    // Terminal's per-window histories: one folder, checked as one place.
    let f = Fixture::new("known-cut");
    for name in ["a.history", "b.history", "c.history"] {
        put(
            &f.0,
            &format!(".zsh_sessions/{name}"),
            b"export API_TOKEN=synthetic-only-value\n",
        );
    }
    let mut found = HashSet::new();
    let mut pending = None;
    for slice in 0.. {
        // The Mac goes to sleep while the first file is being recorded.
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = (slice == 0).then(|| cancel.clone());
        let digest = move |_: &str, _: &[u8], _: bool| {
            if let Some(stop) = &stop {
                stop.store(true, Ordering::SeqCst);
            }
            "synthetic-digest".to_string()
        };
        let (r, left) = Scan::sweep(&f.0, &[], pending, limits(1000), cancel, digest);
        found.extend(r.findings.into_iter().map(|x| x.path));
        if left.is_empty() {
            break;
        }
        pending = Some(left);
        assert!(slice < 50, "the pass did not end");
    }
    assert_eq!(found.len(), 3, "{found:?}");
}

#[test]
fn a_recheck_of_a_linked_file_tries_every_form_of_its_rule() {
    // A shell file kept elsewhere under a name another form reads.
    let f = Fixture::new("recheck-linked");
    put(
        &f.0,
        "dotfiles/zsh/local.env",
        b"NAME_TOKEN=synthetic-only-value && make deploy\n",
    );
    let real = f.0.join("dotfiles/zsh/local.env");
    std::os::unix::fs::symlink(&real, f.0.join(".zshrc")).unwrap();
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(paths(&s), ["~/dotfiles/zsh/local.env"]);
    // Still there, so not to be marked fixed.
    let still = recheck("secret.env-assignment", &real, &f.0, None).unwrap();
    assert_eq!(still, [Some("NAME_TOKEN".to_string())]);

    // A settings file kept elsewhere: read as JSON, and not known to be
    // fixed when it stops being JSON with its secret still inside.
    let mcp = "dev.mcp.inline-secret";
    let settings = "{\"context_servers\": {\"fixture\": {\"command\": \"npx\", \"env\": {\"FIXTURE_TOKEN\": \"synthetic-only-value\"}}}}";
    put(&f.0, "dotfiles/zed.json", settings.as_bytes());
    let zed = f.0.join("dotfiles/zed.json");
    fs::create_dir_all(f.0.join(".config/zed")).unwrap();
    std::os::unix::fs::symlink(&zed, f.0.join(".config/zed/settings.json")).unwrap();
    assert_eq!(
        recheck(mcp, &zed, &f.0, None),
        Some(vec![Some("server fixture".to_string())])
    );
    put(
        &f.0,
        "dotfiles/zed.json",
        &settings.as_bytes()[..settings.len() - 1],
    );
    assert_eq!(recheck(mcp, &zed, &f.0, None), None);
    // Continue's YAML behind a linked folder is read as YAML, and is
    // fixed when its key is gone.
    put(
        &f.0,
        "dotfiles/continue/config.yaml",
        b"models:\n  - name: fixture\n    apiKey: synthetic-only-value\n",
    );
    std::os::unix::fs::symlink(f.0.join("dotfiles/continue"), f.0.join(".continue")).unwrap();
    let yaml = f.0.join("dotfiles/continue/config.yaml");
    assert_eq!(
        recheck(mcp, &yaml, &f.0, None),
        Some(vec![Some("apiKey".to_string())])
    );
    put(
        &f.0,
        "dotfiles/continue/config.yaml",
        b"models:\n  - name: fixture\n",
    );
    assert_eq!(recheck(mcp, &yaml, &f.0, None), Some(vec![]));
}

#[test]
fn a_recheck_reads_a_settings_file_as_a_settings_file() {
    // The advice followed: the value is now a reference with a blank in
    // it, which only a shell would take the first word of.
    let f = Fixture::new("recheck-env");
    let env = f.0.join("project/.env");
    put(&f.0, "project/.env", b"DB_PASSWORD=synthetic-only-value\n");
    let rule = "secret.env-assignment";
    assert_eq!(
        recheck(rule, &env, &f.0, None),
        Some(vec![Some("DB_PASSWORD".to_string())])
    );
    put(
        &f.0,
        "project/.env",
        b"DB_PASSWORD=op://Private/Shop DB/password\n",
    );
    assert_eq!(recheck(rule, &env, &f.0, None), Some(vec![]));
}

#[test]
fn a_recheck_reads_a_file_as_the_rule_that_names_it() {
    // Two forms of one kind of finding: JSON settings and Continue's YAML.
    let f = Fixture::new("recheck-forms");
    let rule = "dev.mcp.inline-secret";
    let yaml = f.0.join(".continue/config.yaml");
    put(
        &f.0,
        ".continue/config.yaml",
        b"models:\n  - name: fixture\n    apiKey: synthetic-only-value\n",
    );
    assert_eq!(
        recheck(rule, &yaml, &f.0, None),
        Some(vec![Some("apiKey".to_string())])
    );
    // Fixed: the key is now a reference.
    put(
        &f.0,
        ".continue/config.yaml",
        b"models:\n  - name: fixture\n    apiKey: ${{ secrets.FIXTURE_KEY }}\n",
    );
    assert_eq!(recheck(rule, &yaml, &f.0, None), Some(vec![]));
    // A JSON settings file that cannot be read as JSON is not known to
    // be fixed, though the YAML form could make something of its text.
    put(
        &f.0,
        ".cursor/mcp.json",
        b"{\"mcpServers\": {\"fixture\": {\"env\": {\"FIXTURE_API_KEY\": \"synthetic-only-value\"}}}\n",
    );
    assert_eq!(
        recheck(rule, &f.0.join(".cursor/mcp.json"), &f.0, None),
        None
    );
}

#[test]
fn recheck_of_replaced_discovered_kubeconfig_gcp_and_bitwarden_resolves() {
    let f = Fixture::new("recheck-discovery-candidate");
    put(
        &f.0,
        "Downloads/k8s.yaml",
        b"apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers: []\n      token: synthetic-only\n",
    );
    assert_eq!(
        recheck(
            "dev.kube.inline-credentials",
            &f.0.join("Downloads/k8s.yaml"),
            &f.0,
            None,
        ),
        Some(vec![])
    );

    put(
        &f.0,
        "Downloads/k8s.json",
        b"{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"verb\":\"get\"}\n{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"verb\":\"list\"}\n",
    );
    assert_eq!(
        recheck(
            "dev.kube.inline-credentials",
            &f.0.join("Downloads/k8s.json"),
            &f.0,
            None,
        ),
        Some(vec![])
    );

    put(&f.0, "Downloads/sa.json", b"removed\n");
    assert_eq!(
        recheck(
            "dev.gcp.service-account-key",
            &f.0.join("Downloads/sa.json"),
            &f.0,
            None,
        ),
        Some(vec![])
    );

    put(&f.0, "Downloads/bw.json", b"removed\n");
    assert_eq!(
        recheck(
            "export.password-bitwarden-json",
            &f.0.join("Downloads/bw.json"),
            &f.0,
            None,
        ),
        Some(vec![])
    );
}

#[test]
fn recheck_of_envrc_and_discovered_kubeconfig_does_not_duplicate_hits() {
    let f = Fixture::new("recheck-no-duplicate-forms");
    put(&f.0, "proj/.envrc", b"API_TOKEN=synthetic-only-value\n");
    assert_eq!(
        recheck(
            "secret.env-assignment",
            &f.0.join("proj/.envrc"),
            &f.0,
            None
        ),
        Some(vec![Some("API_TOKEN".to_string())])
    );

    put(
        &f.0,
        "Downloads/k8s.yaml",
        b"apiVersion: v1\nclusters:\n- cluster:\n    server: https://k8s.example.invalid\n  name: fixture\nkind: Config\nusers:\n- name: fixture\n  user:\n    token: synthetic-only\n",
    );
    assert_eq!(
        recheck(
            "dev.kube.inline-credentials",
            &f.0.join("Downloads/k8s.yaml"),
            &f.0,
            None,
        ),
        Some(vec![None])
    );
}

#[test]
fn a_recheck_of_a_record_sees_what_the_scan_saw() {
    let f = Fixture::new("recheck-record");
    let repeated = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let other = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    fs::create_dir_all(f.0.join(".claude/projects/p")).unwrap();
    let record = f.0.join(".claude/projects/p/s.jsonl");
    fs::write(
        &record,
        format!(
            "{}{}{{\"out\":\"{other}\"}}\n",
            format!("{{\"out\":\"{repeated}\"}}\n").repeat(120),
            "{\"type\":\"filler\"}\n".repeat(70_000),
        ),
    )
    .unwrap();
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let mut subjects: Vec<_> = s
        .findings
        .iter()
        .filter(|x| x.rule == "secret.agent-record")
        .map(|x| x.subject.clone())
        .collect();
    subjects.sort();
    assert_eq!(subjects.len(), 2);
    // An item is marked fixed when a recheck no longer names its subject.
    let mut still = recheck("secret.agent-record", &record, &f.0, None).unwrap();
    still.sort();
    still.dedup();
    assert_eq!(still, subjects);
}

#[test]
fn a_token_is_not_cut_in_two_where_a_very_long_line_is_split() {
    // One line of 6 MiB, as a record holding an embedded file has. It is
    // read in pieces of 1 MiB and split once more than 4 MiB are held.
    let f = Fixture::new("long-line");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let key = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    let mut line = vec![b' '; 6 * 1024 * 1024];
    let held = 5 * 1024 * 1024;
    // One across the place the line used to be split, one across the
    // end of what is held when it is split.
    for (at, value) in [(held - 512 - 10, &token), (held - 8, &key)] {
        line[at..at + value.len()].copy_from_slice(value.as_bytes());
    }
    fs::create_dir_all(f.0.join(".claude/projects/p")).unwrap();
    fs::write(f.0.join(".claude/projects/p/s.json"), line).unwrap();
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let mut types: Vec<_> = s.findings.iter().filter_map(|x| x.token_type).collect();
    types.sort();
    assert_eq!(types, ["AWS access key", "GitHub personal access token"]);
    assert!(s.not_checked.is_empty());
}

#[test]
fn a_very_long_line_is_not_split_inside_a_webhook_url() {
    // The last byte that could end a piece is the ":" of "https:" in the
    // URL's fixed beginning, which is part of the format.
    let f = Fixture::new("long-line-url");
    let url = format!(
        "https://hooks.{}.com/services/T{}/B{}/{}",
        "slack", "ABC123", "DEF456", "abcdefghijklmnopqrstuvwx"
    );
    let mut line = vec![b'x'; 6 * 1024 * 1024];
    let at = 5 * 1024 * 1024 - 20;
    line[at - 1] = b' ';
    line[at..at + url.len()].copy_from_slice(url.as_bytes());
    line[at + url.len()] = b' ';
    let rel = ".claude/projects/p/s.json";
    put(&f.0, rel, &line);
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let types: Vec<_> = s.findings.iter().filter_map(|x| x.token_type).collect();
    assert_eq!(types, ["Slack webhook URL"]);
    let still = recheck("secret.agent-record", &f.0.join(rel), &f.0, None);
    assert_eq!(still, Some(vec![Some("Slack webhook URL".to_string())]));
}

#[test]
fn recheck_reports_what_is_still_there_or_that_nothing_is_known() {
    let f = Fixture::new("recheck");
    let npmrc = f.0.join(".npmrc");
    let two = "//a.example.invalid/:_authToken=synthetic-one\n//b.example.invalid/:_authToken=synthetic-two\n";
    fs::write(&npmrc, two).unwrap();
    let rule = "dev.npm.inline-credentials";
    assert_eq!(
        recheck(rule, &npmrc, &f.0, None).unwrap(),
        [
            Some("a.example.invalid".into()),
            Some("b.example.invalid".into())
        ]
    );
    // One of two tokens removed: the other is still there.
    fs::write(&npmrc, two.lines().next().unwrap()).unwrap();
    assert_eq!(
        recheck(rule, &npmrc, &f.0, None).unwrap(),
        [Some("a.example.invalid".into())]
    );
    // Gone, so nothing is left to review.
    fs::remove_file(&npmrc).unwrap();
    assert_eq!(recheck(rule, &npmrc, &f.0, None), Some(vec![]));
    // A link is not evidence of removal.
    fs::write(f.0.join("real"), two).unwrap();
    std::os::unix::fs::symlink(f.0.join("real"), &npmrc).unwrap();
    assert_eq!(recheck(rule, &npmrc, &f.0, None), None);

    // A protected key is only worth reviewing while others can read it.
    use std::os::unix::fs::PermissionsExt;
    let key = f.0.join("key");
    fs::write(&key, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nsynthetic\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        recheck("key.ssh.private", &key, &f.0, None),
        Some(vec![None])
    );
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(recheck("key.ssh.private", &key, &f.0, None), Some(vec![]));
}

/// A recheck for a stored sign-in keeps what a scan would list as one: a
/// protected key while only its owner can read it, and a test credential
/// in a record. A recheck for review keeps what a scan would list as worth
/// reviewing, and so never a test credential.
#[test]
fn a_recheck_for_stored_sign_ins_keeps_what_a_scan_would_list_as_one() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("recheck-stored");
    let digest = |_: &str, _: &[u8], _: bool| String::new();
    let ask = |rule, path: &Path, want| {
        recheck_identities(rule, path, &f.0, None, &digest, want, &|| false)
    };
    let key = f.0.join("key");
    fs::write(&key, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nsynthetic\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let rule = "key.ssh.private";
    assert_eq!(ask(rule, &key, Want::Stored), Some(vec![(None, None)]));
    assert_eq!(ask(rule, &key, Want::Review), Some(vec![]));
    // Readable by others, it is worth reviewing and no longer stored.
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(ask(rule, &key, Want::Stored), Some(vec![]));
    assert_eq!(ask(rule, &key, Want::Review), Some(vec![(None, None)]));
    // A record read through: only the test credential is a stored sign-in.
    let test_key = concat!("sk_", "test_", "0123456789abcdefghijABCDEF");
    let live = format!("gh{}_0123456789abcdefghijABCDEFGHIJ012345", "p");
    let rel = ".claude/projects/p/s.jsonl";
    let body = format!("{{\"out\":\"{test_key}\"}}\n{{\"out\":\"{live}\"}}\n");
    put(&f.0, rel, body.as_bytes());
    let record = f.0.join(rel);
    let labelled = |name: &str| (Some(name.to_string()), Some(String::new()));
    let (stripe, github) = (
        labelled("Stripe test secret key"),
        labelled("GitHub personal access token"),
    );
    let records = "secret.agent-record";
    assert_eq!(
        ask(records, &record, Want::Stored),
        Some(vec![stripe.clone()])
    );
    assert_eq!(ask(records, &record, Want::Review), Some(vec![github]));
    // The same in a file read whole.
    put(
        &f.0,
        ".zsh_history",
        format!("export KEY={test_key}\n").as_bytes(),
    );
    let history = f.0.join(".zsh_history");
    let tokens = "secret.service-token";
    assert_eq!(ask(tokens, &history, Want::Stored), Some(vec![stripe]));
    assert_eq!(ask(tokens, &history, Want::Review), Some(vec![]));
}

#[test]
fn a_recheck_says_which_values_are_still_there() {
    let f = Fixture::new("recheck-values");
    let token = |last: char| format!("gh{}_0123456789abcdefghijABCDEFGHIJ01234{last}", "p");
    let (one, two) = (token('A'), token('B'));
    // A stand-in for the keyed digest: it only has to tell values apart.
    let digest = |rule: &str, bytes: &[u8], _: bool| format!("{rule}:{:?}", bytes.last());
    let subject = Some("GitHub personal access token".to_string());
    let value = |last: u8| (subject.clone(), Some(format!(":Some({last})")));
    // As the scan lists them: by the same digest, each value once.
    let notes = f.0.join("notes.txt");
    fs::write(&notes, format!("{one} {two}\n{one}\n")).unwrap();
    let home = std::slice::from_ref(&f.0);
    let s = Scan::run_observed(&f.0, home, None, None, Some(Box::new(digest)));
    let listed: Vec<_> = s.findings.iter().map(|x| x.secret.clone()).collect();
    let still = |path: &Path, rule| recheck_values(rule, path, &f.0, None, &digest);
    let found = still(&notes, "secret.service-token").unwrap();
    assert_eq!(found, [value(b'A'), value(b'B'), value(b'A')]);
    assert_eq!(
        listed,
        found.iter().map(|(_, v)| v.clone()).collect::<Vec<_>>()
    );
    // One of two on a line is taken out: the other is still there.
    fs::write(&notes, format!("{two}\n")).unwrap();
    assert_eq!(
        still(&notes, "secret.service-token").unwrap(),
        [value(b'B')]
    );
    // A record gives each different value once, however often it repeats.
    let record = f.0.join(".claude/projects/p/s.jsonl");
    let line = |token: &str| format!("{{\"out\":\"{token}\"}}\n");
    put(
        &f.0,
        ".claude/projects/p/s.jsonl",
        format!("{}{}{}", line(&one).repeat(3), line(&two), line(&one)).as_bytes(),
    );
    assert_eq!(
        still(&record, "secret.agent-record").unwrap(),
        [value(b'A'), value(b'B')]
    );
    // A finding with no single value has no digest.
    let export = f.0.join("export.csv");
    fs::write(
        &export,
        "url,username,password\nhttps://fixture.invalid,fixture,synthetic\n",
    )
    .unwrap();
    assert_eq!(
        still(&export, "export.password-csv"),
        Some(vec![(None, None)])
    );
}

/// A link at a place whose presence is the finding, leading nowhere, as to
/// a drive that is not connected: what it stands for is not known to be
/// there, nor known to be gone.
#[test]
fn a_dangling_link_where_presence_is_the_finding_is_not_checked() {
    let telegram = "Library/Application Support/Telegram Desktop/tdata";
    let settings = format!("{}/Default/Local Extension Settings", CHROMIUM[0]);
    let metamask = "nkbihfbeogaeaoehlefnkodbefgpgknn";
    let (session, store) = (
        format!("{telegram}/key_datas"),
        format!("{settings}/{metamask}"),
    );
    // The link, at the place a rule names or on the way to it, and the rule.
    let cases = [
        (session.clone(), &session, "app.telegram.session"),
        (telegram.to_string(), &session, "app.telegram.session"),
        (store.clone(), &store, "wallet.extension.vault"),
        (settings.clone(), &store, "wallet.extension.vault"),
    ];
    for (link, place, rule) in cases {
        let f = Fixture::new("present-dangling");
        let at = f.0.join(&link);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(f.0.join("detached/place"), &at).unwrap();
        let unread: Seen = (vec![], vec![(format!("~/{link}"), "unreadable")]);
        assert_eq!(full(&f.0), unread, "{link}");
        assert_eq!(change(&f.0, &[], &link), unread, "{link}");
        assert_eq!(recheck(rule, &f.0.join(place), &f.0, None), None, "{link}");
    }
}

/// A recheck this build cannot make says nothing, rather than that the
/// item is gone: one saved under a rule this build lacks, or under a rule
/// none of whose targets now names its file, would otherwise be marked
/// fixed with its file unread.
#[test]
fn a_recheck_this_build_cannot_make_is_not_a_fix() {
    let f = Fixture::new("recheck-unknown");
    let notes = f.0.join("notes.env");
    fs::write(&notes, "DATABASE_PASSWORD=synthetic-only-value\n").unwrap();
    assert_eq!(recheck("synthetic.unknown-rule", &notes, &f.0, None), None);
    // Found by its file being there, at a place no target names.
    assert_eq!(recheck("app.telegram.session", &notes, &f.0, None), None);
    // Gone from a place one names: that is known.
    let session =
        f.0.join("Library/Application Support/Telegram Desktop/tdata/key_datas");
    assert_eq!(
        recheck("app.telegram.session", &session, &f.0, None),
        Some(vec![])
    );
}

#[test]
fn inline_environment_values_are_rechecked_independently() {
    let f = Fixture::new("inline-recheck");
    let path = ".codex/config.toml";
    put(
        &f.0,
        path,
        b"env = { FIRST_PASSWORD = 'synthetic-first-A', SECOND_PASSWORD = 'synthetic-second-B' }\n",
    );
    let digest = |_: &str, bytes: &[u8], _: bool| format!("{:?}", bytes.last());
    let still = || {
        recheck_values(
            "secret.env-assignment",
            &f.0.join(path),
            &f.0,
            None,
            &digest,
        )
        .unwrap()
    };
    assert_eq!(
        still(),
        [
            (
                Some("FIRST_PASSWORD".to_string()),
                Some("Some(65)".to_string())
            ),
            (
                Some("SECOND_PASSWORD".to_string()),
                Some("Some(66)".to_string())
            ),
        ]
    );
    put(
        &f.0,
        path,
        b"env = { SECOND_PASSWORD = 'synthetic-second-B' }\n",
    );
    assert_eq!(
        still(),
        [(
            Some("SECOND_PASSWORD".to_string()),
            Some("Some(66)".to_string())
        )]
    );
}

#[test]
fn a_service_token_past_the_head_of_a_known_environment_file_is_found() {
    let f = Fixture::new("known-env-token");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let content = format!("{}api_token={token}\n", "# ordinary settings\n".repeat(300));
    put(&f.0, ".gradle/gradle.properties", content.as_bytes());
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert!(s
        .findings
        .iter()
        .any(|finding| finding.rule == "secret.service-token"
            && finding.path == "~/.gradle/gradle.properties"));
    assert!(s.not_checked.is_empty());
}

#[test]
fn a_recheck_of_a_file_gone_with_its_volume_knows_nothing() {
    let f = Fixture::new("recheck-volume");
    // Not there: a file read whole, a record read through, and a folder
    // that is a finding by being there.
    let gone = [
        ("dev.npm.inline-credentials", ".npmrc"),
        ("secret.agent-record", ".claude/projects/p/s.jsonl"),
        ("wallet.desktop.data", ".electrum/wallets"),
    ];
    // As if they had been found on a volume mounted at this folder.
    // Nothing is mounted at it: it is a folder like any other.
    let unmounted = u32::try_from(f.0.components().count()).ok();
    for (rule, at) in gone {
        let path = f.0.join(at);
        // Found on the home folder's own volume, they were removed.
        assert_eq!(recheck(rule, &path, &f.0, Some(0)), Some(vec![]), "{rule}");
        assert_eq!(recheck(rule, &path, &f.0, unmounted), None, "{rule}");
    }
}

/// A file of `len` bytes, all zero but for these.
fn sparse(len: usize, runs: &[(usize, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![0; len];
    for (at, run) in runs {
        bytes[*at..*at + run.len()].copy_from_slice(run);
    }
    bytes
}

#[test]
fn a_database_is_not_counted_while_its_write_ahead_log_holds_anything() {
    let f = Fixture::new("write-ahead");
    let rule = "browser.chromium.saved-logins";
    let at = "Library/Application Support/Google/Chrome/Default/Login Data";
    let (path, log) = (f.0.join(at), f.0.join(format!("{at}-wal")));
    // As SQLite 3.51 wrote them, with pages of 512 bytes. A table with
    // no row was checkpointed into the file, then one row was committed
    // and the connection left open. The row is in the log alone: SQLite
    // counts one login, and the file by itself holds none.
    let file = sparse(
        1024,
        &[
            (0, b"SQLite format 3\x00\x02\x00\x02\x02\x00@  \x00\x00\x00\x02\x00\x00\x00\x02"),
            (43, b"\x01\x00\x00\x00\x04"),
            (59, b"\x01"),
            (95, b"\x02\x00.\x8d\xf8\x0d\x00\x00\x00\x01\x01\xab\x00\x01\xab"),
            (427, b"S\x01\x07\x17\x19\x19\x01\x81\x01tableloginslogins\x02CREATE TABLE logins (origin_url TEXT, password_value BLOB)\x0d"),
            (517, b"\x02"),
        ],
    );
    let wal = sparse(
        568,
        &[
            (0, b"7\x7f\x06\x82\x00-\xe2\x18\x00\x00\x02"),
            (15, b"\x01\xe1\x11\xb4#r\x03s\x16\xf9\x7f\x14\xf4\xc8\xcb\xf0\x0b\x00\x00\x00\x02\x00\x00\x00\x02\xe1\x11\xb4#r\x03s\x16\xc6\xc0\xbd4\xc6\xcd\x83\xc0\x0d\x00\x00\x00\x01\x01\xdb\x00\x01\xdb"),
            (531, b"#\x01\x03;\x1ehttps://fixture.invalidsynthetic"),
        ],
    );
    let seen = || {
        let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
        let found: Vec<_> = s
            .findings
            .iter()
            .map(|x| (x.rule, x.detail.clone()))
            .collect();
        let gaps: Vec<_> = s
            .not_checked
            .iter()
            .map(|g| (g.path.clone(), g.reason))
            .collect();
        (found, gaps)
    };
    let unknown = (vec![], vec![(format!("~/{at}"), "unreadable")]);
    let one = (vec![(rule, Some("1 saved login".to_string()))], vec![]);
    put(&f.0, at, &file);
    fs::write(&log, &wal).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
    // Whatever the file itself holds: the log may delete it.
    let mut checkpointed = file.clone();
    checkpointed[512..].copy_from_slice(&wal[56..]);
    fs::write(&path, &checkpointed).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
    // A checkpoint that empties the log, as SQLite's left the two: the
    // row is in the file, and the file is all there is.
    fs::write(&log, b"").unwrap();
    assert_eq!(seen(), one);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), Some(vec![None]));
    // With no log, as after the last connection closed.
    fs::remove_file(&log).unwrap();
    assert_eq!(seen(), one);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), Some(vec![None]));
    // No row and nothing in a log: no login is saved.
    fs::write(&path, &file).unwrap();
    assert_eq!(seen(), (vec![], vec![]));
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), Some(vec![]));
    // A log that is a link is not one that holds nothing: SQLite would
    // follow it.
    fs::write(f.0.join("elsewhere"), &wal).unwrap();
    std::os::unix::fs::symlink(f.0.join("elsewhere"), &log).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
}

#[test]
fn a_database_is_not_counted_while_its_rollback_journal_holds_anything() {
    let f = Fixture::new("rollback-journal");
    let rule = "browser.chromium.saved-logins";
    let at = "Library/Application Support/Google/Chrome/Default/Login Data";
    let (path, journal) = (f.0.join(at), f.0.join(format!("{at}-journal")));
    // As SQLite 3.51 wrote them, with pages of 512 bytes and a rollback
    // journal. Three logins were committed and the connection closed.
    let committed = sparse(
        1536,
        &[
            (0, b"SQLite format 3\x00\x02\x00\x01\x01\x00@  \x00\x00\x00\x05\x00\x00\x00\x03"),
            (43, b"\x02\x00\x00\x00\x04"),
            (59, b"\x01"),
            (95, b"\x05\x00.\x8d\xf8\x0d\x00\x00\x00\x02\x01u\x00\x01\xab\x01u"),
            (373, b"4\x02\x06\x17\x19\x19\x01Etablefillerfiller\x03CREATE TABLE filler (x BLOB)S\x01\x07\x17\x19\x19\x01\x81\x01tableloginslogins\x02CREATE TABLE logins (origin_url TEXT, password_value BLOB)\x0d\x00\x00\x00\x03\x01\xa3\x00\x01\xe1\x01\xc2\x01\xa3"),
            (931, b"\x1d\x03\x03?\x0ehttps://fixture-2.invalid\x00\x1d\x02\x03?\x0ehttps://fixture-1.invalid\x00\x1d\x01\x03?\x0ehttps://fixture-0.invalid\x00\x0d"),
            (1029, b"\x02"),
        ],
    );
    // Then a transaction deleted the three and filled the other table.
    // SQLite, told to keep one page in memory (`cache_spill=1`), wrote
    // changed pages into the file before any commit, and the writer
    // ended without one. The file as that left it: the first page as it
    // was, no row on the page of logins, and five pages of the other
    // table after the three there were.
    let mut spilled = sparse(
        4096,
        &[
            (512, b"\x0d\x00\x00\x00\x00\x02"),
            (1024, b"\x0d\x00\x00\x00\x00\x02"),
        ],
    );
    spilled[..512].copy_from_slice(&committed[..512]);
    for row in 0..5u8 {
        let page = 1536 + 512 * usize::from(row);
        spilled[page..page + 10].copy_from_slice(b"\x0d\x00\x00\x00\x01\x00\xce\x00\x00\xce");
        spilled[page + 206..page + 212].copy_from_slice(&[0x82, b'/', row + 1, 0x03, 0x84, b'd']);
    }
    // And the journal: the three pages as they were committed, each
    // after its number and before a checksum, and the header of a part
    // not yet written. SQLite puts them back before it reads, and counts
    // three logins.
    let mut hot = sparse(
        3072,
        &[
            (0, b"\xd9\xd5\x05\xf9 \xa1c\xd7\x00\x00\x00\x03\x82&M\x8b\x00\x00\x00\x03\x00\x00\x02\x00\x00\x00\x02"),
            (2572, b"&\x95\x92`\x00\x00\x00\x03\x00\x00\x02\x00\x00\x00\x02"),
        ],
    );
    for (record, page) in [2u8, 3, 1].into_iter().enumerate() {
        let (to, from) = (512 + 520 * record, 512 * (usize::from(page) - 1));
        hot[to + 3] = page;
        hot[to + 4..to + 516].copy_from_slice(&committed[from..from + 512]);
        hot[to + 516..to + 520].copy_from_slice(b"\x82&M\x8b");
    }
    let seen = || {
        let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
        let found: Vec<_> = s
            .findings
            .iter()
            .map(|x| (x.rule, x.detail.clone()))
            .collect();
        let gaps: Vec<_> = s
            .not_checked
            .iter()
            .map(|g| (g.path.clone(), g.reason))
            .collect();
        (found, gaps)
    };
    let unknown = (vec![], vec![(format!("~/{at}"), "unreadable")]);
    let three = (vec![(rule, Some("3 saved logins".to_string()))], vec![]);
    put(&f.0, at, &committed);
    assert_eq!(seen(), three);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), Some(vec![None]));
    // The file holds no login and the database holds three: not a count
    // of none, and not a login that was removed.
    fs::write(&path, &spilled).unwrap();
    fs::write(&journal, &hot).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
    // Whatever the file itself holds, as before any page was written
    // into it: the journal is not read, so what it would undo is not
    // known.
    fs::write(&path, &committed).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
    // As SQLite leaves the two once it has put the pages back: the file
    // as it was committed, and no journal.
    fs::remove_file(&journal).unwrap();
    assert_eq!(seen(), three);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), Some(vec![None]));
    // A journal emptied and left there, as `journal_mode=TRUNCATE` does.
    fs::write(&journal, b"").unwrap();
    assert_eq!(seen(), three);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), Some(vec![None]));
    // One left with its header cleared, as `journal_mode=PERSIST` does
    // after each commit. It undoes nothing, which only its bytes say:
    // such a database is not counted.
    let mut kept = hot.clone();
    kept[..28].fill(0);
    fs::write(&journal, &kept).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
    // A journal that is a link is not one that holds nothing.
    fs::remove_file(&journal).unwrap();
    fs::write(f.0.join("elsewhere"), &hot).unwrap();
    std::os::unix::fs::symlink(f.0.join("elsewhere"), &journal).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
    // Removing the journal does not repair the inconsistent database size.
    // An empty root page alone cannot establish that logins are gone.
    fs::remove_file(&journal).unwrap();
    fs::write(&path, &spilled).unwrap();
    assert_eq!(seen(), unknown);
    assert_eq!(recheck(rule, &path, &f.0, Some(0)), None);
}

#[test]
fn every_row_count_waits_for_an_empty_log_and_journal() {
    let f = Fixture::new("write-ahead-all");
    // A two-page database with one table and one row in it.
    let database = |table: &str| {
        crate::rules::fixture_body::Body::Sqlite {
            sqlite: table.into(),
            rows: 1,
        }
        .bytes()
        .unwrap()
    };
    let stores = [
        (
            "browser.chromium.saved-logins",
            "Library/Application Support/Google/Chrome/Default/Login Data",
            "logins",
        ),
        (
            "browser.chromium.saved-cards",
            "Library/Application Support/Google/Chrome/Default/Web Data",
            "credit_cards",
        ),
        (
            "dev.gcloud.stored-login",
            ".config/gcloud/credentials.db",
            "credentials",
        ),
    ];
    for (_, at, table) in stores {
        put(&f.0, at, &database(table));
    }
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let mut found: Vec<_> = s.findings.iter().map(|x| x.rule).collect();
    found.sort_unstable();
    let mut rules = stores.map(|(rule, ..)| rule);
    rules.sort_unstable();
    assert_eq!(found, rules);
    assert!(s.not_checked.is_empty());
    // One frame of a log beside each, then one record of a rollback
    // journal: none of them can be counted, and none is known to be
    // empty.
    for (beside, held) in [("-wal", 32 + 24 + 512), ("-journal", 512 + 4 + 512 + 4)] {
        for (rule, at, _) in stores {
            put(&f.0, &format!("{at}{beside}"), &vec![0x37; held]);
            assert_eq!(recheck(rule, &f.0.join(at), &f.0, Some(0)), None, "{rule}");
        }
        let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
        assert!(s.findings.is_empty(), "{beside}");
        let mut gaps: Vec<_> = s
            .not_checked
            .iter()
            .map(|g| (g.path.clone(), g.reason))
            .collect();
        gaps.sort_unstable();
        let mut unknown = stores.map(|(_, at, _)| (format!("~/{at}"), "unreadable"));
        unknown.sort_unstable();
        assert_eq!(gaps, unknown, "{beside}");
        for (_, at, _) in stores {
            let sidecar = f.0.join(format!("{at}{beside}"));
            let changed = || {
                let cancel = Arc::new(AtomicBool::new(false));
                Scan::changed(
                    &f.0,
                    &[],
                    std::slice::from_ref(&sidecar),
                    limits(1000),
                    cancel,
                    digest,
                )
                .0
            };
            let active = changed();
            assert!(active.findings.is_empty(), "{beside}");
            assert!(
                active
                    .not_checked
                    .iter()
                    .any(|gap| gap.path == format!("~/{at}") && gap.reason == "unreadable"),
                "{beside} {at}"
            );
            fs::remove_file(&sidecar).unwrap();
            assert!(
                changed()
                    .findings
                    .iter()
                    .any(|finding| finding.path == format!("~/{at}")),
                "{beside} {at}"
            );
        }
    }
}

#[test]
fn a_finding_for_the_review_list_says_where_its_volume_is_mounted() {
    let f = Fixture::new("mounted");
    put(&f.0, "Documents/export.csv", b"url,username,password\n");
    let roots = std::slice::from_ref(&f.0);
    // Asked only where a review list is kept, as the digests are.
    assert_eq!(Scan::run(&f.0, roots).findings[0].mount, None);
    let listed = Scan::run_observed(&f.0, roots, None, None, Some(Box::new(digest)));
    // 0: on the device the home folder is on.
    assert_eq!(listed.findings[0].mount, Some(0));
}

#[test]
fn cancelled_monitor_has_partial_coverage_and_no_reads() {
    let f = Fixture::new("cancelled");
    fs::write(f.0.join("export.csv"), "url,username,password\n").unwrap();
    let cancel = Arc::new(AtomicBool::new(true));
    let r = Scan::report_controlled(
        &f.0,
        &[],
        &[],
        cancel,
        |_, _, _| "synthetic-digest".into(),
        |_| {},
    );
    assert_eq!(r.status, "partial");
    assert!(r.findings.is_empty());
    assert!(r.not_checked.iter().all(|g| g.reason == "scan-limit"));
}

#[test]
fn monitor_bounds_findings_and_hashes_each_file_once() {
    let f = Fixture::new("monitor-bounds");
    // A file lists 100 matches at most: the findings one scan keeps are
    // reached in the 41st.
    for n in 0..42 {
        let lines = "_authToken=synthetic-only\n".repeat(100);
        put(&f.0, &format!("big/n{n:02}/.npmrc"), lines.as_bytes());
    }
    let hashed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let scopes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let values = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = hashed.clone();
    let scope_count = scopes.clone();
    let value_count = values.clone();
    let r = Scan::report_controlled(
        &f.0,
        &[],
        &[],
        Arc::new(AtomicBool::new(false)),
        move |rule, bytes, shared| {
            if rule.is_empty() && bytes.starts_with(b"loose-keys/registry-scope/1\0") {
                // Private scope identity is separate from the file's
                // material fingerprint and excludes the stored value.
                assert!(bytes == b"loose-keys/registry-scope/1\0_authToken");
                assert!(!shared);
                scope_count.fetch_add(1, Ordering::SeqCst);
                "private-synthetic-scope-digest".into()
            } else if rule.is_empty() {
                // The value's own identity is the value alone, under no
                // rule's name, as the service-token rule's is.
                assert!(bytes == b"synthetic-only");
                assert!(!shared);
                value_count.fetch_add(1, Ordering::SeqCst);
                "private-synthetic-value-digest".into()
            } else {
                assert_eq!(rule, "dev.npm.inline-credentials");
                count.fetch_add(1, Ordering::SeqCst);
                "private-synthetic-digest".into()
            }
        },
        |_| {},
    );
    assert_eq!(r.findings.len(), 4096);
    assert_eq!(hashed.load(Ordering::SeqCst), 41);
    assert_eq!(scopes.load(Ordering::SeqCst), 4096);
    assert_eq!(values.load(Ordering::SeqCst), 4096);
    assert_eq!(r.status, "partial");
    let export = crate::report::to_ascii_json(&r);
    assert!(!export.contains("private-synthetic-digest"));
    assert!(!export.contains("private-synthetic-scope-digest"));
    assert!(!export.contains("private-synthetic-value-digest"));
    assert!(!export.contains("synthetic-only"));
}

#[test]
fn dropped_hits_are_one_gap_for_their_file() {
    let f = Fixture::new("dropped-hits");
    // A file lists 100 matches at most: the findings one scan keeps are
    // reached in the 41st.
    for n in 0..42 {
        let lines = "_authToken=synthetic-only\n".repeat(100);
        put(&f.0, &format!("big/n{n:02}/.npmrc"), lines.as_bytes());
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let r = Scan::report_controlled(&f.0, &[], &[], cancel, digest, |_| {});
    assert_eq!(r.findings.len(), 4096);
    let gaps = r
        .not_checked
        .iter()
        .filter(|g| g.path == "~/big/n40/.npmrc");
    assert_eq!(gaps.count(), 1);
    assert_eq!(r.not_checked[0].reason, "scan-limit");
}

#[test]
fn a_folder_that_went_away_is_not_a_gap() {
    // Listed in one slice of a sweep and removed before the next.
    let f = Fixture::new("gone");
    let cancel = Arc::new(AtomicBool::new(false));
    let resume = Some(vec![Step::Folder(f.0.join("gone"), 1)]);
    let (r, pending) = Scan::sweep(&f.0, &[], resume, limits(100), cancel, digest);
    assert!(pending.is_empty());
    assert!(r.not_checked.is_empty(), "{}", r.not_checked.len());
}

#[test]
fn limited_overlap_retries_and_retains_the_earlier_gap() {
    let f = Fixture::new("deep");
    let mut deep = f.0.clone();
    for _ in 0..65 {
        deep.push("d");
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("export.csv"), "url,username,password\n").unwrap();
    let s = Scan::run(&f.0, &[f.0.clone(), deep.clone()]);
    assert_eq!(s.findings.len(), 1);
    assert_eq!(s.not_checked.len(), 1);
    assert_eq!(s.not_checked[0].reason, "scan-limit");
    assert_eq!(s.not_checked[0].path, s.rel(&deep));
    assert!(s.traversal.completed.contains_key(&deep));
}

#[test]
fn progress_is_aggregate_and_targeted_checks_precede_discovery() {
    let f = Fixture::new("progress");
    fs::write(f.0.join(".npmrc"), "_authToken=synthetic-only\n").unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let r = Scan::report_controlled(&f.0, &[], &[], cancel, digest, move |p| {
        observed.lock().unwrap().push(p)
    });
    let events = events.lock().unwrap();
    assert_eq!(events[0].phase, "targeted-checks");
    let discovery = events.iter().find(|p| p.phase == "discovery").unwrap();
    assert_eq!(discovery.findings, 1);
    assert_eq!(discovery.entries, 0);
    let final_event = events.last().unwrap();
    assert_eq!(final_event.phase, "finished");
    assert_eq!(final_event.entries, 1);
    assert_eq!(final_event.header_attempts, 1);
    // One attempt per targeted config file, present or not.
    let targeted: usize = RULES
        .iter()
        .flat_map(|r| r.targets)
        .map(|t| match t {
            Target::File(_) => 1,
            // Each browser's top-level profile is tried as well.
            Target::Profiles(_) => CHROMIUM.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(final_event.config_attempts, targeted);
    assert_eq!(final_event.findings, r.findings.len());
    assert_eq!(final_event.not_checked, r.not_checked.len());
    for pair in events.windows(2) {
        assert!(pair[0].entries <= pair[1].entries);
        assert!(pair[0].header_attempts <= pair[1].header_attempts);
        assert!(pair[0].config_attempts <= pair[1].config_attempts);
    }
    let json = serde_json::to_string(final_event).unwrap();
    for private in [".npmrc", "synthetic-only", "credential-progress", "~/"] {
        assert!(!json.contains(private));
    }
    assert_eq!(r.status, "complete");
}
fn reported(s: &Scan) -> Vec<(&'static str, &str, Option<&str>, &'static str)> {
    s.findings
        .iter()
        .map(|x| (x.rule, x.path.as_str(), x.subject.as_deref(), x.kind))
        .collect()
}

#[test]
fn a_recheck_knows_a_wallet_folder_reached_through_a_link() {
    // Presence is the finding, and the scan reports it where the link leads.
    let f = Fixture::new("present-link");
    fs::create_dir_all(f.0.join("Sync/electrum/wallets")).unwrap();
    std::os::unix::fs::symlink(f.0.join("Sync/electrum"), f.0.join(".electrum")).unwrap();
    let rule = "wallet.desktop.data";
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(
        reported(&s),
        [(rule, "~/Sync/electrum/wallets", Some("Electrum"), "review")]
    );
    let real = f.0.join("Sync/electrum/wallets");
    // Still there, so not to be marked fixed.
    assert_eq!(
        recheck(rule, &real, &f.0, None),
        Some(vec![Some("Electrum".to_string())])
    );
    // Gone: nothing is left to review.
    fs::remove_dir(&real).unwrap();
    assert_eq!(recheck(rule, &real, &f.0, None), Some(vec![]));
}

#[test]
fn a_change_at_a_linked_wallet_folder_reports_it_again() {
    // A change is reported at the real path, which is not where the
    // rule names the folder.
    let f = Fixture::new("present-link-change");
    fs::create_dir_all(f.0.join("Sync/electrum/wallets")).unwrap();
    std::os::unix::fs::symlink(f.0.join("Sync/electrum"), f.0.join(".electrum")).unwrap();
    let real = f.0.join("Sync/electrum/wallets");
    let cancel = Arc::new(AtomicBool::new(false));
    let (r, _) = Scan::changed(
        &f.0,
        &[],
        std::slice::from_ref(&real),
        limits(1000),
        cancel,
        digest,
    );
    let found: Vec<_> = r
        .findings
        .iter()
        .map(|x| (x.rule, x.path.as_str()))
        .collect();
    assert_eq!(found, [("wallet.desktop.data", "~/Sync/electrum/wallets")]);
}

/// A wallet extension's storage was looked for through any link on the
/// way to it. Where a profile's "Local Extension Settings" led out of the
/// home folder, the scan, a check of changes and a recheck all reported a
/// wallet in the home, and no gap said a link was not followed. A check of
/// a change at the link itself looked at nothing, wherever it led.
#[test]
fn a_wallet_store_behind_a_link_out_of_the_home_is_not_followed() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("store-link-out");
    let outside = Fixture::new("store-link-out-target");
    let rule = "wallet.extension.vault";
    let id = "nkbihfbeogaeaoehlefnkodbefgpgknn";
    let chrome = "Library/Application Support/Google/Chrome";
    let profile = format!("{chrome}/Default");
    let settings = format!("{profile}/Local Extension Settings");
    let store = format!("{settings}/{id}");
    fs::create_dir_all(f.0.join(&profile)).unwrap();
    fs::create_dir_all(outside.0.join(id)).unwrap();
    symlink(&outside.0, f.0.join(&settings)).unwrap();
    let gap = (vec![], vec![(format!("~/{store}"), "symlink")]);
    assert_eq!(full(&f.0), gap);
    for path in [chrome, profile.as_str(), settings.as_str()] {
        assert_eq!(change(&f.0, &[], path), gap, "{path}");
    }
    // Nothing is known of it, so it is not said to be still there.
    assert_eq!(recheck(rule, &f.0.join(&store), &f.0, None), None);
    // A link into the home folder is followed, and the storage is
    // reported where it leads.
    fs::remove_file(f.0.join(&settings)).unwrap();
    fs::create_dir_all(f.0.join("Sync/settings").join(id)).unwrap();
    symlink(f.0.join("Sync/settings"), f.0.join(&settings)).unwrap();
    let found = (vec![(rule, format!("~/Sync/settings/{id}"))], vec![]);
    assert_eq!(full(&f.0), found);
    for path in [chrome, profile.as_str(), settings.as_str()] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
    let still = Some(vec![Some("MetaMask".to_string())]);
    assert_eq!(recheck(rule, &f.0.join(&store), &f.0, None), still);
    // The same where the storage folder itself is the link.
    fs::remove_file(f.0.join(&settings)).unwrap();
    fs::create_dir(f.0.join(&settings)).unwrap();
    symlink(f.0.join("Sync/settings").join(id), f.0.join(&store)).unwrap();
    assert_eq!(full(&f.0), found);
    for path in [chrome, profile.as_str(), settings.as_str(), store.as_str()] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
}

/// A wallet extension's storage was looked for only in the entries of a
/// browser's folder that are folders, and a change was matched to it only
/// in a profile there. In a profile that is a link inside the home, as the
/// sign-ins beside it are read, neither a scan nor a check of a change at
/// the real place found it, and no gap said so.
#[test]
fn a_wallet_store_in_a_linked_profile_is_found_where_it_is() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("store-linked-profile");
    let rule = "wallet.extension.vault";
    let id = "nkbihfbeogaeaoehlefnkodbefgpgknn";
    let chrome = "Library/Application Support/Google/Chrome";
    let linked = f.0.join(chrome).join("Profile 2");
    let settings = "Sync/profile/Local Extension Settings";
    let store = format!("{settings}/{id}");
    fs::create_dir_all(f.0.join(chrome)).unwrap();
    fs::create_dir_all(f.0.join(&store)).unwrap();
    symlink(f.0.join("Sync/profile"), &linked).unwrap();
    let found = (vec![(rule, format!("~/{store}"))], vec![]);
    assert_eq!(full(&f.0), found);
    for path in [store.as_str(), settings, "Sync/profile", "Sync", chrome] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
    // And a change at the link itself.
    let link = format!("{chrome}/Profile 2");
    assert_eq!(change(&f.0, &[], &link), found);
    // The same where the link is a profile's storage folder.
    fs::remove_file(&linked).unwrap();
    let settings = "Sync/settings";
    let store = format!("{settings}/{id}");
    fs::create_dir_all(f.0.join(&store)).unwrap();
    fs::create_dir_all(f.0.join(chrome).join("Default")).unwrap();
    let at = f.0.join(chrome).join("Default/Local Extension Settings");
    symlink(f.0.join(settings), at).unwrap();
    fs::remove_dir_all(f.0.join("Sync/profile")).unwrap();
    let found = (vec![(rule, format!("~/{store}"))], vec![]);
    assert_eq!(full(&f.0), found);
    for path in [store.as_str(), settings, "Sync", chrome] {
        assert_eq!(change(&f.0, &[], path), found, "{path}");
    }
    // A profile that leads out of the home folder is not followed, and
    // both say so.
    fs::remove_dir_all(f.0.join(chrome).join("Default")).unwrap();
    let outside = Fixture::new("store-linked-profile-out");
    fs::create_dir_all(outside.0.join("Local Extension Settings").join(id)).unwrap();
    symlink(&outside.0, &linked).unwrap();
    let out = format!("~/{chrome}/Profile 2/Local Extension Settings/{id}");
    let gap = (vec![], vec![(out, "symlink")]);
    assert_eq!(full(&f.0), gap);
    assert_eq!(change(&f.0, &[], chrome), gap);
    assert_eq!(change(&f.0, &[], &link), gap);
}

/// Each entry of a browser's folder was looked in for every wallet's
/// storage, files too. Below a link to a file, as Chrome's SingletonSocket
/// is, each look was a "symlink" gap, so the scan was said to be partial,
/// and a folder of many such entries cost a look per wallet for each.
#[test]
fn an_entry_that_leads_to_no_folder_is_no_profile() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("store-no-profile");
    let outside = Fixture::new("store-no-profile-target");
    let chrome = "Library/Application Support/Google/Chrome";
    let dir = f.0.join(chrome);
    fs::create_dir_all(dir.join("Default")).unwrap();
    let stores = |s: &Scan| {
        let below = |k: &&PathBuf| k.to_string_lossy().contains("Local Extension Settings");
        s.links.keys().filter(below).count()
    };
    let profiles = stores(&Scan::run(&f.0, &[]));
    // A file outside the home folder, a file in it, nothing, and plain
    // files, as a browser's folder has.
    let socket = outside.0.join("SingletonSocket");
    fs::write(&socket, b"synthetic").unwrap();
    put(&f.0, "Sync/notes", b"synthetic");
    symlink(&socket, dir.join("SingletonSocket")).unwrap();
    symlink(f.0.join("Sync/notes"), dir.join("Notes")).unwrap();
    symlink("host-1234", dir.join("SingletonLock")).unwrap();
    for i in 0..50 {
        put(&dir, &format!("file-{i}"), b"synthetic");
    }
    // None is looked in for storage, and none is a gap there.
    assert_eq!(stores(&Scan::run(&f.0, &[])), profiles);
    let store = |(found, gaps): Seen| {
        assert_eq!(found, []);
        let below = |(p, _): &(String, &str)| p.contains("Local Extension Settings");
        gaps.into_iter().filter(below).collect::<Vec<_>>()
    };
    assert_eq!(store(full(&f.0)), []);
    for entry in ["", "/SingletonSocket", "/Notes"] {
        let path = format!("{chrome}{entry}");
        assert_eq!(store(change(&f.0, &[], &path)), [], "{path}");
    }
}

#[test]
fn a_recheck_reads_a_linked_history_entry_as_the_scan_did() {
    // A file in Terminal's history folder that is a link to a file whose
    // own name a settings rule reads. The scan reads it as a shell file.
    let f = Fixture::new("entry-link");
    put(
        &f.0,
        "dotfiles/prod.env",
        b"PGPASSWORD=synthetic-only-value psql -h db.example.invalid shop\n",
    );
    let real = f.0.join("dotfiles/prod.env");
    fs::create_dir_all(f.0.join(".zsh_sessions")).unwrap();
    std::os::unix::fs::symlink(&real, f.0.join(".zsh_sessions/a.history")).unwrap();
    let rule = "secret.env-assignment";
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(
        reported(&s),
        [(rule, "~/dotfiles/prod.env", Some("PGPASSWORD"), "review")]
    );
    // Still there, so not to be marked fixed.
    assert_eq!(
        recheck(rule, &real, &f.0, None),
        Some(vec![Some("PGPASSWORD".to_string())])
    );
    // Fixed.
    put(
        &f.0,
        "dotfiles/prod.env",
        b"psql -h db.example.invalid shop\n",
    );
    assert_eq!(recheck(rule, &real, &f.0, None), Some(vec![]));
}

#[test]
fn a_recheck_of_a_linked_gcloud_account_can_say_fixed() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("each-link");
    let signed_in = br#"{"type": "authorized_user", "refresh_token": "synthetic-only-value"}"#;
    put(&f.0, "dotfiles/gcloud/acct/adc.json", signed_in);
    let real = f.0.join("dotfiles/gcloud/acct/adc.json");
    fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
    fs::create_dir_all(f.0.join(".config/gcloud/legacy_credentials")).unwrap();
    std::os::unix::fs::symlink(
        f.0.join("dotfiles/gcloud/acct"),
        f.0.join(".config/gcloud/legacy_credentials/acct"),
    )
    .unwrap();
    let rule = "dev.gcloud.stored-login";
    let s = Scan::run(&f.0, std::slice::from_ref(&f.0));
    assert_eq!(
        reported(&s),
        [(rule, "~/dotfiles/gcloud/acct/adc.json", None, "review")]
    );
    assert_eq!(recheck(rule, &real, &f.0, None), Some(vec![None]));
    // Signed out: the file is readable JSON with no token in it.
    fs::write(
        &real,
        br#"{"type": "authorized_user", "refresh_token": ""}"#,
    )
    .unwrap();
    assert_eq!(recheck(rule, &real, &f.0, None), Some(vec![]));
}

#[test]
fn a_stopped_change_check_reaches_its_gap_limit_and_still_lists_known_places() {
    let f = Fixture::new("gap-cap");
    let mut paths = Vec::new();
    for n in 0..4096 {
        let rel = format!("build/{n:04}.o");
        put(&f.0, &rel, b"x");
        paths.push(f.0.join(rel));
    }
    // Known places in folders discovery passes over.
    put(&f.0, ".cache/huggingface/token", b"synthetic");
    put(
        &f.0,
        "Library/Caches/claude-cli-nodejs/p/mcp.log",
        b"synthetic",
    );
    let known = [
        f.0.join(".cache/huggingface/token"),
        f.0.join("Library/Caches/claude-cli-nodejs/p/mcp.log"),
    ];
    paths.extend(known.iter().cloned());
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let (_, left) = Scan::changed(&f.0, &[], &paths, none, cancel, digest);
    assert_eq!(left.out_of_budget.len(), paths.len());
    assert_eq!(left.out_of_budget[4096..], known);
}

#[test]
fn a_path_after_the_one_being_checked_is_unreached_whatever_that_one_touched() {
    let f = Fixture::new("in-progress");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    put(
        &f.0,
        ".cache/huggingface/token",
        format!("{token}\n").as_bytes(),
    );
    put(
        &f.0,
        ".cache/huggingface/stored_tokens",
        b"[auth]\ntoken=synthetic-only-value-1234\n",
    );
    // The folder, then a file in it: two changes in one batch.
    let paths = [".cache/huggingface", ".cache/huggingface/stored_tokens"].map(|p| f.0.join(p));
    let run = |paths: &[PathBuf], stop_at_first_finding: bool| {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = stop_at_first_finding.then(|| cancel.clone());
        let digest = move |_: &str, _: &[u8], _: bool| {
            if let Some(stop) = &stop {
                stop.store(true, Ordering::SeqCst);
            }
            "synthetic-digest".to_string()
        };
        Scan::changed(&f.0, &[], paths, limits(1000), cancel, digest)
    };
    // Not stopped, the second path alone is read and reported.
    let (r, left) = run(&paths[1..], false);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(left, Unreached::default());
    // Cancelled while the first was checked: that one, with a file of
    // its own still to read, and the one after it.
    let (r, left) = run(&paths, true);
    assert_eq!(r.findings.len(), 1, "only the token the cancel came at");
    assert_eq!(left.cancelled, paths);
}

#[test]
fn a_stopped_change_check_says_nothing_of_a_known_place_that_is_not_there() {
    let f = Fixture::new("absent");
    fs::create_dir_all(f.0.join("Documents")).unwrap();
    // Deleted, or never there: not stopped, nothing is read and nothing said.
    let paths = [".aws/credentials", ".aws", ".kube", ".bashrc", "absent.txt"].map(|p| f.0.join(p));
    let run = |time: Duration| {
        let cancel = Arc::new(AtomicBool::new(false));
        let limits = Limits {
            entries: 1000,
            time,
        };
        Scan::changed(&f.0, &[], &paths, limits, cancel, digest)
    };
    let (r, left) = run(Duration::from_secs(30));
    assert!(r.not_checked.is_empty() && r.findings.is_empty());
    assert_eq!(left, Unreached::default());
    let (r, left) = run(Duration::ZERO);
    let gaps: Vec<_> = r.not_checked.iter().map(|g| g.path.as_str()).collect();
    assert_eq!((left.out_of_budget, gaps), (vec![], vec![]));
}

#[test]
fn a_record_cut_short_by_a_cancel_is_unreached_when_it_comes_next() {
    let f = Fixture::new("in-progress-record");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    // A record read in several pieces, with a token in the first.
    let mut record = format!("{{\"out\":\"{token}\"}}\n").into_bytes();
    record.extend(b"{\"out\":\"ordinary synthetic data\"}\n".repeat(100_000));
    put(&f.0, "Library/Caches/claude-cli-nodejs/p/mcp.log", &record);
    // The folder, then the file in it: two changes in one batch.
    let paths = [
        "Library/Caches/claude-cli-nodejs/p",
        "Library/Caches/claude-cli-nodejs/p/mcp.log",
    ]
    .map(|p| f.0.join(p));
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    let digest = move |_: &str, _: &[u8], _: bool| {
        stop.store(true, Ordering::SeqCst);
        "synthetic-digest".to_string()
    };
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, digest);
    // Cut short: the rest of the record is a gap.
    let gaps: Vec<_> = r.not_checked.iter().map(|g| g.path.as_str()).collect();
    assert!(
        gaps.contains(&"~/Library/Caches/claude-cli-nodejs/p/mcp.log"),
        "{gaps:?}"
    );
    // So neither the folder nor the record itself, which comes next,
    // was finished.
    assert_eq!(left.cancelled, paths);
}

#[test]
fn a_path_a_cancel_cut_short_is_to_be_checked_again() {
    let f = Fixture::new("cancel-cut");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    put(
        &f.0,
        ".cache/huggingface/token",
        format!("{token}\n").as_bytes(),
    );
    put(
        &f.0,
        ".cache/huggingface/stored_tokens",
        b"[auth]\ntoken=synthetic-only-value-1234\n",
    );
    put(&f.0, "a/export.csv", b"url,username,password\n");
    let run = |path: &str| {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let digest = move |_: &str, _: &[u8], _: bool| {
            stop.store(true, Ordering::SeqCst);
            "synthetic-digest".to_string()
        };
        let paths = [f.0.join(path)];
        let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, digest);
        (r.findings.len(), r.not_checked.len(), left)
    };
    // The only path, with one of its two files read when the cancel came.
    let (found, _, left) = run(".cache/huggingface");
    assert_eq!(found, 1);
    assert_eq!(left.cancelled, [f.0.join(".cache/huggingface")]);
    assert!(left.out_of_budget.is_empty() && left.cut_short.is_empty());
    // A path with nothing more to read when the cancel came is finished.
    assert_eq!(run("a/export.csv"), (1, 0, Unreached::default()));
}

/// A digest that takes as long as the whole check is given, once.
fn slow_once(time: Duration) -> impl Fn(&str, &[u8], bool) -> String + Send + 'static {
    let slept = AtomicBool::new(false);
    move |_: &str, _: &[u8], _: bool| {
        if !slept.swap(true, Ordering::SeqCst) {
            std::thread::sleep(time);
        }
        "synthetic-digest".to_string()
    }
}

#[test]
fn a_path_the_check_s_own_limits_cut_short_is_said_to_be() {
    let f = Fixture::new("cut-short");
    for file in ["work/a.csv", "work/b.csv", "more/c.csv"] {
        put(&f.0, file, b"url,username,password\n");
    }
    // Its time: up while the first file of the first folder is recorded.
    let paths = ["work", "more"].map(|p| f.0.join(p));
    let second = Limits {
        entries: 1000,
        time: Duration::from_secs(1),
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let slow = slow_once(second.time);
    let (r, left) = Scan::changed(&f.0, &[], &paths, second, cancel, slow);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(left.cut_short, paths[..1]);
    assert_eq!(left.out_of_budget, paths[1..]);
    assert!(left.cancelled.is_empty());

    // The findings one scan keeps: a folder with more is not read through.
    // A file lists 100 matches at most, so they are in many files.
    for n in 0..42 {
        let lines = "_authToken=synthetic-only\n".repeat(100);
        put(&f.0, &format!("big/n{n:02}/.npmrc"), lines.as_bytes());
    }
    let paths = ["big", "more/c.csv"].map(|p| f.0.join(p));
    let cancel = Arc::new(AtomicBool::new(false));
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, digest);
    assert_eq!(r.findings.len(), 4096);
    assert_eq!(left.cut_short, paths[..1]);
    assert_eq!(left.out_of_budget, paths[1..]);
    assert!(left.cancelled.is_empty());
}

#[test]
fn a_folder_met_with_the_entry_budget_spent_is_out_of_budget() {
    let f = Fixture::new("entries-spent");
    files(&f.0.join("big"), 5);
    put(&f.0, "small/x.csv", b"url,username,password\n");
    put(&f.0, "lone.csv", b"url,username,password\n");
    put(&f.0, ".npmrc", b"_authToken=synthetic-only\n");
    let paths = ["big", "small", "lone.csv", ".npmrc"].map(|p| f.0.join(p));
    let cancel = Arc::new(AtomicBool::new(false));
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(3), cancel, digest);
    // The folder that spent it was begun; the next was not walked at all.
    assert_eq!(left.cut_short, paths[..1]);
    assert_eq!(left.out_of_budget, paths[1..2]);
    assert!(left.cancelled.is_empty());
    let gaps: Vec<_> = r.not_checked.iter().map(|g| g.path.as_str()).collect();
    assert_eq!(gaps, ["~/big", "~/small"]);
    // A file is read whatever is left of the budget: listing nothing, it
    // spends none.
    let mut found: Vec<_> = r.findings.iter().map(|x| x.path.as_str()).collect();
    found.sort();
    assert_eq!(found, ["~/.npmrc", "~/lone.csv"]);
}

#[test]
fn a_limit_every_scan_reaches_at_the_same_place_cuts_no_change_check_short() {
    // A full pass would stop where these do, so it is no answer to them.
    let f = Fixture::new("shared-limits");
    let check = |path: &str, entries: usize| {
        let cancel = Arc::new(AtomicBool::new(false));
        let paths = [f.0.join(path)];
        let (r, left) = Scan::changed(&f.0, &[], &paths, limits(entries), cancel, digest);
        let limited = r.not_checked.iter().any(|g| g.reason == "scan-limit");
        assert!(limited, "{path}: the limit was not reached");
        assert_eq!(left, Unreached::default(), "{path}");
    };
    // More different tokens than a record keeps.
    let tokens: String = (0..60)
        .map(|n| format!("{{\"out\":\"gh{}_abcdeABCDE{n:026}\"}}\n", "p"))
        .collect();
    put(&f.0, ".claude/over/s.jsonl", tokens.as_bytes());
    check(".claude/over/s.jsonl", 1000);
    check(".claude/over", 1000);
    // Records in a folder deeper than a tree is read.
    let deep = format!(".codex/sessions/{}s.jsonl", "d/".repeat(TREE_DEPTH + 1));
    put(&f.0, &deep, b"{}\n");
    check(".codex/sessions", 1000);
    // A folder deeper than discovery goes.
    put(&f.0, &format!("deep/{}x", "d/".repeat(65)), b"x");
    check("deep", 1000);
    // More entries than are listed of one folder.
    files(&f.0.join("wide"), 100);
    for n in 100..10_001 {
        fs::write(f.0.join(format!("wide/file-{n}")), "").unwrap();
    }
    check("wide", 20_000);
}

#[test]
fn a_record_read_to_its_end_past_the_time_is_not_cut_short() {
    let f = Fixture::new("record-late-change");
    let first = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let second = format!("AK{}{}", "IA", "ABCDEFGHIJKLMNOP");
    put(
        &f.0,
        ".claude/projects/p/s.jsonl",
        format!("{}{{\"out\":\"{second}\"}}\n", record(&first)).as_bytes(),
    );
    let second = Limits {
        entries: 1000,
        time: Duration::from_secs(1),
    };
    let run = |path: &str| {
        let cancel = Arc::new(AtomicBool::new(false));
        let paths = [f.0.join(path)];
        let slow = slow_once(second.time);
        let (r, left) = Scan::changed(&f.0, &[], &paths, second, cancel, slow);
        (r.findings.len(), left)
    };
    // Its time is up at the first token; the record is read on.
    let record_alone = ".claude/projects/p/s.jsonl";
    assert_eq!(run(record_alone), (2, Unreached::default()));
    // A second record in its folder is then not read: the folder is cut
    // short, where the record by itself was not.
    put(&f.0, ".claude/projects/p/t.jsonl", b"{}\n");
    assert_eq!(run(record_alone), (2, Unreached::default()));
    let (found, left) = run(".claude/projects/p");
    assert_eq!(found, 2);
    assert_eq!(left.cut_short, [f.0.join(".claude/projects/p")]);

    // A record given up for taking too long is done with, in a full pass
    // as here.
    let cancel = Arc::new(AtomicBool::new(false));
    let mut s = Scan::new(&f.0, None, Some(cancel), Some(Box::new(digest)), 1000);
    s.record_time = Duration::ZERO;
    let left = s.changes(&[f.0.join(record_alone)]);
    assert_eq!(s.not_checked.len(), 1);
    assert_eq!(left, Unreached::default());
}

#[test]
fn a_stop_met_at_a_folder_of_records_that_is_gone_still_lists_the_path() {
    // Only the records are read here: discovery passes the folder over.
    let tree = "Library/Caches/claude-cli-nodejs";
    let first = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let second = format!("hf{}{}", "_", "abcdefghijABCDEFGHIJabcdefghijABCD");
    let line = |token: &str| format!("{{\"out\":\"{token}\"}}\n");
    // At the first record's token the next folder goes away, and the
    // check is cancelled or its time is used up. The folder after that
    // one is then as unread as if the first were still there.
    let run = |name: &str, cancelled: bool| {
        let f = Fixture::new(name);
        put(&f.0, &format!("{tree}/a.log"), line(&first).as_bytes());
        put(&f.0, &format!("{tree}/x/old.log"), b"{}\n");
        put(&f.0, &format!("{tree}/y/new.log"), line(&second).as_bytes());
        let x = f.0.join(tree).join("x");
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let second = Limits {
            entries: 1000,
            time: Duration::from_secs(1),
        };
        let digest = move |_: &str, _: &[u8], _: bool| {
            let _ = fs::remove_dir_all(&x);
            if cancelled {
                flag.store(true, Ordering::SeqCst);
            } else {
                std::thread::sleep(second.time);
            }
            "synthetic-digest".to_string()
        };
        let paths = [f.0.join(tree)];
        let (r, left) = Scan::changed(&f.0, &[], &paths, second, cancel, digest);
        let gaps: Vec<_> = r.not_checked.into_iter().map(|g| g.path).collect();
        let listed = |list: &[PathBuf]| list == paths;
        (
            r.findings.len(),
            gaps,
            listed(&left.cancelled),
            listed(&left.cut_short),
        )
    };
    let gap = vec![format!("~/{tree}/y")];
    assert_eq!(run("gone-cancel", true), (1, gap.clone(), true, false));
    assert_eq!(run("gone-time", false), (1, gap, false, true));
}

#[test]
fn what_an_earlier_path_read_in_full_is_not_left_of_a_later_one() {
    let f = Fixture::new("read-before");
    put(&f.0, "par/a/export.csv", b"url,username,password\n");
    put(&f.0, "par/a/note", b"ordinary synthetic data");
    let run = |paths: &[&str], entries: usize| {
        let paths: Vec<_> = paths.iter().map(|p| f.0.join(p)).collect();
        let cancel = Arc::new(AtomicBool::new(false));
        Scan::changed(&f.0, &[], &paths, limits(entries), cancel, digest).1
    };
    // The entry budget is spent exactly, and all was listed.
    for paths in [["par", "par/a"], ["par", "par"], ["par/a", "par"]] {
        assert_eq!(run(&paths, 3), Unreached::default(), "{paths:?}");
    }
    // It runs out in a second subfolder: the first was read by then.
    files(&f.0.join("par/b"), 5);
    let left = run(&["par", "par/a"], 6);
    assert_eq!(left.cut_short, [f.0.join("par")]);
    assert!(left.out_of_budget.is_empty() && left.cancelled.is_empty());

    // A place one rule names twice is reported once, and with that done
    // nothing is left of it when the cancel comes.
    let wallets = "Library/Application Support/Bitcoin/wallets";
    put(&f.0, &format!("{wallets}/keep.dat"), b"synthetic");
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    let stopping = move |_: &str, _: &[u8], _: bool| {
        stop.store(true, Ordering::SeqCst);
        "synthetic-digest".to_string()
    };
    // A file that went away there: only the folder's presence is checked.
    let paths = [f.0.join(wallets).join("gone.dat")];
    let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, stopping);
    assert_eq!((r.findings.len(), r.not_checked.len()), (1, 0));
    assert_eq!(left, Unreached::default());
}

#[test]
fn a_change_check_reports_a_record_s_findings_in_a_full_scan_s_order() {
    // A file an agent keeps, with a token in its head: found as a record
    // and as a file. The first of the two heads the item in the app.
    let f = Fixture::new("record-order");
    let token = format!("gh{}_{}", "p", "0123456789abcdefghijABCDEFGHIJ012345");
    let file = ".claude/shell-snapshots/snapshot.sh";
    put(&f.0, file, format!("export GH_TOKEN={token}\n").as_bytes());
    let full = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let full: Vec<_> = full.findings.iter().map(|x| x.rule).collect();
    assert_eq!(full, ["secret.agent-record", "secret.service-token"]);
    for path in [file, ".claude/shell-snapshots", ".claude", ""] {
        let cancel = Arc::new(AtomicBool::new(false));
        let paths = [f.0.join(path)];
        let (r, left) = Scan::changed(&f.0, &[], &paths, limits(1000), cancel, digest);
        let rules: Vec<_> = r.findings.iter().map(|x| x.rule).collect();
        assert_eq!(rules, full, "{path}");
        assert_eq!(left, Unreached::default());
    }
}

#[test]
fn a_known_folder_two_rules_name_is_read_once_by_a_change_check() {
    let f = Fixture::new("dir-once");
    put(
        &f.0,
        ".zsh_sessions/a.history",
        b"ordinary synthetic data\n",
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let mut s = Scan::new(&f.0, None, Some(cancel), Some(Box::new(digest)), 1000);
    let left = s.changes(&[f.0.join(".zsh_sessions")]);
    assert_eq!(left, Unreached::default());
    // Once as the known folder's file, once as any file.
    assert_eq!(s.counts.header_attempts, 2);
}

#[test]
fn a_record_too_deep_to_be_read_is_not_unreached_when_the_check_is_stopped() {
    let f = Fixture::new("deep-stopped");
    let deep = format!(
        "Library/Caches/claude-cli-nodejs/{}mcp.log",
        "d/".repeat(TREE_DEPTH + 1)
    );
    put(&f.0, &deep, b"{}\n");
    let none = Limits {
        entries: 1000,
        time: Duration::ZERO,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let paths = [f.0.join(&deep)];
    let (r, left) = Scan::changed(&f.0, &[], &paths, none, cancel, digest);
    // No scan reads it, which the report says; checking it again would
    // read no more.
    assert_eq!(r.not_checked.len(), 1);
    assert_eq!(left, Unreached::default());
}

/// A file a tool keeps its own sign-in in is listed once, as that stored
/// sign-in. The token rules know the token in it too, and each listed it
/// again, at high risk: the AWS CLI's cache gave a new item, and an alert,
/// at every sign-in.
#[test]
fn a_token_in_a_tool_s_own_sign_in_file_is_listed_once() {
    let f = Fixture::new("sign-in-file-once");
    let aws = format!("{}{}", concat!("AS", "IA"), "ABCDEFGHIJKLMNOP");
    let github = format!(
        "{}{}",
        concat!("gh", "u_"),
        "0123456789abcdefghijABCDEFGHIJ012345"
    );
    let write = |rel: &str, body: String| {
        let path = f.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    };
    write(
        ".aws/cli/cache/role.json",
        format!(
            r#"{{"Credentials": {{"AccessKeyId": "{aws}", "SecretAccessKey": "synthetic-only-value-1234"}}}}"#
        ),
    );
    // In a tree of records as well, which the rule for records reads.
    write(
        ".claude/.credentials.json",
        format!(r#"{{"claudeAiOauth": {{"accessToken": "{github}"}}}}"#),
    );
    // The same token in a file no tool keeps a sign-in in is still found.
    write("notes/token.txt", format!("token: {github}\n"));
    let scan = Scan::run(&f.0, std::slice::from_ref(&f.0));
    let mut found: Vec<(&str, &str)> = scan
        .findings
        .iter()
        .map(|f| (f.path.as_str(), f.rule))
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("~/.aws/cli/cache/role.json", "dev.aws.session-cache"),
            ("~/.claude/.credentials.json", "dev.ai.stored-login"),
            ("~/notes/token.txt", "secret.service-token"),
        ]
    );
    // An item an earlier version listed for the token there is no longer found.
    for (rule, file) in [
        ("secret.service-token", ".aws/cli/cache/role.json"),
        ("secret.agent-record", ".claude/.credentials.json"),
    ] {
        assert_eq!(
            recheck(rule, &f.0.join(file), &f.0, None),
            Some(vec![]),
            "{file}"
        );
    }
    let kept = recheck(
        "secret.service-token",
        &f.0.join("notes/token.txt"),
        &f.0,
        None,
    );
    assert_eq!(kept.map(|still| still.len()), Some(1));
}

#[test]
fn service_token_past_4kib_is_still_found_on_recheck() {
    let f = Fixture::new("service-token-past-head");
    let tok = format!(
        "{}{}",
        concat!("gh", "u_"),
        "0123456789abcdefghijABCDEFGHIJ012345"
    );
    let padding = "x".repeat(5000);
    let path = f.0.join("notes/long.txt");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("{padding}\ntoken: {tok}\n")).unwrap();

    let kept = recheck("secret.service-token", &path, &f.0, None);
    assert_eq!(
        kept.map(|still| still.len()),
        Some(1),
        "discovered file with a service token past 4 KiB must stay open on recheck"
    );
}

#[test]
fn dotenv_fingerprint_ignores_non_secret_shell_syntax_while_zshrc_uses_shell_matcher() {
    let f = Fixture::new("env-vs-shell-material");
    let digest = |rule: &str, bytes: &[u8], shared: bool| -> String {
        let mat = crate::rules::material(rule, bytes);
        format!("{shared}:{}", String::from_utf8_lossy(&mat))
    };

    let body = |token: &str| {
        format!("DB_PASSWORD=synthetic-only-value\nNOTES=hello; export OTHER_TOKEN={token}\n")
    };
    let cancel = || Arc::new(AtomicBool::new(false));
    put(&f.0, "app/.env", body("first-value").as_bytes());
    let env_one = Scan::report_controlled(&f.0, &[], &[], cancel(), digest, |_| {});
    put(&f.0, "app/.env", body("second-value").as_bytes());
    let env_two = Scan::report_controlled(&f.0, &[], &[], cancel(), digest, |_| {});
    assert_eq!(env_one.findings.len(), 1);
    assert_eq!(env_two.findings.len(), 1);
    assert_eq!(
        env_one.findings[0].fingerprint, env_two.findings[0].fingerprint,
        "non-secret `; export` prose in .env must not change its fingerprint"
    );

    let key_env = |body_line: &str| {
        format!(
            concat!(
                "JWT_PRIVATE_KEY=\"-----BEGIN ",
                "PRIVATE KEY-----\n{body}\n-----END ",
                "PRIVATE KEY-----\"\n"
            ),
            body = body_line
        )
    };
    put(
        &f.0,
        "app/.env",
        key_env("c3ludGhldGljLW9ubHktdmFsdWUx").as_bytes(),
    );
    let pem_one = Scan::report_controlled(&f.0, &[], &[], cancel(), digest, |_| {});
    put(
        &f.0,
        "app/.env",
        key_env("c3ludGhldGljLW9ubHktdmFsdWUy").as_bytes(),
    );
    let pem_two = Scan::report_controlled(&f.0, &[], &[], cancel(), digest, |_| {});
    assert_eq!(pem_one.findings.len(), 1);
    assert_eq!(pem_two.findings.len(), 1);
    assert_ne!(
        pem_one.findings[0].fingerprint, pem_two.findings[0].fingerprint,
        "changing a later line of a multiline private key in .env must change its fingerprint"
    );

    fs::remove_file(f.0.join("app/.env")).unwrap();
    put(&f.0, ".zshrc", body("first-value").as_bytes());
    let shell_one = Scan::report_controlled(&f.0, &[], &[], cancel(), digest, |_| {});
    put(&f.0, ".zshrc", body("second-value").as_bytes());
    let shell_two = Scan::report_controlled(&f.0, &[], &[], cancel(), digest, |_| {});
    assert_eq!(shell_one.findings.len(), 2);
    assert_eq!(shell_two.findings.len(), 2);
    assert_ne!(
        shell_one.findings[0].fingerprint, shell_two.findings[0].fingerprint,
        "rotating an exported token in .zshrc must change its fingerprint"
    );
}
