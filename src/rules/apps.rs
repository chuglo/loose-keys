//! Apps whose local data lets a thief sign in as the user: chat sessions,
//! file-transfer and VPN profiles, password databases and password notes.

use super::*;

pub const TELEGRAM_SESSION: Rule = Rule {
    id: "app.telegram.session",
    category: "app-session",
    kind: "review",
    severity: "medium",
    title: "Telegram session stored on this Mac",
    explanation: "Telegram Desktop keeps its signed-in session in the folder that holds this file. Loose Keys found the file but didn't open it.",
    reason: Some("Someone with a copy of this folder may be able to use your account without signing in. Loose Keys didn't check whether a local passcode protects it."),
    next_step: Some("Set a local passcode in Telegram, and check which devices are signed in."),
    advice: Advice {
        steps: &[
            "In Telegram, open Settings > Privacy and Security > Local Passcode and set one. The stored session is then encrypted with it.",
            "In Settings > Devices (Active Sessions), end any session you don't recognize.",
            "Turn on Two-Step Verification to protect new sign-ins. It doesn't end sessions that are already signed in, so if this one may have been copied, end it from a device you trust.",
        ],
        link: None,
    },
    // The direct download, and the App Store build's container.
    targets: &[
        Target::Present(
            "Library/Application Support/Telegram Desktop/tdata/key_datas",
            "Telegram Desktop",
        ),
        Target::Present(
            "Library/Containers/org.telegram.desktop/Data/Library/Application Support/Telegram Desktop/tdata/key_datas",
            "Telegram Desktop",
        ),
    ],
    matcher: Matcher::Present,
    samples: &[],
};

pub const DBEAVER_PASSWORDS: Rule = Rule {
    id: "app.dbeaver.saved-passwords",
    category: "developer-cloud",
    title: "Database passwords saved by DBeaver",
    explanation: "DBeaver keeps saved database passwords in this file. Loose Keys didn't open it, so it doesn't know what's inside or how it's protected.",
    reason: Some("A copy of this file may give access to your databases, depending on your DBeaver version and settings."),
    next_step: Some("Change the saved database passwords, and set a master password in DBeaver or stop saving them."),
    advice: Advice {
        steps: &[
            "For shared or production databases saved here, change the password on the server.",
            "Set a master password in DBeaver if your version offers one, or turn off password saving in each connection's settings.",
            "Remove connections you no longer use.",
        ],
        link: None,
    },
    targets: &[Target::Present(
        "Library/DBeaverData/workspace6/General/.dbeaver/credentials-config.json",
        "DBeaver",
    )],
    ..TELEGRAM_SESSION
};

pub const KEEPASS_DATABASE: Rule = Rule {
    id: "export.keepass-database",
    category: "password-export",
    kind: "inventory",
    severity: "low",
    title: "KeePass password database",
    explanation: "The start of this file looks like a KeePass password database. Loose Keys didn't open it or check how it's protected.",
    reason: Some("Malware copies these files and tries to guess weak master passwords offline."),
    next_step: Some("Check that the master password is long and used nowhere else."),
    advice: Advice {
        steps: &[
            "Use a master password of several random words, used nowhere else.",
            "Add a key file kept on a separate device, so the database alone isn't enough.",
            "Delete old copies and backups of the database you no longer need.",
        ],
        link: None,
    },
    targets: &[Target::Discovery],
    matcher: Matcher::Head(is_keepass),
    samples: &[
        (b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x04\x00synthetic", true),
        (b"\x03\xd9\xa2\x9a ordinary data", false),
    ],
};

fn is_keepass(head: &[u8]) -> bool {
    head.starts_with(b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5")
}

pub const FILEZILLA_PASSWORD: Rule = Rule {
    id: "app.filezilla.saved-password",
    category: "developer-cloud",
    kind: "review",
    severity: "high",
    title: "Server password saved by FileZilla",
    explanation: "This FileZilla config has a saved password, stored as plain text or in base64, which anyone can decode. Loose Keys didn't try it on a server.",
    reason: Some("Any program that can read this file may be able to reuse the saved passwords."),
    next_step: Some("Change the saved passwords at each server, then protect or stop saving them in FileZilla."),
    advice: Advice {
        steps: &[
            "At each server named here, change the password, or switch the account to SSH key sign-in.",
            "In FileZilla, open Settings > Interface > Passwords and choose 'Protect passwords with a master password', or 'Do not save passwords'.",
            "Remove sites you no longer use from the Site Manager.",
        ],
        link: None,
    },
    targets: &[
        Target::File(".config/filezilla/sitemanager.xml"),
        Target::File(".config/filezilla/recentservers.xml"),
    ],
    matcher: Matcher::Whole {
        candidate: any,
        test: filezilla_hits,
    },
    samples: &[
        (b"<FileZilla3><Servers><Server><Host>ftp.example.invalid</Host><Pass encoding=\"base64\">c3ludGhldGlj</Pass></Server></Servers></FileZilla3>", true),
        (b"<Server><Pass note=\"a > b\" encoding = 'base64'>\n c3ludGhldGlj\n</Pass></Server>", true),
        (b"<Server><Pass>synthetic-only</Pass></Server>", true),
        (b"<Server><Pass encoding='crypt' pubkey='fixture'>c3ludGhldGlj</Pass></Server>", false),
        (b"<Server><Pass encoding = \"crypt\">c3ludGhldGlj</Pass></Server>", false),
        (b"<Server><Pass/><Pass>  </Pass><Password>synthetic-only</Password></Server>", false),
        (b"<Server><!-- <Pass>synthetic-only</Pass> --><note><![CDATA[<Pass>synthetic-only</Pass>]]></note><note>&lt;Pass&gt;synthetic-only&lt;/Pass&gt;</note></Server>", false),
        (b"<Server>\n<Host>ftp.example.invalid</Host>\n<Pass encoding=\"base64\">c3ludGhldGlj</Pass>\n</Server>\n", true),
        (b"<Server>\n<Host>ftp.example.invalid</Host>\n<Pass encoding=\"base64\"></Pass>\n</Server>\n", false),
        (b"<Server>\n<Host>ftp.example.invalid</Host>\n<Pass encoding=\"crypt\" pubkey=\"x\">c3ludGhldGlj</Pass>\n</Server>\n", false),
    ],
};

/// A nonempty <Pass> element that is not encrypted with a master password,
/// labelled with the nearest <Host> before it.
fn filezilla_hits(bytes: &[u8]) -> Hits {
    utf8_text(bytes, |text| {
        let mut host = String::new();
        let mut out = Vec::new();
        let whole = xml_tags(text, |name, attributes, value, line| {
            if matches!(name, "Server" | "/Server") {
                host.clear();
            } else if name == "Host" {
                host = value.to_owned();
            } else if name == "Pass"
                && xml_attribute(attributes, "encoding") != Some("crypt")
                && !value.is_empty()
            {
                out.push(Hit::line(line).about(&host));
            }
        });
        xml_hits(out, whole)
    })
}

pub const VPN_PROFILE_KEY: Rule = Rule {
    id: "app.openvpn.embedded-key",
    title: "VPN profile with its private key inside",
    explanation: "This OpenVPN profile has a private key inside. Loose Keys didn't check whether the key is valid, encrypted, or enough on its own to connect.",
    reason: Some("Password-stealing malware collects .ovpn files. A copied profile with a key inside gives access to the network behind the VPN, unless a separate password or code is also required."),
    next_step: Some("Ask whoever runs the VPN to revoke this profile's certificate and issue a new one, and keep the new profile out of Downloads."),
    advice: Advice {
        steps: &[
            "If this is a work VPN, tell IT the profile was stored unprotected and ask them to revoke its certificate and issue a new one.",
            "Import the new profile into the VPN app, then delete the .ovpn file and empty the Trash. The app keeps what it needs.",
            "Ask for the VPN to require a second factor, so a copied profile isn't enough on its own.",
        ],
        link: None,
    },
    targets: &[Target::Name("*.ovpn")],
    matcher: Matcher::Whole {
        candidate: any,
        test: ovpn_hits,
    },
    samples: &[
        (concat!("client\nremote vpn.example.invalid 1194\n<key>\n-----BEGIN ", "PRIVATE KEY-----\nsynthetic\n</key>\n").as_bytes(), true),
        (b"client\nremote vpn.example.invalid 1194\nkey client.key\n", false),
        (concat!("client\n<key>\n-----BEGIN ENCRYPTED ", "PRIVATE KEY-----\nsynthetic\n</key>\n").as_bytes(), false),
    ],
    ..FILEZILLA_PASSWORD
};

fn ovpn_hits(bytes: &[u8]) -> Hits {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<_> = text.lines().collect();
    let mut inside = false;
    let mut found = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        match line {
            "<key>" => inside = true,
            "</key>" => inside = false,
            _ => {}
        }
        if !(inside
            && line.starts_with("-----BEGIN ")
            && line.ends_with("PRIVATE KEY-----")
            && !line.contains("ENCRYPTED"))
        {
            continue;
        }
        let encrypted_header = lines[i + 1..]
            .iter()
            .map(|l| l.trim())
            .take_while(|l| !l.is_empty() && !l.starts_with("-----") && *l != "</key>")
            .any(|l| l.contains("Proc-Type: 4,ENCRYPTED") || l.starts_with("DEK-Info:"));
        if !encrypted_header {
            found.push(Hit::line(i + 1));
        }
    }
    // A profile holds one key. This many are listed, so a planted
    // profile cannot fill the findings one scan keeps.
    capped_hits(found, 100)
}

/// A WireGuard config, as VPN services hand them out: a .conf file with an
/// [Interface] section.
pub const WIREGUARD_KEY: Rule = Rule {
    id: "app.wireguard.private-key",
    title: "WireGuard config with its private key inside",
    explanation: "This WireGuard config has a private key in its [Interface] section. Loose Keys didn't check whether the VPN server still accepts the key.",
    reason: Some("WireGuard doesn't ask for a password or code, so a copy of this file can connect as this device until the server stops accepting its key."),
    next_step: Some("Remove this device in your VPN account, or ask whoever runs the VPN to remove its key. Deleting the file doesn't revoke the key."),
    advice: Advice {
        steps: &[
            "If a VPN service gave you this file, remove the device or key in your account on its website. If it's a work VPN, ask IT to replace the key.",
            "If you still use this VPN, import a new config into the WireGuard app. Then delete the .conf file and empty the Trash.",
        ],
        link: None,
    },
    targets: &[Target::Name("*.conf")],
    matcher: Matcher::Whole {
        candidate: wireguard_head,
        test: wireguard_hits,
    },
    samples: &[
        (concat!("[Interface]\nPrivateKey = c3ludGhldGljLW9ub", "Hktd2lyZWd1YXJkLWZpeHR1cmU", "=\nAddress = 10.0.0.2/32\n").as_bytes(), true),
        (concat!("# fixture\n[interface]\nprivatekey=c3ludGhldGljLW9ub", "Hktd2lyZWd1YXJkLWZpeHR1cmU", "= # comment\n").as_bytes(), true),
        (concat!("\u{feff}[Interface] # home\nPrivateKey = c3ludGhldGljLW9ub", "Hktd2lyZWd1YXJkLWZpeHR1cmU", "=\n").as_bytes(), true),
        (b"[Interface]\nPrivateKey = <your private key>\n", false),
        (concat!("[Peer]\nPrivateKey = c3ludGhldGljLW9ub", "Hktd2lyZWd1YXJkLWZpeHR1cmU", "=\n").as_bytes(), false),
        (b"[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", false),
    ],
    ..VPN_PROFILE_KEY
};

/// An [Interface] section header, read as `wireguard_keys` reads one: after
/// a byte order mark, and without a '#' comment.
fn wireguard_head(head: &[u8]) -> bool {
    String::from_utf8_lossy(head).lines().any(|raw| {
        let line = raw.trim_start_matches('\u{feff}');
        let line = line.split('#').next().unwrap_or_default().trim();
        line.eq_ignore_ascii_case("[Interface]")
    })
}

/// Another program's .conf, in whatever encoding, is not a WireGuard config,
/// so only a file with an [Interface] section must be UTF-8.
fn wireguard_hits(bytes: &[u8]) -> Hits {
    if !wireguard_head(bytes) {
        return Ok(Vec::new());
    }
    utf8_lines(bytes, wireguard_keys)
}

/// Each PrivateKey line in an [Interface] section whose value has the form
/// of a WireGuard key: 32 bytes in base64. WireGuard ignores the case of
/// names and anything after a '#'.
fn wireguard_keys(text: &str) -> Vec<Hit> {
    let mut interface = false;
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') {
            interface = line.eq_ignore_ascii_case("[Interface]");
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let key = value.strip_suffix('=').is_some_and(|body| {
            body.len() == 43
                && body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        });
        if interface && name.trim().eq_ignore_ascii_case("PrivateKey") && key && plausible(value) {
            out.push(Hit::line(i + 1).at(text, value));
        }
    }
    out
}

pub const PASSWORD_NOTE: Rule = Rule {
    id: "export.password-note",
    category: "password-export",
    kind: "review",
    severity: "medium",
    title: "Possible passwords in a text note",
    explanation: "This text file has lines that look like saved passwords, such as 'password: ...'. Loose Keys only checked that they aren't placeholders. They may be notes about something else.",
    reason: Some("Password-stealing malware collects small text files from Desktop, Documents and Downloads, because people keep passwords in them."),
    next_step: Some("Move these passwords into a password manager and delete the note."),
    advice: Advice {
        steps: &[
            "Open the file and check whether it holds passwords you still use.",
            "Add each one to the Passwords app built into macOS, or to a password manager such as 1Password or Bitwarden.",
            "Delete the file and empty the Trash. Look for other copies in iCloud Drive and other synced folders.",
            "If this Mac may have had malware, change the passwords for your email and bank accounts first.",
        ],
        link: None,
    },
    targets: &[Target::Name("*.txt"), Target::Name("*.rtf")],
    matcher: Matcher::Whole {
        candidate: has_password_line,
        test: password_note_hits,
    },
    samples: &[
        (b"wifi at home\nrouter admin password: synthetic-value-9\n", true),
        (b"Bank login\nuser dana\nPasswort = synthetic-value-9\n", true),
        (b"router admin password: !Synth$tic-9\n", true),
        (b"password: $password\npassword = ${DB_PASSWORD}\npassword: `generate-password`\n", false),
        (b"Reminder: change my password: tomorrow\n", false),
        // A password label whose value is one ordinary lowercase word.
        (b"password: tomorrow\n", false),
        (b"password: <your password here>\nPassword: changeme\n", false),
        (b"if (password == null) { return; }\nconst password = req.body.password;\n", false),
        // The shell's working folders, as a saved list of variables has them.
        (b"PWD=/Users/fixture/project\nOLDPWD=/Users/fixture\n", false),
    ],
};

fn has_password_line(head: &[u8]) -> bool {
    !password_lines(&String::from_utf8_lossy(head)).is_empty()
}

fn password_note_hits(bytes: &[u8]) -> Hits {
    capped_hits(
        password_lines(&String::from_utf8_lossy(bytes))
            .into_iter()
            .map(Hit::line),
        20,
    )
}

/// Lines of the form "<words> password: <value>", where the value is one
/// word that is not a placeholder, an ordinary word or code.
fn password_lines(text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let (label, value) = raw.split_once([':', '='])?;
            let label = label.trim().to_ascii_lowercase();
            let named = ["password", "passwort", "passwd", "passcode", "pwd"]
                .iter()
                .any(|word| label.ends_with(word));
            let value = value.trim();
            // An ordinary lowercase word ("password: tomorrow") is prose.
            let mixed = !value.bytes().all(|b| b.is_ascii_lowercase());
            // The shell's working folder, in a saved list of its variables.
            let folder =
                matches!(label.as_str(), "pwd" | "oldpwd") && value.starts_with(['/', '~']);
            (named
                && !folder
                && label.len() <= 60
                && !label.contains(['(', '{', '.', '"'])
                && value.len() >= 6
                && mixed
                // People put "$" and "!" in passwords. A value that starts
                // with "$" or "`" is taken from somewhere else, and one that
                // starts with "*" or "<" stands in for a password.
                && !value.chars().any(char::is_whitespace)
                && !value.starts_with(['$', '`', '*', '<'])
                && !value.contains(['(', ')', '{', ';', '"', '\''])
                && plausible(value))
            .then_some(i + 1)
        })
        .collect()
}

pub const RCLONE_SECRET: Rule = Rule {
    id: "app.rclone.stored-secret",
    title: "Storage password or key saved by rclone",
    explanation: "This rclone config has a saved password or key. rclone only obscures passwords, and anyone with rclone can reveal them. Loose Keys didn't try them.",
    reason: Some("A copy of this file can reach the same storage until the passwords or keys are changed."),
    next_step: Some("Set a password on the rclone config, and change what was stored here if the file may have been copied."),
    advice: Advice {
        steps: &[
            "Encrypt the config: run 'rclone config', choose 's' (Set configuration password).",
            "If the file may have been copied, change the password or replace the key of each remote named here at its service.",
            "Remove remotes you no longer use: rclone config delete <name>",
        ],
        link: None,
    },
    targets: &[
        Target::File(".config/rclone/rclone.conf"),
        Target::File(".rclone.conf"),
    ],
    matcher: Matcher::Whole {
        candidate: any,
        test: |bytes| rclone_hits(bytes, false),
    },
    samples: &[
        (b"[fixture]\ntype = sftp\nhost = sftp.example.invalid\npass = c3ludGhldGljLW9ubHk\n", true),
        (concat!("[fixture]\ntype = sftp\nkey_pem = -----BEGIN OPENSSH ", "PRIVATE KEY-----\\nsynthetic\\n-----END\n").as_bytes(), true),
        (b"[drive]\ntype = drive\ntoken = {\"access_token\":\"synthetic\",\"refresh_token\":\"synthetic-only\"}\n", false),
        (b"# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\nc3ludGhldGljLW9ubHktdmFsdWU=\n", false),
        (b"[fixture]\ntype = sftp\nhost = sftp.example.invalid\npass = \nkey_file = ~/.ssh/id_ed25519\n", false),
    ],
    ..FILEZILLA_PASSWORD
};

/// The sign-ins rclone made itself: an OAuth token per remote.
pub const RCLONE_LOGIN: Rule = Rule {
    id: "app.rclone.stored-login",
    kind: "inventory",
    severity: "medium",
    title: "Cloud storage sign-in stored by rclone",
    explanation: "rclone keeps the sign-in token of a cloud storage remote in this file as plain text. That's normal for rclone. Loose Keys didn't check whether it still works or what it can access.",
    reason: None,
    next_step: Some("Set a password on the rclone config to encrypt these tokens."),
    advice: Advice {
        steps: &[
            "Encrypt the config: run 'rclone config', choose 's' (Set configuration password).",
            "If the file may have been copied, revoke rclone's access in each service's connected apps settings.",
            "Remove remotes you no longer use: rclone config delete <name>",
        ],
        link: None,
    },
    matcher: Matcher::Whole {
        candidate: any,
        test: |bytes| rclone_hits(bytes, true),
    },
    samples: &[
        (b"[drive]\ntype = drive\ntoken = {\"access_token\":\"synthetic\",\"refresh_token\":\"synthetic-only\"}\n", true),
        (b"[fixture]\ntype = sftp\nhost = sftp.example.invalid\npass = c3ludGhldGljLW9ubHk\n", false),
        (b"[fixture]\ntype = local\n", false),
    ],
    ..RCLONE_SECRET
};

/// One hit per remote: its OAuth token when `logins`, its saved passwords
/// and keys otherwise.
fn rclone_hits(bytes: &[u8], logins: bool) -> Hits {
    utf8_text(bytes, |text| rclone_remotes(text, logins))
}

fn rclone_remotes(text: &str, logins: bool) -> Hits {
    let mut remotes: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for (line, remote, _) in rclone_secrets(text, logins) {
        // By the name as written: one that cannot be shown is still a remote.
        if !remotes.contains(&remote) {
            if out.len() == 100 {
                return Err(Incomplete {
                    reason: "scan-limit",
                    hits: out,
                });
            }
            remotes.push(remote);
            out.push(Hit::line(line).about(remote));
        }
    }
    Ok(out)
}

/// What the app fingerprints for these rules: every stored secret of every
/// remote, with the remote's name. Never export this.
pub(super) fn rclone_material(bytes: &[u8], logins: bool) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    // A sign-in is its refresh token: rclone replaces the access token and
    // its expiry by itself. One without a refresh token is its whole line.
    let lasting = |line: &str| {
        let token: serde_json::Value = serde_json::from_str(line.split_once('=')?.1).ok()?;
        token["refresh_token"].as_str().map(str::to_string)
    };
    let mut secrets: Vec<_> = rclone_secrets(text, logins)
        .into_iter()
        .map(|(_, remote, line)| {
            let sign_in = lasting(line).filter(|token| logins && !token.is_empty());
            (remote, sign_in.unwrap_or_else(|| line.to_string()))
        })
        .collect();
    secrets.sort();
    serde_json::to_vec(&secrets).ok()
}

/// Each line that stores a secret, as (line number, remote, the line).
fn rclone_secrets(text: &str, logins: bool) -> Vec<(usize, &str, &str)> {
    const SECRETS: &[&str] = &[
        "pass",
        "password",
        "password2",
        "key_file_pass",
        "key_pem",
        "secret_access_key",
        "key",
        "client_secret",
        "bearer_token",
        "sas_url",
        "service_account_credentials",
    ];
    let mut remote = "";
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            remote = &line[1..line.len() - 1];
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let found = if logins {
            key == "token"
                && (value.contains("\"access_token\"") || value.contains("\"refresh_token\""))
        } else {
            SECRETS.contains(&key) && !value.is_empty() && !value.starts_with(['#', ';', '$'])
        };
        if found {
            out.push((i + 1, remote, line));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ovpn_ignores_traditional_encrypted_pem_key() {
        let encrypted = concat!(
            "client\n<key>\n-----BEGIN RSA ",
            "PRIVATE KEY-----\n",
            "Proc-Type: 4,ENCRYPTED\n",
            "DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n",
            "c3ludGhldGlj\n",
            "-----END RSA ",
            "PRIVATE KEY-----\n</key>\n",
        );
        assert!(ovpn_hits(encrypted.as_bytes()).unwrap().is_empty());

        let unencrypted = concat!(
            "client\n<key>\n-----BEGIN RSA ",
            "PRIVATE KEY-----\n",
            "c3ludGhldGlj\n",
            "-----END RSA ",
            "PRIVATE KEY-----\n</key>\n",
        );
        assert_eq!(ovpn_hits(unencrypted.as_bytes()).unwrap().len(), 1);
    }
}
