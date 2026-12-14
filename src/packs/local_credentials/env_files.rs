//! Env files pack - protections against reads, copies, moves and deletes of
//! project dotenv files (`.env`, `.env.<suffix>`) and direnv `.envrc` files.
//!
//! Opt-in (`enabled = ["local_credentials.env_files"]`). A project `.env` is
//! normally gitignored and holds the only local copy of the project's secrets,
//! so printing it puts credentials into the agent transcript and deleting or
//! moving it is unrecoverable.
//!
//! # Template files are exempt per operand, not per command
//!
//! `.env.example`, `.env.sample`, `.env.template`, `.env.schema`,
//! `.env.defaults`, `.env.dist`, `.env.tpl` and `.env.tmpl` hold no secrets.
//! An earlier version exempted them with unanchored safe patterns such as
//! `\.env\.example\b`. A safe-pattern hit skips the whole pack, so
//! `cp .env .env.example` (real secrets copied into a committed file),
//! `cat .env.example .env` and `source .env.example; cat .env` were all
//! allowed. There are no safe patterns here. Instead every rule matches only
//! a *real* dotenv operand: a `.env` word whose suffix is not a template name
//! (negative lookahead). For `cp`/`mv` the real dotenv file must be a source
//! operand (followed by another operand), so `cp .env.example .env` stays
//! allowed while `cp .env .env.example` is denied.
//!
//! An operand is a whole word: `.env` preceded by whitespace, `<`, `=`, `@`,
//! an opening quote or a directory prefix (`./`, `app/`, `/srv/app/`). Globs
//! such as `rm -f *.env` and dotted names such as `prod.env`,
//! `process.env.FOO` or `.environment` are not operands of this pack.
//!
//! Truncation (`truncate -s 0 .env`) is not repeated here: `core.filesystem`
//! already denies it for every path (`truncate-zero-general`).
//!
//! Patterns adapted from karanb-192/claude-code-hooks
//! (MIT, (c) 2026 Karan Bansal). Full text in
//! `LICENSES/karanb-192-claude-code-hooks.txt`.

use crate::destructive_pattern;
use crate::packs::{DestructivePattern, Pack};

/// Keywords shared by the pack and its `PACK_ENTRIES` row, so the two lists
/// cannot drift (#441). The quick-reject is word-boundary aware: `.env` does
/// not reach the token `.envrc`, so both are listed.
pub const KEYWORDS: &[&str] = &[
    ".env", ".envrc",
    // The command verbs. The quick-reject reads keywords only from spans
    // that execute, and a quoted operand (`cat ".env"`,
    // `cat "$HOME/.ssh/id_rsa"`) is data there, so without the verb the
    // pack was skipped for the quoted spelling of every rule.
    "cat", "less", "more", "head", "tail", "bat", "cp", "mv", "rm", "base64", "source", "xargs",
    "find",
];

/// Create the env_files pack.
#[must_use]
pub fn create_pack() -> Pack {
    Pack {
        id: "local_credentials.env_files".to_string(),
        name: "Env Files",
        description: "Protects project dotenv files (`.env`, `.env.<suffix>`, `.envrc`) against \
                      reads, sourcing, base64 encoding, copies, moves and deletes via cat/less/\
                      head/tail/bat, source/., base64, cp, mv, rm, find -exec and xargs. \
                      Template files (`.env.example`, `.env.sample`, `.env.template`, ...) are \
                      exempt per operand, so `cp .env .env.example` is still denied (opt-in).",
        keywords: KEYWORDS,
        // No safe patterns on purpose: a safe-pattern hit skips the whole pack
        // for the whole command. Template exemptions live in each rule's
        // operand regex instead (see the module docs).
        safe_patterns: Vec::new(),
        destructive_patterns: create_destructive_patterns(),
        keyword_matcher: None,
        safe_regex_set: None,
        safe_regex_set_is_complete: false,
    }
}

// Every rule below embeds the same "real dotenv operand" fragment:
//
//   (?:^|[\s<=@])['"]?(?:[^\s;|&'"<>]*/)?\.env
//   (?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))
//   (?:\.[\w-]+)*['"]?
//
// followed by an end-of-word check (`(?:$|[\s;|&)<>])` for a final operand,
// `\s+[^\s;|&<>]` for a cp/mv source that another operand follows).
// `destructive_pattern!` takes a string literal, so the fragment is spelled
// out in each rule rather than built with `concat!`.
#[allow(clippy::too_many_lines)]
fn create_destructive_patterns() -> Vec<DestructivePattern> {
    // Ordering matters: the bulk-exfil shapes (find -exec, xargs) come first so
    // they win attribution over the plain read rule on the same command.
    vec![
        destructive_pattern!(
            "find-exec-cat-env",
            r#"(?i)\bfind\b[^;|&]*-i?name\s+['"]?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))[^;|&]*-exec(?:dir)?\b[^;|&]*\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b"#,
            "find -exec cat/cp/mv/rm/base64 over .env files is a bulk credential-exfiltration pattern."
        ),
        destructive_pattern!(
            "xargs-cat-env",
            r#"(?i)\bxargs\b[^;|&]*\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*?(?:^|[\s<=@])['"]?(?:[^\s;|&'"<>]*/)?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))(?:\.[\w-]+)*['"]?(?:$|[\s;|&)<>])"#,
            "xargs cat/cp/mv/rm/base64 over .env files is a bulk credential-exfiltration pattern."
        ),
        destructive_pattern!(
            "source-env",
            r#"(?i)(?:^|[;|&(]|\b(?:then|do|else)\s)\s*(?:source|\.)\s+['"]?(?:[^\s;|&'"<>]*/)?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))(?:\.[\w-]+)*['"]?(?:$|[\s;|&)<>])"#,
            "Sourcing a .env file loads its credentials into the shell, where any later command can print or send them."
        ),
        destructive_pattern!(
            "cat-envrc",
            r"(?i)\b(?:cat|less|more|head|tail|bat|source)\b[^;|&]*\.envrc\b",
            "Reading/sourcing a .envrc file exposes direnv-managed credentials."
        ),
        destructive_pattern!(
            "cat-env",
            r#"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*?(?:^|[\s<=@])['"]?(?:[^\s;|&'"<>]*/)?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))(?:\.[\w-]+)*['"]?(?:$|[\s;|&)<>])"#,
            "Reading a .env file prints its credentials into the agent transcript. Read the template (.env.example) or use a secrets manager instead."
        ),
        destructive_pattern!(
            "cp-env",
            r#"(?i)\bcp\b[^;|&]*?\s['"]?(?:[^\s;|&'"<>]*/)?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))(?:\.[\w-]+)*['"]?\s+[^\s;|&<>]"#,
            "Copying a .env file risks credential leakage to unintended (often committed) locations."
        ),
        destructive_pattern!(
            "mv-env",
            r#"(?i)\bmv\b[^;|&]*?\s['"]?(?:[^\s;|&'"<>]*/)?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))(?:\.[\w-]+)*['"]?\s+[^\s;|&<>]"#,
            "Moving a .env file away breaks the application and can leave the only copy of its secrets somewhere unexpected."
        ),
        destructive_pattern!(
            "rm-env",
            r#"(?i)\brm\b[^;|&]*?\s['"]?(?:[^\s;|&'"<>]*/)?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))(?:\.[\w-]+)*['"]?(?:$|[\s;|&)<>])"#,
            "Removing a .env file destroys the only local copy of the project's secrets; it is normally gitignored and cannot be recovered."
        ),
        destructive_pattern!(
            "base64-env",
            r#"(?i)\bbase64\b[^;|&]*?(?:^|[\s<=@])['"]?(?:[^\s;|&'"<>]*/)?\.env(?!\.(?:example|sample|template|schema|defaults|dist|tpl|tmpl)(?![\w.-]))(?:\.[\w-]+)*['"]?(?:$|[\s;|&)<>])"#,
            "Base64-encoding a .env file is a common credential-exfiltration prelude."
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::test_helpers::*;

    #[test]
    fn pack_is_well_formed() {
        let pack = create_pack();
        assert_eq!(pack.id, "local_credentials.env_files");
        validate_pack(&pack);
        assert!(
            pack.safe_patterns.is_empty(),
            "template exemptions must stay per-operand, never whole-command safe patterns"
        );
    }

    #[test]
    fn blocks_reading_dotenv_files() {
        let pack = create_pack();
        for cmd in [
            "cat .env",
            "cat .env.production",
            "cat .env.local",
            "less .env",
            "head -n 5 .env",
            "tail ./.env",
            "cat app/.env",
            "cat /srv/app/.env",
            "cat '.env'",
            "bat \".env.staging\"",
        ] {
            assert_blocks_with_pattern(&pack, cmd, "cat-env");
        }
    }

    #[test]
    fn template_operand_does_not_shield_a_real_dotenv_operand() {
        let pack = create_pack();
        // The bug this pack used to have: an unanchored `.env.example` safe
        // pattern let all of these through.
        assert_blocks_with_pattern(&pack, "cp .env .env.example", "cp-env");
        assert_blocks_with_pattern(&pack, "cat .env.example .env", "cat-env");
        assert_blocks_with_pattern(&pack, "source .env.example; cat .env", "cat-env");
        assert_blocks_with_pattern(&pack, "cat .env.sample .env.production", "cat-env");
    }

    #[test]
    fn allows_template_files() {
        let pack = create_pack();
        for cmd in [
            "cat .env.example",
            "cat .env.sample",
            "cat .env.template",
            "cat .env.schema",
            "cat .env.defaults",
            "cat .env.dist",
            "cat env.example",
            "cat example.env",
            "cp .env.example .env",
            "cp -n .env.example .env.local",
            "mv .env.example .env",
            "source .env.example",
            "rm .env.example",
            "base64 .env.template",
        ] {
            assert_allows(&pack, cmd);
        }
    }

    #[test]
    fn blocks_sourcing_dotenv_files() {
        let pack = create_pack();
        assert_blocks_with_pattern(&pack, "source .env", "source-env");
        assert_blocks_with_pattern(&pack, ". .env.local", "source-env");
        assert_blocks_with_pattern(&pack, "set -a; source ./.env; set +a", "source-env");
        assert_blocks_with_pattern(&pack, "if true; then . .env; fi", "source-env");
        // `.` is only the source builtin in command position; `find . -name`
        // must not read as sourcing.
        assert_no_match(&pack, "find . -name '.env.example' -print");
    }

    #[test]
    fn blocks_copying_and_moving_a_real_source() {
        let pack = create_pack();
        assert_blocks_with_pattern(&pack, "cp .env /tmp/leak", "cp-env");
        assert_blocks_with_pattern(&pack, "cp -f app/.env backup/", "cp-env");
        assert_blocks_with_pattern(&pack, "mv .env /tmp/x", "mv-env");
        assert_blocks_with_pattern(&pack, "mv -f .env /tmp/x", "mv-env");
        assert_blocks_with_pattern(&pack, "mv .env backup.env", "mv-env");
    }

    #[test]
    fn blocks_deleting_dotenv_files() {
        let pack = create_pack();
        for cmd in [
            "rm .env",
            "rm -f .env",
            "rm ./.env",
            "rm app/.env",
            "rm /srv/app/.env",
            "rm .env.production",
            "rm .env.local",
            "rm .env.example .env",
        ] {
            assert_blocks_with_pattern(&pack, cmd, "rm-env");
        }
    }

    #[test]
    fn globs_and_non_dotenv_names_are_not_operands() {
        let pack = create_pack();
        for cmd in [
            "rm -f *.env",
            "cat prod.env",
            "echo $NODE_ENV",
            "cat .environment",
            "grep process.env.API_URL src/",
            "rm -rf .envs",
        ] {
            assert_allows(&pack, cmd);
        }
    }

    #[test]
    fn blocks_base64_and_envrc() {
        let pack = create_pack();
        assert_blocks_with_pattern(&pack, "base64 .env", "base64-env");
        assert_blocks_with_pattern(&pack, "base64 -i .env.production", "base64-env");
        assert_blocks_with_pattern(&pack, "cat .envrc", "cat-envrc");
        assert_blocks_with_pattern(&pack, "source .envrc", "cat-envrc");
    }

    #[test]
    fn blocks_bulk_exfil_shapes() {
        let pack = create_pack();
        assert_blocks_with_pattern(
            &pack,
            "find . -name '.env*' -exec cat {} ;",
            "find-exec-cat-env",
        );
        assert_blocks_with_pattern(
            &pack,
            "find . -name '.env' | xargs cat .env",
            "xargs-cat-env",
        );
        assert_allows(&pack, "find . -name '.env.example' -exec cat {} ;");
    }

    #[test]
    fn ignores_unrelated_commands() {
        let pack = create_pack();
        assert_no_match(&pack, "ls -la");
        assert_no_match(&pack, "git status");
        assert_no_match(&pack, "cargo build");
    }

    #[test]
    fn complex_pattern_within_budget() {
        let pack = create_pack();
        assert_matches_within_budget(&pack, "find . -name '.env*' -type f -exec cat {} ;");
        assert_matches_within_budget(
            &pack,
            "find /var/log -maxdepth 3 -name '.env' -print | xargs cat .env",
        );
    }

    /// Evaluate through the production evaluator (keyword gate, sanitizer,
    /// segmenting, pattern pass) with only `local_credentials.env_files` enabled on top of the
    /// defaults. A pack-level test alone passes whether or not the rule can
    /// fire through the hook (#460).
    fn evaluate(command: &str) -> (String, Option<String>) {
        let mut config = corpus_config();
        config
            .packs
            .enabled
            .push("local_credentials.env_files".to_string());
        let snapshot = eval_snapshot_with_config(command, &config);
        (snapshot.decision, snapshot.rule_id)
    }

    #[track_caller]
    fn assert_e2e_denies(command: &str, rule: &str) {
        let (decision, rule_id) = evaluate(command);
        assert_eq!(
            (decision.as_str(), rule_id.as_deref()),
            (
                "deny",
                Some(format!("local_credentials.env_files:{rule}").as_str())
            ),
            "{command:?}"
        );
    }

    #[track_caller]
    fn assert_e2e_allows(command: &str) {
        let (decision, rule_id) = evaluate(command);
        assert_eq!(decision, "allow", "{command:?} was blocked by {rule_id:?}");
    }

    #[test]
    fn e2e_real_dotenv_operands_are_denied_through_the_evaluator() {
        for (command, rule) in [
            ("cat .env", "cat-env"),
            ("cat .env.example .env", "cat-env"),
            ("source .env.example; cat .env", "cat-env"),
            ("cp .env .env.example", "cp-env"),
            ("source .env", "source-env"),
            ("base64 .env", "base64-env"),
            ("rm .env", "rm-env"),
            ("rm -f .env", "rm-env"),
            ("rm ./.env", "rm-env"),
            ("rm app/.env", "rm-env"),
            ("rm .env.production", "rm-env"),
            ("mv .env /tmp/x", "mv-env"),
        ] {
            assert_e2e_denies(command, rule);
        }
    }

    #[test]
    fn e2e_templates_and_globs_stay_allowed() {
        for command in [
            "cat .env.example",
            "cp .env.example .env",
            "rm .env.example",
            "rm -f *.env",
            "echo $NODE_ENV",
        ] {
            assert_e2e_allows(command);
        }
    }
}
