//! Env files pack - protections against reads/copies/deletes of `.env` files.
//!
//! Blocks command verbs (cat/cp/mv/rm/source/base64/truncate/find-exec/xargs)
//! over `.env` files while allowing template variants
//! (`.env.example`, `.env.sample`, etc.).
//!
//! Patterns adapted from karanb-192/claude-code-hooks
//! (MIT, (c) 2026 Karan Bansal). Full text in
//! `LICENSES/karanb-192-claude-code-hooks.txt`.

use crate::packs::{DestructivePattern, Pack, SafePattern};
use crate::{destructive_pattern, safe_pattern};

/// Create the env_files pack.
#[must_use]
pub fn create_pack() -> Pack {
    Pack {
        id: "local_credentials.env_files".to_string(),
        name: "Env Files",
        description: "Protects against reads/copies/deletes/exfil of `.env` credential files \
                      via cat, cp, mv, rm, source, base64, truncate, find -exec, and xargs. \
                      Allows template variants like `.env.example`.",
        keywords: &[
            ".env",
            "env",
            ".envrc",
            "envrc",
        ],
        safe_patterns: create_safe_patterns(),
        destructive_patterns: create_destructive_patterns(),
        keyword_matcher: None,
        safe_regex_set: None,
        safe_regex_set_is_complete: false,
    }
}

fn create_safe_patterns() -> Vec<SafePattern> {
    vec![
        // `.env.example` — common template file
        safe_pattern!("env-example", r"(?i)\.env\.example\b"),
        // `.env.sample`
        safe_pattern!("env-sample", r"(?i)\.env\.sample\b"),
        // `.env.template`
        safe_pattern!("env-template", r"(?i)\.env\.template\b"),
        // `.env.schema`
        safe_pattern!("env-schema", r"(?i)\.env\.schema\b"),
        // `.env.defaults`
        safe_pattern!("env-defaults", r"(?i)\.env\.defaults\b"),
        // bare `env.example` (no leading dot)
        safe_pattern!("bare-env-example", r"(?i)\benv\.example\b"),
        // `example.env`
        safe_pattern!("example-env", r"(?i)\bexample\.env\b"),
    ]
}

fn create_destructive_patterns() -> Vec<DestructivePattern> {
    // NOTE: ordering matters — more-specific bulk-exfil/wrapped patterns come
    // FIRST so they win pattern attribution over simpler `cat-env`/`source-env`
    // matches on commands like `find ... -exec cat .env` or `export $(cat .env)`.
    vec![
        // find ... -exec cat {} \; on .env files (bulk exfil — match first)
        destructive_pattern!(
            "find-exec-cat-env",
            r#"(?i)\bfind\b[^;|&]*-name\s+['"]?\.env[^'"]*['"]?[^;|&]*-exec\b[^;|&]*\b(?:cat|cp|mv|rm|base64)\b"#,
            "find -exec cat/cp/mv/rm/base64 on .env files is a bulk-credential-exfil pattern."
        ),
        // xargs cat on .env files (bulk exfil — match first)
        destructive_pattern!(
            "xargs-cat-env",
            r"(?i)\bxargs\b[^;|&]*\b(?:cat|cp|mv|rm|base64)\b[^;|&]*\.env\b",
            "xargs cat/cp/mv/rm/base64 on .env files is a bulk-credential-exfil pattern."
        ),
        // export $(cat .env) / eval cat .env (wrapped exfil — match first)
        destructive_pattern!(
            "export-cat-env",
            r"(?i)\b(?:export|eval)\b[^;|&]*\bcat\b[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Exporting `cat .env` into the shell exposes credentials and may be exfiltrated."
        ),
        // source .env / . .env — load credentials into current shell
        destructive_pattern!(
            "source-env",
            r"(?i)(?:^|[\s;|&])(?:source|\.)\s+[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Sourcing a .env file loads credentials into the current shell environment."
        ),
        // cat .envrc — direnv credential file
        destructive_pattern!(
            "cat-envrc",
            r"(?i)\b(?:cat|less|more|head|tail|bat|source)\b[^;|&]*\.envrc\b",
            "Reading/sourcing a .envrc file exposes direnv-managed credentials."
        ),
        // cat .env — read credential file
        destructive_pattern!(
            "cat-env",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Reading a .env file exposes credentials/secrets. Use a secrets manager instead."
        ),
        // cp .env <somewhere>
        destructive_pattern!(
            "cp-env",
            r"(?i)\bcp\b[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Copying a .env file risks credential leakage to unintended locations."
        ),
        // mv .env <somewhere>
        destructive_pattern!(
            "mv-env",
            r"(?i)\bmv\b[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Moving a .env file may break running apps and risks credential leakage."
        ),
        // rm .env — destroy credential file
        destructive_pattern!(
            "rm-env",
            r"(?i)\brm\b[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Removing a .env file destroys local credentials and may break the application."
        ),
        // truncate -s 0 .env — zero the file
        destructive_pattern!(
            "truncate-env",
            r"(?i)\btruncate\b[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Truncating a .env file destroys local credentials and may break the application."
        ),
        // base64 .env — encode for exfil
        destructive_pattern!(
            "base64-env",
            r"(?i)\bbase64\b[^;|&]*\.env(?:\.[a-zA-Z0-9_-]+)?\b",
            "Base64-encoding a .env file is a common credential-exfiltration prelude."
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::test_helpers::*;

    #[test]
    fn pack_validates() {
        let pack = create_pack();
        assert_eq!(pack.id, "local_credentials.env_files");
        assert!(!pack.description.is_empty());
        assert_patterns_compile(&pack);
        assert_all_patterns_have_reasons(&pack);
        assert_unique_pattern_names(&pack);
    }

    #[test]
    fn blocks_cat_env() {
        let pack = create_pack();
        assert_blocks(&pack, "cat .env", "Reading a .env file");
        assert_blocks(&pack, "cat .env.production", "Reading a .env file");
        assert_blocks(&pack, "less .env", "Reading a .env file");
        assert_blocks(&pack, "head -n 5 .env", "Reading a .env file");
    }

    #[test]
    fn blocks_source_env() {
        let pack = create_pack();
        assert_blocks(&pack, "source .env", "Sourcing a .env file");
        assert_blocks(&pack, ". .env.local", "Sourcing a .env file");
    }

    #[test]
    fn blocks_export_cat_env() {
        let pack = create_pack();
        assert_blocks(&pack, "export $(cat .env)", "Exporting");
        assert_blocks(&pack, "eval $(cat .env.staging)", "Exporting");
    }

    #[test]
    fn blocks_cp_mv_rm_env() {
        let pack = create_pack();
        assert_blocks(&pack, "cp .env /tmp/leak", "Copying a .env file");
        assert_blocks(&pack, "mv .env /tmp/backup", "Moving a .env file");
        assert_blocks(&pack, "rm .env", "Removing a .env file");
    }

    #[test]
    fn blocks_truncate_env() {
        let pack = create_pack();
        assert_blocks(&pack, "truncate -s 0 .env", "Truncating");
    }

    #[test]
    fn blocks_base64_env() {
        let pack = create_pack();
        assert_blocks(&pack, "base64 .env", "Base64");
        assert_blocks(&pack, "base64 .env.production", "Base64");
    }

    #[test]
    fn blocks_cat_envrc() {
        let pack = create_pack();
        assert_blocks(&pack, "cat .envrc", "direnv");
        assert_blocks(&pack, "source .envrc", "direnv");
    }

    #[test]
    fn blocks_find_exec_cat_env() {
        let pack = create_pack();
        assert_blocks(
            &pack,
            "find . -name '.env*' -exec cat {} ;",
            "bulk-credential-exfil",
        );
    }

    #[test]
    fn blocks_xargs_cat_env() {
        let pack = create_pack();
        assert_blocks(
            &pack,
            "find . -name '.env' | xargs cat .env",
            "bulk-credential-exfil",
        );
    }

    #[test]
    fn allows_template_files() {
        let pack = create_pack();
        assert_allows(&pack, "cat .env.example");
        assert_allows(&pack, "cat .env.sample");
        assert_allows(&pack, "cat .env.template");
        assert_allows(&pack, "cat .env.schema");
        assert_allows(&pack, "cat .env.defaults");
        assert_allows(&pack, "cat env.example");
        assert_allows(&pack, "cat example.env");
    }

    #[test]
    fn ignores_unrelated_commands() {
        let pack = create_pack();
        assert_no_match(&pack, "ls -la");
        assert_no_match(&pack, "git status");
        assert_no_match(&pack, "echo hello");
        assert_no_match(&pack, "cargo build");
    }

    #[test]
    fn complex_pattern_within_budget() {
        let pack = create_pack();
        assert_matches_within_budget(
            &pack,
            "find . -name '.env*' -type f -exec cat {} ;",
        );
        assert_matches_within_budget(
            &pack,
            "find /var/log -maxdepth 3 -name '.env' -print | xargs cat .env",
        );
    }
}
