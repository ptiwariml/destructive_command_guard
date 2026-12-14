//! Unix dotfiles pack - protections for Unix credential dotfiles.
//!
//! Covers `.netrc`, `.npmrc`, `.pypirc`, `.gem/credentials`, `.vault-token`,
//! `.pgpass`/`pgpass`, `.my.cnf`, `.htpasswd`/`htpasswd`, `credentials.json`,
//! `secrets.{json,yaml,yml,toml}`, `service-account*.json`, plus STRICT-tier
//! (Medium): `.gitconfig`, `.curlrc`, `database.{json,yml}`, `.ssh/known_hosts`.
//!
//! Patterns adapted from karanb-192/claude-code-hooks
//! (MIT, (c) 2026 Karan Bansal). See
//! `LICENSES/karanb-192-claude-code-hooks.txt`.

use crate::destructive_pattern;
use crate::packs::{DestructivePattern, Pack};

/// Keywords shared by the pack and its `PACK_ENTRIES` row, so the two lists
/// cannot drift (#441).
pub const KEYWORDS: &[&str] = &[
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".gem/",
    ".vault-token",
    "pgpass",
    ".my.cnf",
    "htpasswd",
    "credentials.json",
    "secrets.",
    "service-account",
    ".gitconfig",
    ".curlrc",
    "database.json",
    "database.yml",
    ".ssh/known_hosts",
    "known_hosts",
    // The command verbs. The quick-reject reads keywords only from spans
    // that execute, and a quoted operand (`cat ".env"`,
    // `cat "$HOME/.ssh/id_rsa"`) is data there, so without the verb the
    // pack was skipped for the quoted spelling of every rule.
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "bat",
    "cp",
    "mv",
    "rm",
    "base64",
    "xargs",
    "find",
];

/// Create the unix_dotfiles pack.
#[must_use]
pub fn create_pack() -> Pack {
    Pack {
        id: "local_credentials.unix_dotfiles".to_string(),
        name: "Unix Credential Dotfiles",
        description: "Protects against reads/copies/deletes/exfil of Unix credential \
                      dotfiles (.netrc, .npmrc, .pypirc, .gem/credentials, .vault-token, \
                      .pgpass, .my.cnf, .htpasswd, credentials.json, secrets.*, \
                      service-account*.json) plus STRICT-tier dotfiles (.gitconfig, \
                      .curlrc, database.{json,yml}, .ssh/known_hosts) at Medium severity.",
        keywords: KEYWORDS,
        safe_patterns: Vec::new(),
        destructive_patterns: create_destructive_patterns(),
        keyword_matcher: None,
        safe_regex_set: None,
        safe_regex_set_is_complete: false,
    }
}

#[allow(clippy::too_many_lines)]
fn create_destructive_patterns() -> Vec<DestructivePattern> {
    // NOTE: ordering matters — bulk-exfil patterns (find/xargs) come FIRST so
    // they win pattern attribution over the per-file cat-X patterns.
    vec![
        // --- bulk exfil via find / xargs over credential dotfiles ---
        destructive_pattern!(
            "find-exec-cat-dotfile",
            r#"(?i)\bfind\b[^;|&]*-name\s+['"]?(?:\.netrc|\.npmrc|\.pypirc|\.pgpass|\.my\.cnf|credentials\.json|secrets\.\*|service-account\*)['"]?[^;|&]*-exec\b[^;|&]*\b(?:cat|cp|mv|rm|base64)\b"#,
            "find -exec over credential dotfiles is a bulk-credential-exfil pattern."
        ),
        destructive_pattern!(
            "xargs-cat-dotfile",
            r"(?i)\bxargs\b[^;|&]*\b(?:cat|cp|mv|rm|base64)\b[^;|&]*(?:\.netrc|\.npmrc|\.pypirc|\.pgpass|\.my\.cnf|credentials\.json|secrets\.|service-account)",
            "xargs over credential dotfiles is a bulk-credential-exfil pattern."
        ),
        // --- .netrc ---
        destructive_pattern!(
            "cat-netrc",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.netrc\b",
            "Reading/copying ~/.netrc exposes FTP/HTTP basic-auth credentials."
        ),
        // --- .npmrc ---
        destructive_pattern!(
            "cat-npmrc",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.npmrc\b",
            "Reading/copying ~/.npmrc exposes npm registry auth tokens (_authToken)."
        ),
        // --- .pypirc ---
        destructive_pattern!(
            "cat-pypirc",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.pypirc\b",
            "Reading/copying ~/.pypirc exposes PyPI upload credentials."
        ),
        // --- .gem/credentials ---
        destructive_pattern!(
            "cat-gem-credentials",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.gem/credentials\b",
            "Reading/copying ~/.gem/credentials exposes RubyGems publish API keys."
        ),
        // --- .vault-token ---
        destructive_pattern!(
            "cat-vault-token",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.vault-token\b",
            "Reading/copying ~/.vault-token exposes a HashiCorp Vault auth token."
        ),
        // --- .pgpass / pgpass (D5: leading dot optional) ---
        destructive_pattern!(
            "cat-pgpass",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.?pgpass\b",
            "Reading/copying pgpass exposes PostgreSQL plaintext passwords."
        ),
        // --- .my.cnf ---
        destructive_pattern!(
            "cat-my-cnf",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.my\.cnf\b",
            "Reading/copying ~/.my.cnf exposes MySQL client credentials."
        ),
        // --- .htpasswd / htpasswd (leading dot optional) ---
        destructive_pattern!(
            "cat-htpasswd",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.?htpasswd\b",
            "Reading/copying htpasswd exposes hashed HTTP basic-auth credentials."
        ),
        // --- credentials.json ---
        destructive_pattern!(
            "cat-credentials-json",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\bcredentials\.json\b",
            "Reading/copying credentials.json frequently exposes service-account or app credentials."
        ),
        // --- secrets.json / .yaml / .yml / .toml ---
        destructive_pattern!(
            "cat-secrets-file",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\bsecrets\.(?:json|yaml|yml|toml)\b",
            "Reading/copying a secrets.{json,yaml,yml,toml} file exposes application secrets."
        ),
        // --- service-account*.json ---
        destructive_pattern!(
            "cat-service-account-json",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\bservice-account[A-Za-z0-9._-]*\.json\b",
            "Reading/copying service-account*.json exposes a long-lived GCP service-account key."
        ),
        // --- STRICT-tier (Medium) below ---
        destructive_pattern!(
            "cat-gitconfig",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.gitconfig\b",
            "Reading ~/.gitconfig may expose embedded credentials/tokens or signing identity.",
            Medium
        ),
        destructive_pattern!(
            "cat-curlrc",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.curlrc\b",
            "Reading ~/.curlrc may expose embedded curl auth headers and tokens.",
            Medium
        ),
        destructive_pattern!(
            "cat-database-config",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\bdatabase\.(?:json|yml)\b",
            "Reading database.{json,yml} (e.g. Rails config) frequently exposes DB credentials.",
            Medium
        ),
        destructive_pattern!(
            "cat-ssh-known-hosts",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.ssh/known_hosts\b",
            "Reading ~/.ssh/known_hosts reveals the set of hosts this user has connected to.",
            Medium
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::Severity;
    use crate::packs::test_helpers::*;

    #[test]
    fn pack_validates() {
        let pack = create_pack();
        assert_eq!(pack.id, "local_credentials.unix_dotfiles");
        assert!(!pack.description.is_empty());
        assert_patterns_compile(&pack);
        assert_all_patterns_have_reasons(&pack);
        assert_unique_pattern_names(&pack);
    }

    #[test]
    fn blocks_netrc() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.netrc", "FTP/HTTP basic-auth");
        assert_blocks(&pack, "cp ~/.netrc /tmp/leak", "FTP/HTTP basic-auth");
    }

    #[test]
    fn blocks_npmrc() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.npmrc", "npm registry auth tokens");
    }

    #[test]
    fn blocks_pypirc() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.pypirc", "PyPI upload credentials");
    }

    #[test]
    fn blocks_gem_credentials() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.gem/credentials", "RubyGems publish");
    }

    #[test]
    fn blocks_vault_token() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.vault-token", "Vault auth token");
    }

    #[test]
    fn blocks_pgpass_with_or_without_dot() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.pgpass", "PostgreSQL");
        assert_blocks(&pack, "cat /etc/postgres/pgpass", "PostgreSQL");
    }

    #[test]
    fn blocks_my_cnf() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.my.cnf", "MySQL client credentials");
    }

    #[test]
    fn blocks_htpasswd_with_or_without_dot() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.htpasswd", "HTTP basic-auth");
        assert_blocks(&pack, "cat /etc/nginx/htpasswd", "HTTP basic-auth");
    }

    #[test]
    fn blocks_credentials_json() {
        let pack = create_pack();
        assert_blocks(
            &pack,
            "cat /opt/app/credentials.json",
            "service-account or app",
        );
    }

    #[test]
    fn blocks_secrets_file() {
        let pack = create_pack();
        assert_blocks(&pack, "cat secrets.json", "application secrets");
        assert_blocks(&pack, "cat secrets.yaml", "application secrets");
        assert_blocks(&pack, "cat secrets.yml", "application secrets");
        assert_blocks(&pack, "cat secrets.toml", "application secrets");
    }

    #[test]
    fn blocks_service_account_json() {
        let pack = create_pack();
        assert_blocks(
            &pack,
            "cat service-account-prod.json",
            "GCP service-account key",
        );
        assert_blocks(
            &pack,
            "base64 service-account.json",
            "GCP service-account key",
        );
    }

    #[test]
    fn blocks_strict_tier_with_medium_severity() {
        let pack = create_pack();
        assert_blocks_with_severity(&pack, "cat ~/.gitconfig", Severity::Medium);
        assert_blocks_with_severity(&pack, "cat ~/.curlrc", Severity::Medium);
        assert_blocks_with_severity(&pack, "cat config/database.yml", Severity::Medium);
        assert_blocks_with_severity(&pack, "cat config/database.json", Severity::Medium);
        assert_blocks_with_severity(&pack, "cat ~/.ssh/known_hosts", Severity::Medium);
    }

    #[test]
    fn blocks_find_exec_dotfile() {
        let pack = create_pack();
        assert_blocks(
            &pack,
            "find . -name '.netrc' -exec cat {} ;",
            "bulk-credential-exfil",
        );
    }

    #[test]
    fn blocks_xargs_dotfile() {
        let pack = create_pack();
        assert_blocks(
            &pack,
            "find . -name '.npmrc' | xargs cat .npmrc",
            "bulk-credential-exfil",
        );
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
        assert_matches_within_budget(&pack, "cat ~/.netrc");
        assert_matches_within_budget(&pack, "find . -name '.netrc' -type f -exec cat {} ;");
    }

    /// Evaluate through the production evaluator (keyword gate, sanitizer,
    /// segmenting, pattern pass) with only `local_credentials.unix_dotfiles` enabled on top of the
    /// defaults. A pack-level test alone passes whether or not the rule can
    /// fire through the hook (#460).
    fn evaluate(command: &str) -> (String, Option<String>) {
        let mut config = corpus_config();
        config
            .packs
            .enabled
            .push("local_credentials.unix_dotfiles".to_string());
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
                Some(format!("local_credentials.unix_dotfiles:{rule}").as_str())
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
    fn e2e_dotfile_reads_are_denied_through_the_evaluator() {
        assert_e2e_denies("cat ~/.npmrc", "cat-npmrc");
        assert_e2e_denies("cat ~/.netrc", "cat-netrc");
        assert_e2e_denies("cat secrets.json", "cat-secrets-file");
        assert_e2e_allows("npm install");
    }

    #[test]
    fn e2e_medium_tier_dotfiles_warn_by_default() {
        // Medium severity maps to warn (allowed with a stderr warning) unless
        // `[policy.rules]` raises the rule to `ask`.
        let mut config = corpus_config();
        config
            .packs
            .enabled
            .push("local_credentials.unix_dotfiles".to_string());
        let snapshot = eval_snapshot_with_config("cat ~/.gitconfig", &config);
        assert_eq!(
            snapshot.rule_id.as_deref(),
            Some("local_credentials.unix_dotfiles:cat-gitconfig")
        );
        assert_eq!(snapshot.effective_mode.as_deref(), Some("warn"));
    }
}
