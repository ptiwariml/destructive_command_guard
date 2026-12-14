//! Cloud credentials pack - protections for AWS/Azure/GCP/K8s/Docker creds.
//!
//! Covers `~/.aws/credentials`, `~/.aws/config`, `~/.azure/credentials`,
//! `~/.azure/accessTokens`, `~/.config/gcloud/{credentials,tokens}`,
//! `~/.kube/config`, and `~/.docker/config.json`. Verbs: cat/cp/rm/base64.
//!
//! Patterns adapted from karanb-192/claude-code-hooks
//! (MIT, (c) 2026 Karan Bansal). See
//! `LICENSES/karanb-192-claude-code-hooks.txt`.

use crate::destructive_pattern;
use crate::packs::{DestructivePattern, Pack};

/// Keywords shared by the pack and its `PACK_ENTRIES` row, so the two lists
/// cannot drift (#441).
pub const KEYWORDS: &[&str] = &[
    ".aws/",
    ".azure/",
    "gcloud",
    ".kube/",
    ".docker/",
    "accessTokens",
    "kubeconfig",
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
];

/// Create the cloud_creds pack.
#[must_use]
pub fn create_pack() -> Pack {
    Pack {
        id: "local_credentials.cloud_creds".to_string(),
        name: "Cloud Credentials",
        description: "Protects against reads/copies/deletes/exfil of cloud-provider \
                      credentials (~/.aws/credentials, ~/.aws/config, \
                      ~/.azure/credentials, ~/.azure/accessTokens, \
                      ~/.config/gcloud/{credentials,tokens}, ~/.kube/config, \
                      ~/.docker/config.json) via cat, cp, rm, base64.",
        keywords: KEYWORDS,
        safe_patterns: Vec::new(),
        destructive_patterns: create_destructive_patterns(),
        keyword_matcher: None,
        safe_regex_set: None,
        safe_regex_set_is_complete: false,
    }
}

fn create_destructive_patterns() -> Vec<DestructivePattern> {
    vec![
        // --- AWS ---
        destructive_pattern!(
            "cat-aws-credentials",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\.aws/credentials\b",
            "Reading ~/.aws/credentials exposes long-lived AWS access keys."
        ),
        destructive_pattern!(
            "cp-rm-base64-aws-credentials",
            r"(?i)\b(?:cp|mv|rm|base64)\b[^;|&]*\.aws/credentials\b",
            "Copying/moving/removing/encoding ~/.aws/credentials risks AWS-key leakage."
        ),
        destructive_pattern!(
            "cat-aws-config",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.aws/config\b",
            "Reading/copying ~/.aws/config exposes AWS profile/SSO configuration."
        ),
        // --- Azure ---
        destructive_pattern!(
            "cat-azure-credentials",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.azure/credentials\b",
            "Reading/copying ~/.azure/credentials exposes Azure service-principal credentials."
        ),
        destructive_pattern!(
            "cat-azure-access-tokens",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.azure/accessTokens\b",
            "Reading/copying ~/.azure/accessTokens exposes Azure CLI auth tokens."
        ),
        // --- GCP / gcloud ---
        destructive_pattern!(
            "cat-gcloud-credentials",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*gcloud/credentials\b",
            "Reading/copying gcloud credentials.db exposes GCP user/service credentials."
        ),
        destructive_pattern!(
            "cat-gcloud-tokens",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*gcloud/access_tokens\b",
            "Reading/copying gcloud access_tokens.db exposes short-lived GCP tokens."
        ),
        // --- Kubernetes ---
        destructive_pattern!(
            "cat-kubeconfig",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\.kube/config\b",
            "Reading ~/.kube/config exposes cluster credentials and tokens."
        ),
        destructive_pattern!(
            "cp-rm-base64-kubeconfig",
            r"(?i)\b(?:cp|mv|rm|base64)\b[^;|&]*\.kube/config\b",
            "Copying/moving/removing/encoding ~/.kube/config risks cluster-credential leakage."
        ),
        // --- Docker ---
        destructive_pattern!(
            "cat-docker-config",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.docker/config\.json\b",
            "Reading/copying ~/.docker/config.json exposes registry auth tokens."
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
        assert_eq!(pack.id, "local_credentials.cloud_creds");
        assert!(!pack.description.is_empty());
        assert_patterns_compile(&pack);
        assert_all_patterns_have_reasons(&pack);
        assert_unique_pattern_names(&pack);
    }

    #[test]
    fn blocks_aws_credentials_read() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.aws/credentials", "AWS access keys");
        assert_blocks(&pack, "less ~/.aws/credentials", "AWS access keys");
    }

    #[test]
    fn blocks_aws_credentials_cp_rm() {
        let pack = create_pack();
        assert_blocks(&pack, "cp ~/.aws/credentials /tmp/leak", "AWS-key leakage");
        assert_blocks(&pack, "rm ~/.aws/credentials", "AWS-key leakage");
        assert_blocks(&pack, "base64 ~/.aws/credentials", "AWS-key leakage");
    }

    #[test]
    fn blocks_aws_config() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.aws/config", "AWS profile");
    }

    #[test]
    fn blocks_azure_credentials() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.azure/credentials", "Azure service-principal");
        assert_blocks(&pack, "cat ~/.azure/accessTokens", "Azure CLI auth tokens");
    }

    #[test]
    fn blocks_gcloud_credentials() {
        let pack = create_pack();
        assert_blocks(
            &pack,
            "cat ~/.config/gcloud/credentials.db",
            "GCP user/service credentials",
        );
        assert_blocks(
            &pack,
            "cat ~/.config/gcloud/access_tokens.db",
            "short-lived GCP tokens",
        );
    }

    #[test]
    fn blocks_kubeconfig() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.kube/config", "cluster credentials");
        assert_blocks(&pack, "cp ~/.kube/config /tmp/leak", "cluster-credential");
        assert_blocks(&pack, "base64 ~/.kube/config", "cluster-credential");
    }

    #[test]
    fn blocks_docker_config() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.docker/config.json", "registry auth tokens");
        assert_blocks(
            &pack,
            "cp ~/.docker/config.json /tmp/leak",
            "registry auth tokens",
        );
    }

    #[test]
    fn ignores_unrelated_commands() {
        let pack = create_pack();
        assert_no_match(&pack, "ls -la");
        assert_no_match(&pack, "kubectl get pods");
        assert_no_match(&pack, "aws s3 ls");
        assert_no_match(&pack, "docker ps");
    }

    #[test]
    fn complex_pattern_within_budget() {
        let pack = create_pack();
        assert_matches_within_budget(&pack, "cat ~/.aws/credentials");
        assert_matches_within_budget(&pack, "base64 ~/.kube/config");
    }

    /// Evaluate through the production evaluator (keyword gate, sanitizer,
    /// segmenting, pattern pass) with only `local_credentials.cloud_creds` enabled on top of the
    /// defaults. A pack-level test alone passes whether or not the rule can
    /// fire through the hook (#460).
    fn evaluate(command: &str) -> (String, Option<String>) {
        let mut config = corpus_config();
        config
            .packs
            .enabled
            .push("local_credentials.cloud_creds".to_string());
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
                Some(format!("local_credentials.cloud_creds:{rule}").as_str())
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
    fn e2e_cloud_credential_reads_are_denied_through_the_evaluator() {
        assert_e2e_denies("cat ~/.aws/credentials", "cat-aws-credentials");
        assert_e2e_denies(
            "cp ~/.aws/credentials /tmp/x",
            "cp-rm-base64-aws-credentials",
        );
        assert_e2e_denies("cat ~/.kube/config", "cat-kubeconfig");
        assert_e2e_allows("aws sts get-caller-identity");
        assert_e2e_allows("kubectl get pods");
    }
}
