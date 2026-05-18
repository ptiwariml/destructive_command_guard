//! Private keys pack - protections against reads/copies/deletes of TLS/SSH keys.
//!
//! Covers SSH private keys (id_rsa, id_ed25519, id_ecdsa, id_dsa), PEM/KEY
//! material, PKCS#12 (.p12/.pfx), Java keystores (.keystore/.jks), and
//! `authorized_keys`. Verbs: cat/cp/mv/rm/base64.
//!
//! Patterns adapted from karanb-192/claude-code-hooks
//! (MIT, (c) 2026 Karan Bansal). See
//! `LICENSES/karanb-192-claude-code-hooks.txt`.

use crate::destructive_pattern;
use crate::packs::{DestructivePattern, Pack, SafePattern};

/// Create the private_keys pack.
#[must_use]
pub fn create_pack() -> Pack {
    Pack {
        id: "local_credentials.private_keys".to_string(),
        name: "Private Keys",
        description: "Protects against reads/copies/deletes/exfil of TLS and SSH private \
                      keys (id_rsa, id_ed25519, *.pem, *.key, *.p12/.pfx, \
                      *.keystore/.jks, authorized_keys) via cat, cp, mv, rm, and base64.",
        keywords: &[
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".keystore",
            ".jks",
            "authorized_keys",
        ],
        safe_patterns: create_safe_patterns(),
        destructive_patterns: create_destructive_patterns(),
        keyword_matcher: None,
        safe_regex_set: None,
        safe_regex_set_is_complete: false,
    }
}

fn create_safe_patterns() -> Vec<SafePattern> {
    vec![]
}

fn create_destructive_patterns() -> Vec<DestructivePattern> {
    vec![
        // --- SSH private keys ---
        destructive_pattern!(
            "cat-id-rsa",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\bid_rsa\b",
            "Reading an SSH private key (id_rsa) exposes the credential."
        ),
        destructive_pattern!(
            "cat-id-ed25519",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\bid_ed25519\b",
            "Reading an SSH private key (id_ed25519) exposes the credential."
        ),
        destructive_pattern!(
            "cat-id-ecdsa",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\bid_ecdsa\b",
            "Reading an SSH private key (id_ecdsa) exposes the credential."
        ),
        destructive_pattern!(
            "cat-id-dsa",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\bid_dsa\b",
            "Reading an SSH private key (id_dsa) exposes the credential."
        ),
        destructive_pattern!(
            "cp-mv-rm-ssh-key",
            r"(?i)\b(?:cp|mv|rm)\b[^;|&]*\bid_(?:rsa|ed25519|ecdsa|dsa)\b",
            "Copying/moving/removing an SSH private key risks credential leakage or lockout."
        ),
        destructive_pattern!(
            "base64-ssh-key",
            r"(?i)\bbase64\b[^;|&]*\bid_(?:rsa|ed25519|ecdsa|dsa)\b",
            "Base64-encoding an SSH private key is a common credential-exfil prelude."
        ),
        // --- PEM ---
        destructive_pattern!(
            "cat-pem",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\.pem\b",
            "Reading a .pem file exposes TLS/SSH/key material."
        ),
        destructive_pattern!(
            "cp-mv-rm-pem",
            r"(?i)\b(?:cp|mv|rm|base64)\b[^;|&]*\.pem\b",
            "Copying/moving/removing/encoding a .pem file risks key-material leakage."
        ),
        // --- KEY ---
        destructive_pattern!(
            "cat-key-file",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\b[A-Za-z0-9._-]+\.key\b",
            "Reading a .key file exposes private-key material."
        ),
        destructive_pattern!(
            "cp-mv-rm-key-file",
            r"(?i)\b(?:cp|mv|rm|base64)\b[^;|&]*\b[A-Za-z0-9._-]+\.key\b",
            "Copying/moving/removing/encoding a .key file risks key-material leakage."
        ),
        // --- PKCS#12 (.p12 / .pfx) ---
        destructive_pattern!(
            "cat-cp-mv-rm-p12",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.(?:p12|pfx)\b",
            "Reading/copying/removing/encoding a PKCS#12 archive exposes private keys + certs."
        ),
        // --- Java keystores (.keystore / .jks) ---
        destructive_pattern!(
            "cat-cp-mv-rm-keystore",
            r"(?i)\b(?:cat|less|more|head|tail|bat|cp|mv|rm|base64)\b[^;|&]*\.(?:keystore|jks)\b",
            "Reading/copying/removing/encoding a Java keystore exposes private keys + certs."
        ),
        // --- authorized_keys ---
        destructive_pattern!(
            "cat-authorized-keys",
            r"(?i)\b(?:cat|less|more|head|tail|bat)\b[^;|&]*\bauthorized_keys\b",
            "Reading authorized_keys reveals which public keys can log in as this user.",
            Medium
        ),
        destructive_pattern!(
            "cp-mv-rm-authorized-keys",
            r"(?i)\b(?:cp|mv|rm|base64)\b[^;|&]*\bauthorized_keys\b",
            "Modifying authorized_keys can grant/revoke SSH access. Verify before proceeding."
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::test_helpers::*;
    use crate::packs::Severity;

    #[test]
    fn pack_validates() {
        let pack = create_pack();
        assert_eq!(pack.id, "local_credentials.private_keys");
        assert!(!pack.description.is_empty());
        assert_patterns_compile(&pack);
        assert_all_patterns_have_reasons(&pack);
        assert_unique_pattern_names(&pack);
    }

    #[test]
    fn blocks_ssh_key_reads() {
        let pack = create_pack();
        assert_blocks(&pack, "cat ~/.ssh/id_rsa", "id_rsa");
        assert_blocks(&pack, "cat ~/.ssh/id_ed25519", "id_ed25519");
        assert_blocks(&pack, "cat ~/.ssh/id_ecdsa", "id_ecdsa");
        assert_blocks(&pack, "cat ~/.ssh/id_dsa", "id_dsa");
        assert_blocks(&pack, "less ~/.ssh/id_rsa", "id_rsa");
    }

    #[test]
    fn blocks_ssh_key_cp_mv_rm() {
        let pack = create_pack();
        assert_blocks(&pack, "cp ~/.ssh/id_rsa /tmp/leak", "Copying");
        assert_blocks(&pack, "mv ~/.ssh/id_ed25519 /tmp/leak", "moving");
        assert_blocks(&pack, "rm ~/.ssh/id_ecdsa", "removing");
    }

    #[test]
    fn blocks_base64_ssh_key() {
        let pack = create_pack();
        assert_blocks(&pack, "base64 ~/.ssh/id_rsa", "exfil");
    }

    #[test]
    fn blocks_pem_operations() {
        let pack = create_pack();
        assert_blocks(&pack, "cat /etc/ssl/server.pem", "Reading a .pem");
        assert_blocks(&pack, "cp /etc/ssl/server.pem /tmp/leak", "leakage");
        assert_blocks(&pack, "base64 /etc/ssl/server.pem", "leakage");
    }

    #[test]
    fn blocks_key_operations() {
        let pack = create_pack();
        assert_blocks(&pack, "cat /etc/ssl/private/server.key", "Reading a .key");
        assert_blocks(&pack, "cp server.key /tmp/leak", "leakage");
    }

    #[test]
    fn blocks_p12_pfx_operations() {
        let pack = create_pack();
        assert_blocks(&pack, "cat client.p12", "PKCS#12");
        assert_blocks(&pack, "cat client.pfx", "PKCS#12");
        assert_blocks(&pack, "cp keystore.p12 /tmp/leak", "PKCS#12");
    }

    #[test]
    fn blocks_keystore_jks_operations() {
        let pack = create_pack();
        assert_blocks(&pack, "cat /opt/app/keystore.jks", "Java keystore");
        assert_blocks(&pack, "cp prod.keystore /tmp/leak", "Java keystore");
    }

    #[test]
    fn blocks_authorized_keys_with_medium_severity() {
        let pack = create_pack();
        assert_blocks_with_severity(
            &pack,
            "cat ~/.ssh/authorized_keys",
            Severity::Medium,
        );
        assert_blocks(&pack, "cp ~/.ssh/authorized_keys /tmp/x", "SSH access");
    }

    #[test]
    fn ignores_unrelated_commands() {
        let pack = create_pack();
        assert_no_match(&pack, "ls -la");
        assert_no_match(&pack, "git status");
        assert_no_match(&pack, "echo hello");
    }

    #[test]
    fn complex_pattern_within_budget() {
        let pack = create_pack();
        assert_matches_within_budget(&pack, "cat /etc/ssl/certs/server.pem");
        assert_matches_within_budget(&pack, "cp ~/.ssh/id_rsa /tmp/leak");
    }
}
