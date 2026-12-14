//! Local credential packs - protections for local credential files.
//!
//! Opt-in (`enabled = ["local_credentials"]`). These packs cover reads,
//! copies, moves, deletes and encodings of local credential material via shell
//! verbs (cat/less/head/tail/bat, cp, mv, rm, base64, source, find -exec,
//! xargs). This is a *disclosure* policy, like `secret_disclosure`: dcg's
//! default policy deliberately leaves reads alone, so nothing here is on by
//! default.
//!
//! - `local_credentials.env_files` - project `.env` / `.env.<suffix>` /
//!   `.envrc` files; template files are exempt per operand.
//! - `local_credentials.private_keys` - SSH/TLS private keys, PKCS#12, Java
//!   keystores, `authorized_keys`.
//! - `local_credentials.cloud_creds` - AWS, Azure, gcloud, kubeconfig and
//!   Docker registry credentials.
//! - `local_credentials.unix_dotfiles` - `.netrc`, `.npmrc`, `.pypirc`,
//!   `.pgpass`, `.my.cnf`, `secrets.*`, service-account JSON, and Medium-tier
//!   `.gitconfig` / `.curlrc` / `database.{json,yml}` / `known_hosts`.
//!
//! Patterns are adapted from karanb-192/claude-code-hooks
//! (MIT, (c) 2026 Karan Bansal) - see `LICENSES/karanb-192-claude-code-hooks.txt`.

pub mod cloud_creds;
pub mod env_files;
pub mod private_keys;
pub mod unix_dotfiles;
