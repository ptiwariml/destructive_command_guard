//! Local credential exfiltration packs - protections for local credential files.
//!
//! These packs focus on reads, copies, deletes, and exfiltration of local
//! credential material via shell verbs (cat, cp, mv, rm, scp, base64, source,
//! find -exec, xargs, truncate). Patterns are adapted from
//! karanb-192/claude-code-hooks (MIT, (c) 2026 Karan Bansal) — see
//! `LICENSES/karanb-192-claude-code-hooks.txt`.

pub mod cloud_creds;
pub mod env_files;
pub mod private_keys;
pub mod unix_dotfiles;
