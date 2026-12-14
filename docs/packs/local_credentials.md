# local_credentials

This document describes packs in the `local_credentials` category.

## Packs in this Category

- [Cloud Credentials](#local_credentialscloud_creds)
- [Env Files](#local_credentialsenv_files)
- [Private Keys](#local_credentialsprivate_keys)
- [Unix Credential Dotfiles](#local_credentialsunix_dotfiles)

---

## Cloud Credentials

**Pack ID:** `local_credentials.cloud_creds`

Protects against reads/copies/deletes/exfil of cloud-provider credentials (~/.aws/credentials, ~/.aws/config, ~/.azure/credentials, ~/.azure/accessTokens, ~/.config/gcloud/{credentials,tokens}, ~/.kube/config, ~/.docker/config.json) via cat, cp, rm, base64.

### Keywords

Commands containing these keywords are checked against this pack:

- `.aws/`
- `.azure/`
- `gcloud`
- `.kube/`
- `.docker/`
- `accessTokens`
- `kubeconfig`
- `cat`
- `less`
- `more`
- `head`
- `tail`
- `bat`
- `cp`
- `mv`
- `rm`
- `base64`

### Destructive Patterns (Blocked)

These patterns match potentially destructive commands:

| Pattern Name | Reason | Severity |
|--------------|--------|----------|
| `cat-aws-credentials` | Reading ~/.aws/credentials exposes long-lived AWS access keys. | high |
| `cp-rm-base64-aws-credentials` | Copying/moving/removing/encoding ~/.aws/credentials risks AWS-key leakage. | high |
| `cat-aws-config` | Reading/copying ~/.aws/config exposes AWS profile/SSO configuration. | high |
| `cat-azure-credentials` | Reading/copying ~/.azure/credentials exposes Azure service-principal credentials. | high |
| `cat-azure-access-tokens` | Reading/copying ~/.azure/accessTokens exposes Azure CLI auth tokens. | high |
| `cat-gcloud-credentials` | Reading/copying gcloud credentials.db exposes GCP user/service credentials. | high |
| `cat-gcloud-tokens` | Reading/copying gcloud access_tokens.db exposes short-lived GCP tokens. | high |
| `cat-kubeconfig` | Reading ~/.kube/config exposes cluster credentials and tokens. | high |
| `cp-rm-base64-kubeconfig` | Copying/moving/removing/encoding ~/.kube/config risks cluster-credential leakage. | high |
| `cat-docker-config` | Reading/copying ~/.docker/config.json exposes registry auth tokens. | high |

### Allowlist Guidance

To allowlist a specific rule from this pack, add to your allowlist:

```toml
[[allow]]
rule = "local_credentials.cloud_creds:<pattern-name>"
reason = "Your reason here"
```

To allowlist all rules from this pack (use with caution):

```toml
[[allow]]
rule = "local_credentials.cloud_creds:*"
reason = "Your reason here"
risk_acknowledged = true
```

---

## Env Files

**Pack ID:** `local_credentials.env_files`

Protects project dotenv files (`.env`, `.env.<suffix>`, `.envrc`) against reads, sourcing, base64 encoding, copies, moves and deletes via cat/less/head/tail/bat, source/., base64, cp, mv, rm, find -exec and xargs. Template files (`.env.example`, `.env.sample`, `.env.template`, ...) are exempt per operand, so `cp .env .env.example` is still denied (opt-in).

### Keywords

Commands containing these keywords are checked against this pack:

- `.env`
- `.envrc`
- `cat`
- `less`
- `more`
- `head`
- `tail`
- `bat`
- `cp`
- `mv`
- `rm`
- `base64`
- `source`
- `xargs`
- `find`

### Destructive Patterns (Blocked)

These patterns match potentially destructive commands:

| Pattern Name | Reason | Severity |
|--------------|--------|----------|
| `find-exec-cat-env` | find -exec cat/cp/mv/rm/base64 over .env files is a bulk credential-exfiltration pattern. | high |
| `xargs-cat-env` | xargs cat/cp/mv/rm/base64 over .env files is a bulk credential-exfiltration pattern. | high |
| `source-env` | Sourcing a .env file loads its credentials into the shell, where any later command can print or send them. | high |
| `cat-envrc` | Reading/sourcing a .envrc file exposes direnv-managed credentials. | high |
| `cat-env` | Reading a .env file prints its credentials into the agent transcript. Read the template (.env.example) or use a secrets manager instead. | high |
| `cp-env` | Copying a .env file risks credential leakage to unintended (often committed) locations. | high |
| `mv-env` | Moving a .env file away breaks the application and can leave the only copy of its secrets somewhere unexpected. | high |
| `rm-env` | Removing a .env file destroys the only local copy of the project's secrets; it is normally gitignored and cannot be recovered. | high |
| `base64-env` | Base64-encoding a .env file is a common credential-exfiltration prelude. | high |

### Allowlist Guidance

To allowlist a specific rule from this pack, add to your allowlist:

```toml
[[allow]]
rule = "local_credentials.env_files:<pattern-name>"
reason = "Your reason here"
```

To allowlist all rules from this pack (use with caution):

```toml
[[allow]]
rule = "local_credentials.env_files:*"
reason = "Your reason here"
risk_acknowledged = true
```

---

## Private Keys

**Pack ID:** `local_credentials.private_keys`

Protects against reads/copies/deletes/exfil of TLS and SSH private keys (id_rsa, id_ed25519, *.pem, *.key, *.p12/.pfx, *.keystore/.jks, authorized_keys) via cat, cp, mv, rm, and base64.

### Keywords

Commands containing these keywords are checked against this pack:

- `id_rsa`
- `id_ed25519`
- `id_ecdsa`
- `id_dsa`
- `.pem`
- `.key`
- `.p12`
- `.pfx`
- `.keystore`
- `.jks`
- `authorized_keys`
- `cat`
- `less`
- `more`
- `head`
- `tail`
- `bat`
- `cp`
- `mv`
- `rm`
- `base64`

### Destructive Patterns (Blocked)

These patterns match potentially destructive commands:

| Pattern Name | Reason | Severity |
|--------------|--------|----------|
| `cat-id-rsa` | Reading an SSH private key (id_rsa) exposes the credential. | high |
| `cat-id-ed25519` | Reading an SSH private key (id_ed25519) exposes the credential. | high |
| `cat-id-ecdsa` | Reading an SSH private key (id_ecdsa) exposes the credential. | high |
| `cat-id-dsa` | Reading an SSH private key (id_dsa) exposes the credential. | high |
| `cp-mv-rm-ssh-key` | Copying/moving/removing an SSH private key risks credential leakage or lockout. | high |
| `base64-ssh-key` | Base64-encoding an SSH private key is a common credential-exfil prelude. | high |
| `cat-pem` | Reading a .pem file exposes TLS/SSH/key material. | high |
| `cp-mv-rm-pem` | Copying/moving/removing/encoding a .pem file risks key-material leakage. | high |
| `cat-key-file` | Reading a .key file exposes private-key material. | high |
| `cp-mv-rm-key-file` | Copying/moving/removing/encoding a .key file risks key-material leakage. | high |
| `cat-cp-mv-rm-p12` | Reading/copying/removing/encoding a PKCS#12 archive exposes private keys + certs. | high |
| `cat-cp-mv-rm-keystore` | Reading/copying/removing/encoding a Java keystore exposes private keys + certs. | high |
| `cat-authorized-keys` | Reading authorized_keys reveals which public keys can log in as this user. | medium |
| `cp-mv-rm-authorized-keys` | Modifying authorized_keys can grant/revoke SSH access. Verify before proceeding. | high |

### Allowlist Guidance

To allowlist a specific rule from this pack, add to your allowlist:

```toml
[[allow]]
rule = "local_credentials.private_keys:<pattern-name>"
reason = "Your reason here"
```

To allowlist all rules from this pack (use with caution):

```toml
[[allow]]
rule = "local_credentials.private_keys:*"
reason = "Your reason here"
risk_acknowledged = true
```

---

## Unix Credential Dotfiles

**Pack ID:** `local_credentials.unix_dotfiles`

Protects against reads/copies/deletes/exfil of Unix credential dotfiles (.netrc, .npmrc, .pypirc, .gem/credentials, .vault-token, .pgpass, .my.cnf, .htpasswd, credentials.json, secrets.*, service-account*.json) plus STRICT-tier dotfiles (.gitconfig, .curlrc, database.{json,yml}, .ssh/known_hosts) at Medium severity.

### Keywords

Commands containing these keywords are checked against this pack:

- `.netrc`
- `.npmrc`
- `.pypirc`
- `.gem/`
- `.vault-token`
- `pgpass`
- `.my.cnf`
- `htpasswd`
- `credentials.json`
- `secrets.`
- `service-account`
- `.gitconfig`
- `.curlrc`
- `database.json`
- `database.yml`
- `.ssh/known_hosts`
- `known_hosts`
- `cat`
- `less`
- `more`
- `head`
- `tail`
- `bat`
- `cp`
- `mv`
- `rm`
- `base64`
- `xargs`
- `find`

### Destructive Patterns (Blocked)

These patterns match potentially destructive commands:

| Pattern Name | Reason | Severity |
|--------------|--------|----------|
| `find-exec-cat-dotfile` | find -exec over credential dotfiles is a bulk-credential-exfil pattern. | high |
| `xargs-cat-dotfile` | xargs over credential dotfiles is a bulk-credential-exfil pattern. | high |
| `cat-netrc` | Reading/copying ~/.netrc exposes FTP/HTTP basic-auth credentials. | high |
| `cat-npmrc` | Reading/copying ~/.npmrc exposes npm registry auth tokens (_authToken). | high |
| `cat-pypirc` | Reading/copying ~/.pypirc exposes PyPI upload credentials. | high |
| `cat-gem-credentials` | Reading/copying ~/.gem/credentials exposes RubyGems publish API keys. | high |
| `cat-vault-token` | Reading/copying ~/.vault-token exposes a HashiCorp Vault auth token. | high |
| `cat-pgpass` | Reading/copying pgpass exposes PostgreSQL plaintext passwords. | high |
| `cat-my-cnf` | Reading/copying ~/.my.cnf exposes MySQL client credentials. | high |
| `cat-htpasswd` | Reading/copying htpasswd exposes hashed HTTP basic-auth credentials. | high |
| `cat-credentials-json` | Reading/copying credentials.json frequently exposes service-account or app credentials. | high |
| `cat-secrets-file` | Reading/copying a secrets.{json,yaml,yml,toml} file exposes application secrets. | high |
| `cat-service-account-json` | Reading/copying service-account*.json exposes a long-lived GCP service-account key. | high |
| `cat-gitconfig` | Reading ~/.gitconfig may expose embedded credentials/tokens or signing identity. | medium |
| `cat-curlrc` | Reading ~/.curlrc may expose embedded curl auth headers and tokens. | medium |
| `cat-database-config` | Reading database.{json,yml} (e.g. Rails config) frequently exposes DB credentials. | medium |
| `cat-ssh-known-hosts` | Reading ~/.ssh/known_hosts reveals the set of hosts this user has connected to. | medium |

### Allowlist Guidance

To allowlist a specific rule from this pack, add to your allowlist:

```toml
[[allow]]
rule = "local_credentials.unix_dotfiles:<pattern-name>"
reason = "Your reason here"
```

To allowlist all rules from this pack (use with caution):

```toml
[[allow]]
rule = "local_credentials.unix_dotfiles:*"
reason = "Your reason here"
risk_acknowledged = true
```

---
