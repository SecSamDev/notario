//! notario-server: the central Notario CA server.

mod acme;
mod api;
mod audit;
mod audit_chain;
mod authz;
mod clientip;
mod codesign;
mod config;
mod crypto;
mod db;
mod device;
mod error;
mod external;
mod forward;
mod jobs;
mod keystore;
mod metrics;
mod notify;
mod ocsp;
mod oidc;
mod paths;
mod public;
mod ratelimit;
mod scanner;
mod scope;
mod signer;
mod ssh;
mod state;
mod tls;
mod totp;
mod web;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use config::Config;
use keystore::{Delegate, SshCaKind};
use notario_core::{CertificateAuthority, KeyAlgorithm, Subject, inspect, keys};
use paths::{DataDir, write_private};
use state::{AppState, Inner};
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "notario-server",
    version,
    about = "Notario, the central homelab CA: web UI, REST API, ACME, trust installers"
)]
struct Cli {
    /// Data directory (config, database, intermediate key).
    #[arg(long, global = true, env = "NOTARIO_DATA_DIR", default_value = "/var/lib/notario")]
    data_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct InitArgs {
    /// DNS name clients use for this server, e.g. ca.lan
    #[arg(long)]
    hostname: String,
    /// Extra names or IPs for the server's HTTPS certificate.
    #[arg(long = "extra-name")]
    extra_names: Vec<String>,
    /// Common name of the intermediate CA.
    #[arg(long, default_value = "Homelab Intermediate CA")]
    ca_name: String,
    #[arg(long, default_value = "Homelab")]
    org: String,
    #[arg(long, default_value = "admin")]
    admin_user: String,
    #[arg(long, default_value = "0.0.0.0:80")]
    http_listen: String,
    #[arg(long, default_value = "0.0.0.0:443")]
    https_listen: String,
    /// Encrypt the intermediate key with a passphrase (prompted; at runtime read from
    /// NOTARIO_KEY_PASSPHRASE, NOTARIO_KEY_PASSPHRASE_FILE or the systemd credential notario-key-passphrase).
    #[arg(long, conflicts_with = "pkcs11_module")]
    encrypt_key: bool,
    /// Generate the intermediate key on a PKCS#11 token instead of a file: path of the module,
    /// e.g. /usr/lib/x86_64-linux-gnu/libykcs11.so. The PIN is read from NOTARIO_PKCS11_PIN,
    /// NOTARIO_PKCS11_PIN_FILE, the systemd credential notario-pkcs11-pin or the terminal.
    #[arg(long, requires = "pkcs11_token")]
    pkcs11_module: Option<PathBuf>,
    /// Label of the PKCS#11 token.
    #[arg(long)]
    pkcs11_token: Option<String>,
    /// Label for the new key pair on the token.
    #[arg(long, default_value = "notario-intermediate")]
    pkcs11_key_label: String,
    /// File with the PIN, written to config.toml so the server can read it at start.
    #[arg(long)]
    pkcs11_pin_file: Option<PathBuf>,
    /// Intermediate key type: ecdsa-p384 (default), ecdsa-p256, rsa3072, rsa4096.
    #[arg(long, default_value = "ecdsa-p384")]
    key_type: KeyAlgorithm,
    /// Don't create the SSH user and host CAs now (`ssh init` creates them later). By default
    /// they follow the intermediate: Ed25519 keys sealed with master.key, or ECDSA P-256 keys
    /// on the same PKCS#11 token.
    #[arg(long)]
    no_ssh: bool,
}

#[derive(clap::Args)]
struct SshInitArgs {
    /// Create only this CA.
    #[arg(long)]
    only: Option<SshCaKind>,
    /// Key type. Default: ed25519 in a file, ecdsa-p256 on a token.
    #[arg(long)]
    key_type: Option<SshKeyType>,
    /// Keep the keys in files sealed with master.key, even when the intermediate is on a token.
    #[arg(long, conflicts_with = "pkcs11_module")]
    file: bool,
    /// Generate the keys on this PKCS#11 module's token. Default: the intermediate's token when
    /// it is on one, otherwise files.
    #[arg(long, requires = "pkcs11_token")]
    pkcs11_module: Option<PathBuf>,
    /// Label of the PKCS#11 token.
    #[arg(long)]
    pkcs11_token: Option<String>,
    /// File with the token PIN, written to config.toml.
    #[arg(long)]
    pkcs11_pin_file: Option<PathBuf>,
    /// Label of the user CA key pair on the token.
    #[arg(long, default_value = "notario-ssh-user-ca")]
    user_key_label: String,
    /// Label of the host CA key pair on the token.
    #[arg(long, default_value = "notario-ssh-host-ca")]
    host_key_label: String,
}

/// Key types an SSH CA can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SshKeyType {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
}

#[derive(Subcommand)]
enum SshCmd {
    /// Create the SSH user and host CAs. New installs get them from `init`; this is for
    /// installs from before 0.5, or ones made with `init --no-ssh`. Restart the server after.
    Init(SshInitArgs),
}

#[derive(clap::Args)]
struct TsaInitArgs {
    /// Key type: rsa3072 (default: what Authenticode verifiers everywhere accept), rsa4096,
    /// ecdsa-p256, ecdsa-p384.
    #[arg(long, default_value = "rsa3072")]
    key_type: KeyAlgorithm,
    /// Common name of the TSA certificate.
    #[arg(long, default_value = "Timestamp Authority")]
    name: String,
    /// Certificate validity in days (at most 5 years, and never past the intermediate).
    #[arg(long, default_value_t = 1825)]
    days: u32,
    /// Keep the key in a file sealed with master.key, even when the intermediate is on a token.
    #[arg(long, conflicts_with = "pkcs11_module")]
    file: bool,
    /// Generate the key on this PKCS#11 module's token. Default: the intermediate's token when
    /// it is on one, otherwise a file.
    #[arg(long, requires = "pkcs11_token")]
    pkcs11_module: Option<PathBuf>,
    /// Label of the PKCS#11 token.
    #[arg(long)]
    pkcs11_token: Option<String>,
    /// File with the token PIN, written to config.toml.
    #[arg(long)]
    pkcs11_pin_file: Option<PathBuf>,
    /// Label of the key pair on the token. Default: `notario-tsa-<date>`, so a replacement
    /// never collides with the key it replaces.
    #[arg(long)]
    key_label: Option<String>,
    /// Replace an existing TSA: a new key and certificate. The old files are kept as
    /// `tsa.key.old-<serial>` and `tsa.crt.old-<serial>`, and the old certificate is not revoked,
    /// so timestamps it signed still verify.
    #[arg(long)]
    replace: bool,
}

#[derive(clap::Args)]
struct OcspInitArgs {
    /// Key type: ecdsa-p256 (default: small, fast responses; the intermediate is ECDSA, so
    /// every client that trusts it handles ECDSA), ecdsa-p384, rsa3072, rsa4096.
    #[arg(long, default_value = "ecdsa-p256")]
    key_type: KeyAlgorithm,
    /// Common name of the responder certificate.
    #[arg(long, default_value = "OCSP Responder")]
    name: String,
    /// Certificate validity in days (at most 2 years, and never past the intermediate). Clients
    /// never check this certificate for revocation (id-pkix-ocsp-nocheck), so keep it short.
    #[arg(long, default_value_t = 365)]
    days: u32,
    /// Keep the key in a file sealed with master.key, even when the intermediate is on a token.
    #[arg(long, conflicts_with = "pkcs11_module")]
    file: bool,
    /// Generate the key on this PKCS#11 module's token. Default: the intermediate's token when
    /// it is on one, otherwise a file.
    #[arg(long, requires = "pkcs11_token")]
    pkcs11_module: Option<PathBuf>,
    /// Label of the PKCS#11 token.
    #[arg(long)]
    pkcs11_token: Option<String>,
    /// File with the token PIN, written to config.toml.
    #[arg(long)]
    pkcs11_pin_file: Option<PathBuf>,
    /// Label of the key pair on the token. Default: `notario-ocsp-<date>`, so a replacement
    /// never collides with the key it replaces.
    #[arg(long)]
    key_label: Option<String>,
    /// Replace an existing responder: a new key and certificate. The old files are kept as
    /// `ocsp.key.old-<serial>` and `ocsp.crt.old-<serial>`; responses the old key signed expire
    /// within `[ocsp] validity_hours`.
    #[arg(long)]
    replace: bool,
}

/// What `tsa init` and `ocsp init` share.
struct DelegateInit {
    key_type: KeyAlgorithm,
    name: String,
    days: u32,
    file: bool,
    pkcs11_module: Option<PathBuf>,
    pkcs11_token: Option<String>,
    pkcs11_pin_file: Option<PathBuf>,
    key_label: Option<String>,
    replace: bool,
}

macro_rules! delegate_init_from {
    ($t:ty) => {
        impl From<$t> for DelegateInit {
            fn from(a: $t) -> Self {
                DelegateInit {
                    key_type: a.key_type,
                    name: a.name,
                    days: a.days,
                    file: a.file,
                    pkcs11_module: a.pkcs11_module,
                    pkcs11_token: a.pkcs11_token,
                    pkcs11_pin_file: a.pkcs11_pin_file,
                    key_label: a.key_label,
                    replace: a.replace,
                }
            }
        }
    };
}
delegate_init_from!(TsaInitArgs);
delegate_init_from!(OcspInitArgs);

#[derive(Subcommand)]
enum SigningKeyCmd {
    /// Generate a managed code-signing key and issue its certificate. The key never leaves the
    /// server: key.pem and PFX downloads of the certificate are refused.
    Create {
        /// Short name: lowercase letters, digits and dashes (used in URLs, the API and audit).
        name: String,
        /// Team that may use the key (team admins, once signing is enabled). Without one, only
        /// administrators.
        #[arg(long)]
        team: Option<String>,
        /// Common name of the certificate (the publisher name Windows shows). Default: the
        /// key's name.
        #[arg(long)]
        cn: Option<String>,
        /// Organization of the certificate. Default: the intermediate's.
        #[arg(long)]
        org: Option<String>,
        /// Certificate validity in days (code-signing maximum: 1095).
        #[arg(long, default_value_t = 730)]
        days: u32,
        /// Key type: rsa3072 (default), rsa4096, ecdsa-p256, ecdsa-p384.
        #[arg(long, default_value = "rsa3072")]
        key_type: KeyAlgorithm,
        /// Generate the key on the intermediate's PKCS#11 token (or the one named by
        /// --pkcs11-module/--pkcs11-token). Default: sealed with master.key in the database.
        #[arg(long)]
        pkcs11: bool,
        /// PKCS#11 module of another token (implies --pkcs11).
        #[arg(long, requires = "pkcs11_token")]
        pkcs11_module: Option<PathBuf>,
        /// Label of that token.
        #[arg(long)]
        pkcs11_token: Option<String>,
        /// File with that token's PIN.
        #[arg(long)]
        pkcs11_pin_file: Option<PathBuf>,
        /// Label of the key pair on the token. Default: `notario-sign-<name>`.
        #[arg(long)]
        key_label: Option<String>,
        /// Every signature needs a second person's approval (four-eyes).
        #[arg(long)]
        approval: bool,
    },
    /// List the signing keys.
    List,
    /// Show a key, open it and check it against its certificate.
    Show { name: String },
    /// Change a key's settings.
    Update {
        name: String,
        /// Require a second person's approval for every signature: on or off.
        #[arg(long, value_parser = parse_on_off, action = clap::ArgAction::Set, value_name = "on|off")]
        approval: bool,
    },
    /// Stop using a key: it can no longer sign, and its certificate is revoked
    /// (cessationOfOperation).
    Retire { name: String },
}

fn parse_on_off(s: &str) -> std::result::Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err(format!("'{s}': use on or off")),
    }
}

#[derive(Subcommand)]
enum TsaCmd {
    /// Create the timestamp authority: a key (file or PKCS#11) and a certificate from the
    /// intermediate with the critical timeStamping EKU. Restart the server after.
    Init(TsaInitArgs),
}

#[derive(Subcommand)]
enum OcspCmd {
    /// Create the OCSP responder: a key (file or PKCS#11) and a delegated certificate from the
    /// intermediate (EKU OCSPSigning, id-pkix-ocsp-nocheck). Restart the server after; new
    /// certificates then name it in their AIA.
    Init(OcspInitArgs),
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the data directory, the intermediate key and its CSR (step 1 of the bootstrap).
    Init(InitArgs),
    /// Import the intermediate certificate signed by the offline root (step 2 of the bootstrap).
    ImportIntermediate {
        /// Intermediate certificate (PEM) produced by `notario root sign-intermediate`.
        #[arg(long)]
        cert: PathBuf,
        /// Root CA certificate (PEM).
        #[arg(long)]
        root: PathBuf,
    },
    /// Run the server.
    Serve,
    /// Show CA status, fingerprints and URLs.
    Status,
    /// Manage web UI users.
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Manage teams: their names, profiles, validity and members.
    Team {
        #[command(subcommand)]
        cmd: TeamCmd,
    },
    /// Create an API token and print it.
    Token {
        name: String,
        /// Scopes: read, issue, revoke, keys, audit, ssh-host, sign (comma-separated). Default: `*`,
        /// which is everything except ssh-host and sign.
        #[arg(long, value_delimiter = ',', default_value = "*")]
        scope: Vec<String>,
        /// Allowed names, e.g. '*.k8s.lan', nas.lan, 10.0.5.0/24 (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        names: Vec<String>,
        /// Allowed profiles: tls-server, tls-client, code-signing.
        #[arg(long, value_delimiter = ',')]
        profile: Vec<String>,
        /// Maximum certificate validity in days.
        #[arg(long)]
        max_days: Option<u32>,
        /// Token expiry: never, 30d, 12h, 1y or YYYY-MM-DD.
        #[arg(long, default_value = "never")]
        expires: String,
        /// Make it a team token: limited to the team's names, profiles and validity too.
        #[arg(long)]
        team: Option<String>,
        /// Signing keys a token with the `sign` scope may use (comma-separated or repeated).
        /// Required for a global token; a team token defaults to its team's keys.
        #[arg(long = "signing-key", value_delimiter = ',')]
        signing_keys: Vec<String>,
    },
    /// Create an ACME External Account Binding key and print it.
    Eab {
        label: String,
        /// Bind accounts registered with this key to a team (its names, profiles, validity).
        #[arg(long)]
        team: Option<String>,
    },
    /// Expiry and endpoint notifications.
    Notify {
        #[command(subcommand)]
        cmd: NotifyCmd,
    },
    /// Write a .tar.gz backup of the data directory (consistent database snapshot included).
    Backup {
        #[arg(long)]
        out: PathBuf,
    },
    /// Audit log forwarding to a SIEM ([audit.forward]).
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// The SSH certificate authorities.
    Ssh {
        #[command(subcommand)]
        cmd: SshCmd,
    },
    /// The RFC 3161 timestamp authority (POST /tsa).
    Tsa {
        #[command(subcommand)]
        cmd: TsaCmd,
    },
    /// The OCSP responder (/ocsp).
    Ocsp {
        #[command(subcommand)]
        cmd: OcspCmd,
    },
    /// Managed code-signing keys: generated and kept on the server, never downloadable.
    SigningKey {
        #[command(subcommand)]
        cmd: SigningKeyCmd,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Show the last audit event id sent to the SIEM and how many are waiting, or move it
    /// with --set (the running server sends everything after it; --set 0 replays all).
    ForwardCursor {
        #[arg(long)]
        set: Option<i64>,
    },
    /// Check the hash chain from the oldest event kept, and every checkpoint and its timestamp.
    /// Exits with an error when anything was changed or deleted.
    Verify {
        #[arg(long)]
        json: bool,
    },
    /// Checkpoint the head of the chain now (the server does it every hour), timestamped by
    /// this server's TSA when it has one.
    Checkpoint,
}

#[derive(Subcommand)]
enum UserCmd {
    /// Create a user or set its password (read from stdin with --password-stdin, otherwise prompted).
    /// New users created this way are not administrators.
    SetPassword {
        name: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Create a user. Prints a random password unless --password-stdin is given.
    Add {
        name: String,
        /// Make the user a global administrator.
        #[arg(long)]
        admin: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Disable a user and end their sessions.
    Disable { name: String },
    /// Enable a disabled user.
    Enable { name: String },
    /// Make a user a global administrator (or remove it with --off).
    SetAdmin {
        name: String,
        #[arg(long)]
        off: bool,
    },
    /// List users, their teams and roles.
    List,
    /// Link a user to a single sign-on subject (the `sub` shown when an SSO login was refused
    /// because the name was taken). The user keeps their password.
    LinkOidc { name: String, sub: String },
    /// Remove a user's single sign-on link.
    UnlinkOidc { name: String },
    /// Turn two-factor login off for a user who lost their phone and recovery codes, and end
    /// their sessions. They log in with the password alone until they set it up again.
    ResetMfa { name: String },
}

#[derive(Subcommand)]
enum NotifyCmd {
    /// Send what is due now (the server does this daily when notify.enabled is set).
    Run {
        /// Only show what would be sent.
        #[arg(long)]
        dry_run: bool,
    },
    /// Send a test message to a team's channels, or to the administrators'.
    Test {
        #[arg(long)]
        team: Option<String>,
    },
}

#[derive(Subcommand)]
enum TeamCmd {
    /// Create a team.
    Create {
        name: String,
        /// Names the team owns and may issue for, e.g. '*.payments.lan', 10.20.0.0/16 (comma-separated or repeated).
        #[arg(long, value_delimiter = ',', required = true)]
        names: Vec<String>,
        /// Allowed profiles: tls-server, tls-client, code-signing (default: any).
        #[arg(long, value_delimiter = ',')]
        profile: Vec<String>,
        /// Maximum certificate validity in days.
        #[arg(long)]
        max_days: Option<u32>,
        #[arg(long, default_value = "")]
        description: String,
        /// SSH logins the team's operators and admins get in user certificates, e.g. deploy,www-data.
        #[arg(long)]
        ssh_principals: Option<String>,
    },
    /// Change a team's names, profiles, validity or description (only what is given).
    Update {
        name: String,
        #[arg(long, value_delimiter = ',')]
        names: Option<Vec<String>>,
        /// Allowed profiles; `any` removes the restriction.
        #[arg(long, value_delimiter = ',')]
        profile: Option<Vec<String>>,
        /// Maximum validity in days; 0 removes the limit.
        #[arg(long)]
        max_days: Option<u32>,
        #[arg(long)]
        description: Option<String>,
        /// SSH logins for the team's operators and admins (comma-separated); "" removes them.
        #[arg(long)]
        ssh_principals: Option<String>,
    },
    /// List teams.
    List,
    /// Delete a team (its members lose access; certificates stay).
    Delete { name: String },
    /// Add a user to a team, or change their role.
    AddMember {
        team: String,
        user: String,
        /// viewer, operator or admin.
        #[arg(long, default_value = "operator")]
        role: String,
    },
    /// Remove a user from a team.
    RemoveMember { team: String, user: String },
    /// Set where a team's notifications go (replaces the previous settings).
    Notify {
        team: String,
        /// Email addresses (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        email: Vec<String>,
        /// Webhook URL (its host must be in notify.webhook_allowed_hosts).
        #[arg(long)]
        webhook: Option<String>,
        /// Webhook format: json, slack or teams.
        #[arg(long, default_value = "json")]
        kind: String,
        /// Don't announce endpoints that need attention.
        #[arg(long)]
        no_endpoints: bool,
    },
}

fn main() -> Result<()> {
    // Logs go to stderr: stdout is reserved for command output such as new tokens and EAB keys.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("NOTARIO_LOG")
                .unwrap_or_else(|_| "info,sqlx=warn,hickory=warn".into()),
        )
        .init();
    tls::ensure_provider();
    let cli = Cli::parse();
    let data = DataDir(cli.data_dir.clone());
    let rt = tokio::runtime::Runtime::new()?;
    match cli.cmd {
        Cmd::Init(args) => rt.block_on(init(&data, args)),
        Cmd::ImportIntermediate { cert, root } => import_intermediate(&data, &cert, &root),
        Cmd::Serve => rt.block_on(serve(data)),
        Cmd::Status => rt.block_on(status(&data)),
        Cmd::User { cmd: UserCmd::SetPassword { name, password_stdin } } => {
            rt.block_on(set_password(&data, &name, password_stdin))
        }
        Cmd::User { cmd } => rt.block_on(user_cmd(&data, cmd)),
        Cmd::Team { cmd: TeamCmd::Notify { team, email, webhook, kind, no_endpoints } } => rt.block_on(async {
            let s = load_state(&data).await?;
            let t = db::team_by_name(&s.db, &team).await?.ok_or_else(|| anyhow::anyhow!("no team named '{team}'"))?;
            let webhook = webhook.filter(|w| !w.trim().is_empty());
            notify::configure_team(&s, &t, &email, webhook.as_deref(), &kind, !no_endpoints)
                .await
                .map_err(anyhow::Error::msg)?;
            let detail = serde_json::json!({ "emails": email, "webhook": webhook.is_some(), "kind": kind, "endpoints": !no_endpoints });
            cli_audit(&s.db, "team.notify", &t.name, detail).await;
            println!("Notifications for team {} updated.", t.name);
            Ok(())
        }),
        Cmd::Team { cmd } => rt.block_on(team_cmd(&data, cmd)),
        Cmd::Notify { cmd } => rt.block_on(async {
            let s = load_state(&data).await?;
            match cmd {
                NotifyCmd::Run { dry_run } => {
                    let report = notify::run(&s, dry_run).await?;
                    if report.is_empty() {
                        println!("Nothing to send.");
                    }
                    let mut failed = 0;
                    for d in &report {
                        let status = match &d.result {
                            None => "would send".to_string(),
                            Some(Ok(())) => "sent".to_string(),
                            Some(Err(e)) => {
                                failed += 1;
                                format!("FAILED: {e}")
                            }
                        };
                        let external =
                            if d.external > 0 { format!(", {} external certificate(s)", d.external) } else { String::new() };
                        println!(
                            "{}: {} certificate(s), {} endpoint(s){external} by {}: {status}",
                            d.audience, d.certs, d.endpoints, d.channel
                        );
                    }
                    if failed > 0 {
                        bail!("{failed} notification(s) failed; they are retried on the next run");
                    }
                }
                NotifyCmd::Test { team } => {
                    let t = match team {
                        Some(n) => {
                            Some(db::team_by_name(&s.db, &n).await?.ok_or_else(|| anyhow::anyhow!("no team named '{n}'"))?)
                        }
                        None => None,
                    };
                    let mut failed = false;
                    for (ch, r) in notify::send_test(&s, t.as_ref(), &audit::Actor::cli()).await? {
                        match r {
                            Ok(()) => println!("{ch}: sent"),
                            Err(e) => {
                                failed = true;
                                println!("{ch}: FAILED: {e}")
                            }
                        }
                    }
                    if failed {
                        bail!("test notification failed");
                    }
                }
            }
            Ok(())
        }),
        Cmd::Token { name, scope, names, profile, max_days, expires, team, signing_keys } => rt.block_on(async {
            let spec = scope::TokenSpec {
                scopes: scope,
                profiles: Some(profile),
                name_patterns: Some(names),
                max_days,
                expires_at: scope::parse_expiry(&expires, db::now()).map_err(anyhow::Error::msg)?,
                signing_keys: Some(signing_keys),
            }
            .validate()
            .map_err(anyhow::Error::msg)?;
            let s = load_state(&data).await?;
            let team = match team {
                Some(t) => Some(db::team_by_name(&s.db, &t).await?.ok_or_else(|| anyhow::anyhow!("no team named '{t}'"))?),
                None => None,
            };
            if let Some(t) = &team {
                web::check_team_token(&spec, t).map_err(anyhow::Error::msg)?;
            }
            codesign::check_token_keys(&s, &spec, team.as_ref()).await.map_err(anyhow::Error::msg)?;
            let token = web::new_api_token(&s, &name, &spec, team.as_ref().map(|t| t.id), "cli").await?;
            let shown = team.as_ref().map(|t| format!("{}/{name}", t.name)).unwrap_or(name);
            audit::record(
                &s.db,
                &audit::Actor::cli(),
                "token.create",
                Some(&shown),
                audit::Outcome::Ok,
                web::token_detail(&spec),
            )
            .await;
            eprintln!("Token '{shown}': {}", spec.summary());
            println!("{token}");
            Ok(())
        }),
        Cmd::Eab { label, team } => rt.block_on(async {
            let s = load_state(&data).await?;
            let team = match team {
                Some(t) => Some(db::team_by_name(&s.db, &t).await?.ok_or_else(|| anyhow::anyhow!("no team named '{t}'"))?),
                None => None,
            };
            let (kid, key) = acme::create_eab(&s, &label, team.as_ref().map(|t| t.id)).await?;
            audit::record(
                &s.db,
                &audit::Actor::cli(),
                "eab.create",
                Some(&kid),
                audit::Outcome::Ok,
                serde_json::json!({ "label": label, "team": team.as_ref().map(|t| &t.name) }),
            )
            .await;
            println!("EAB key id:   {kid}\nEAB HMAC key: {key}\nDirectory:    {}/acme/directory", s.cfg.https_base());
            Ok(())
        }),
        Cmd::Backup { out } => rt.block_on(backup(&data, &out)),
        Cmd::Audit { cmd: AuditCmd::ForwardCursor { set } } => rt.block_on(forward_cursor(&data, set)),
        Cmd::Audit { cmd: AuditCmd::Verify { json } } => rt.block_on(audit_verify(&data, json)),
        Cmd::Audit { cmd: AuditCmd::Checkpoint } => rt.block_on(audit_checkpoint(&data)),
        Cmd::Ssh { cmd: SshCmd::Init(a) } => rt.block_on(ssh_init(&data, a)),
        Cmd::Tsa { cmd: TsaCmd::Init(a) } => rt.block_on(delegate_init(&data, Delegate::Tsa, a.into())),
        Cmd::Ocsp { cmd: OcspCmd::Init(a) } => rt.block_on(delegate_init(&data, Delegate::Ocsp, a.into())),
        Cmd::SigningKey { cmd } => rt.block_on(signing_key(&data, cmd)),
    }
}

async fn init(data: &DataDir, a: InitArgs) -> Result<()> {
    if data.intermediate_key().exists() || data.intermediate_cert().exists() {
        bail!("{} already holds a CA; refusing to overwrite it", data.root().display());
    }
    if data.config().exists()
        && Config::load(&data.config()).is_ok_and(|c| c.keys.intermediate.backend == config::KeyBackend::Pkcs11)
    {
        bail!("{} is already initialised with a key on a PKCS#11 token", data.root().display());
    }
    notario_core::names::validate_dns_name(&a.hostname).context("invalid --hostname")?;
    std::fs::create_dir_all(data.root())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(data.root(), std::fs::Permissions::from_mode(0o700))?;
    }
    let mut cfg = Config::new(&a.hostname);
    cfg.extra_names = a.extra_names;
    cfg.http_listen = a.http_listen;
    cfg.https_listen = a.https_listen;

    let subject = Subject { common_name: a.ca_name.clone(), organization: Some(a.org), ..Default::default() };
    let master = crypto::random_bytes::<32>();
    let csr = if let Some(module) = a.pkcs11_module {
        cfg.keys.intermediate = config::KeyConfig {
            backend: config::KeyBackend::Pkcs11,
            module: Some(module),
            token_label: a.pkcs11_token,
            key_label: Some(a.pkcs11_key_label),
            pin_file: a.pkcs11_pin_file,
        };
        new_token_key(&cfg, a.key_type, &subject)?
    } else {
        let key = a.key_type.generate()?;
        let key_pem = if a.encrypt_key {
            let p1 = rpassword::prompt_password("Passphrase for the intermediate key: ")?;
            let p2 = rpassword::prompt_password("Repeat passphrase: ")?;
            if p1 != p2 || p1.len() < 8 {
                bail!("passphrases differ or are shorter than 8 characters");
            }
            keys::encrypt_pem(&key, &p1)?
        } else {
            key.serialize_pem()
        };
        let key = notario_core::CaKey::from(key);
        let csr = notario_core::ca::create_ca_csr(&subject, &key)?;
        write_private(&data.intermediate_key(), key_pem.as_bytes())?;
        csr
    };
    // The SSH CAs follow the intermediate: on its token, or in files sealed with master.key.
    let ssh = if a.no_ssh {
        Vec::new()
    } else {
        let backend = if cfg.keys.intermediate.backend == config::KeyBackend::Pkcs11 {
            SshBackend::Token(config::KeyConfig { key_label: None, ..cfg.keys.intermediate.clone() })
        } else {
            SshBackend::File
        };
        create_ssh_cas(&mut cfg, &SshCaKind::ALL, &backend, None, |k| k.token_label().to_string())?
    };
    // Only now that the keys exist: a failed token setup leaves nothing behind.
    cfg.save(&data.config())?;
    write_private(&data.master_key(), hex::encode(master).as_bytes())?;
    let vault = crypto::KeyVault::new(&master);
    for (kind, ca) in &ssh {
        if let Some(kp) = ca.key().software() {
            keystore::write_sealed_ssh_key(data, &vault, *kind, kp)?;
        }
    }
    std::fs::write(data.intermediate_csr(), &csr)?;
    let admin_user = a.admin_user;

    let db = db::open(&data.db()).await?;
    let password = crypto::random_token(15);
    db::create_user(&db, &admin_user, &crypto::hash_password(&password)?, true).await?;
    for (kind, ca) in &ssh {
        cli_audit(&db, "ssh.ca.create", kind.as_str(), ssh_ca_detail(ca)).await;
        println!("SSH {} CA:    {}", kind.as_str(), keystore::describe_ssh(*kind, Some(ca)));
    }

    println!(
        "Initialised {dir}\n\n\
         Web UI login: {admin_user} / {password}\n\
         (change it under Settings, or with `notario-server user set-password {admin_user}`)\n\n\
         Next steps:\n\
         1. Copy {csr} to the offline machine that holds the root CA and sign it:\n\
              notario root sign-intermediate --root-dir ./root --csr intermediate.csr --out intermediate.crt\n\
         2. Bring intermediate.crt and root.crt back and import them:\n\
              notario-server --data-dir {dir} import-intermediate --cert intermediate.crt --root root.crt\n\
         3. Start the server:\n\
              notario-server --data-dir {dir} serve\n",
        dir = data.root().display(),
        csr = data.intermediate_csr().display(),
    );
    Ok(())
}

#[cfg(feature = "pkcs11")]
fn new_token_key(cfg: &Config, alg: KeyAlgorithm, subject: &Subject) -> Result<String> {
    let key = keystore::generate_on_token(&cfg.keys.intermediate, alg)?;
    println!("Generated the intermediate key on the token ({}).", keystore::describe(&key));
    Ok(notario_core::ca::create_ca_csr(subject, &key)?)
}

#[cfg(not(feature = "pkcs11"))]
fn new_token_key(_: &Config, _: KeyAlgorithm, _: &Subject) -> Result<String> {
    bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)")
}

/// Where new SSH CA keys go.
enum SshBackend {
    /// Files sealed with master.key.
    File,
    /// A PKCS#11 token (`key_label` is filled in per CA).
    Token(config::KeyConfig),
}

/// Create SSH CA keys. Token keys are generated now and recorded in `cfg`; software keys are
/// returned for the caller to seal and write once master.key is in place.
fn create_ssh_cas(
    cfg: &mut Config,
    kinds: &[SshCaKind],
    backend: &SshBackend,
    key_type: Option<SshKeyType>,
    label: impl Fn(SshCaKind) -> String,
) -> Result<Vec<(SshCaKind, notario_core::ssh::SshCaKey)>> {
    let mut out = Vec::new();
    for &kind in kinds {
        let ca = match backend {
            SshBackend::File => {
                let kp = match key_type.unwrap_or(SshKeyType::Ed25519) {
                    SshKeyType::Ed25519 => notario_core::ssh::generate_ed25519()?,
                    SshKeyType::EcdsaP256 => KeyAlgorithm::EcdsaP256.generate()?,
                    SshKeyType::EcdsaP384 => KeyAlgorithm::EcdsaP384.generate()?,
                };
                *kind.key_config_mut(cfg) = config::KeyConfig::default();
                notario_core::ssh::SshCaKey::new(kp.into())?
            }
            SshBackend::Token(base) => {
                let alg = match key_type.unwrap_or(SshKeyType::EcdsaP256) {
                    SshKeyType::Ed25519 => {
                        bail!("Ed25519 keys can't be generated on a token; use ecdsa-p256 or ecdsa-p384")
                    }
                    SshKeyType::EcdsaP256 => KeyAlgorithm::EcdsaP256,
                    SshKeyType::EcdsaP384 => KeyAlgorithm::EcdsaP384,
                };
                let k = config::KeyConfig {
                    backend: config::KeyBackend::Pkcs11,
                    key_label: Some(label(kind)),
                    ..base.clone()
                };
                let ca = keystore::generate_ssh_on_token(&k, kind, alg)?;
                *kind.key_config_mut(cfg) = k;
                ca
            }
        };
        out.push((kind, ca));
    }
    Ok(out)
}

fn ssh_ca_detail(ca: &notario_core::ssh::SshCaKey) -> serde_json::Value {
    serde_json::json!({ "type": ca.type_name(), "fingerprint": ca.fingerprint(), "backend": ca.key().backend() })
}

fn read_master(data: &DataDir) -> Result<[u8; 32]> {
    let master_hex = std::fs::read_to_string(data.master_key()).context("reading master.key")?;
    hex::decode(master_hex.trim())?.try_into().map_err(|_| anyhow::anyhow!("master.key must be 32 bytes hex"))
}

async fn ssh_init(data: &DataDir, a: SshInitArgs) -> Result<()> {
    let mut cfg = Config::load(&data.config())?;
    let vault = crypto::KeyVault::new(&read_master(data)?);
    // With --only, that CA must be new; without it, create whichever is missing.
    let wanted: Vec<SshCaKind> = a.only.map_or(SshCaKind::ALL.to_vec(), |k| vec![k]);
    let kinds: Vec<SshCaKind> = wanted.iter().copied().filter(|k| !k.exists(data, &cfg)).collect();
    if kinds.is_empty() {
        let shown: Vec<String> = wanted
            .iter()
            .map(|k| {
                let ca = keystore::load_ssh(data, &cfg, &vault, *k).ok().flatten();
                format!("SSH {} CA: {}", k.as_str(), keystore::describe_ssh(*k, ca.as_ref()))
            })
            .collect();
        bail!("already set up; replacing an SSH CA is not supported\n{}", shown.join("\n"));
    }
    let backend = if a.file {
        SshBackend::File
    } else if let Some(module) = a.pkcs11_module {
        SshBackend::Token(config::KeyConfig {
            backend: config::KeyBackend::Pkcs11,
            module: Some(module),
            token_label: a.pkcs11_token,
            key_label: None,
            pin_file: a.pkcs11_pin_file,
        })
    } else if cfg.keys.intermediate.backend == config::KeyBackend::Pkcs11 {
        SshBackend::Token(config::KeyConfig { key_label: None, ..cfg.keys.intermediate.clone() })
    } else {
        SshBackend::File
    };
    let (user_label, host_label) = (a.user_key_label, a.host_key_label);
    let created = create_ssh_cas(&mut cfg, &kinds, &backend, a.key_type, |k| match k {
        SshCaKind::User => user_label.clone(),
        SshCaKind::Host => host_label.clone(),
    })?;
    let on_token: Vec<(&str, &config::KeyConfig)> = created
        .iter()
        .filter(|(_, ca)| ca.key().software().is_none())
        .map(|(k, _)| (k.config_name(), k.key_config(&cfg)))
        .collect();
    if !on_token.is_empty() {
        Config::append_key_configs(&data.config(), &on_token)?;
    }
    for (kind, ca) in &created {
        if let Some(kp) = ca.key().software() {
            keystore::write_sealed_ssh_key(data, &vault, *kind, kp)?;
        }
    }
    let db = db::open(&data.db()).await?;
    for (kind, ca) in &created {
        cli_audit(&db, "ssh.ca.create", kind.as_str(), ssh_ca_detail(ca)).await;
        println!("SSH {} CA:    {}", kind.as_str(), keystore::describe_ssh(*kind, Some(ca)));
    }
    db.close().await;
    println!("Restart the server to use the new CA keys.");
    Ok(())
}

async fn signing_key(data: &DataDir, cmd: SigningKeyCmd) -> Result<()> {
    let s = load_state(data).await?;
    let err = |e: crate::error::ServiceError| anyhow::anyhow!("{e}");
    let actor = audit::Actor::cli();
    let print = |k: &db::SigningKeyRow, c: Option<&db::CertRow>| {
        println!(
            "{name}\n  team          {team}\n  key           {kt}, {place}\n  approval      {appr}\n  certificate   {cert}\n  status        {status}",
            name = k.name,
            team = k.team_name.as_deref().unwrap_or("(administrators only)"),
            kt = k.key_type,
            place = codesign::describe(k),
            appr = if k.require_approval { "required (four-eyes)" } else { "not required" },
            cert = c.map_or(k.cert_serial.clone(), |c| format!(
                "{} \"{}\", expires {}",
                c.serial,
                c.subject,
                db::fmt_date(c.not_after)
            )),
            status = match k.retired_at {
                Some(t) => format!("retired {}", db::fmt_date(t)),
                None => "active".into(),
            },
        );
    };
    match cmd {
        SigningKeyCmd::Create {
            name,
            team,
            cn,
            org,
            days,
            key_type,
            pkcs11,
            pkcs11_module,
            pkcs11_token,
            pkcs11_pin_file,
            key_label,
            approval,
        } => {
            let team_id = match &team {
                Some(t) => {
                    Some(db::team_by_name(&s.db, t).await?.ok_or_else(|| anyhow::anyhow!("no team named '{t}'"))?.id)
                }
                None => None,
            };
            let backend = if let Some(module) = pkcs11_module {
                codesign::Backend::Token(config::KeyConfig {
                    backend: config::KeyBackend::Pkcs11,
                    module: Some(module),
                    token_label: pkcs11_token,
                    key_label: key_label.clone(),
                    pin_file: pkcs11_pin_file,
                })
            } else if pkcs11 {
                anyhow::ensure!(
                    s.cfg.keys.intermediate.backend == config::KeyBackend::Pkcs11,
                    "--pkcs11 without --pkcs11-module uses the intermediate's token, and the intermediate is in a file"
                );
                codesign::Backend::Token(config::KeyConfig {
                    key_label: key_label.clone(),
                    ..s.cfg.keys.intermediate.clone()
                })
            } else {
                anyhow::ensure!(key_label.is_none(), "--key-label is for keys on a token (--pkcs11)");
                codesign::Backend::File
            };
            let p = codesign::CreateParams {
                common_name: cn.unwrap_or_else(|| name.clone()),
                organization: org.or_else(|| s.ca.info().organization.clone()),
                name,
                team_id,
                days,
                key_type,
                backend,
                require_approval: approval,
            };
            let origin =
                signer::Origin { source: "cli", requested_by: "cli", acme_account_id: None, ip: None, policy: None };
            let k = codesign::create(&s, p, origin).await.map_err(err)?;
            let c = codesign::certificate(&s, &k).await.map_err(err)?;
            print(&k, Some(&c));
        }
        SigningKeyCmd::List => {
            let keys = db::list_signing_keys(&s.db, None).await?;
            if keys.is_empty() {
                println!("No signing keys. Create one with `notario-server signing-key create NAME`.");
            }
            for k in keys {
                println!(
                    "{:<24} {:<12} {:<10} {:<7} {:<8} {}",
                    k.name,
                    k.team_name.as_deref().unwrap_or("-"),
                    k.key_type,
                    k.backend,
                    if k.require_approval { "approval" } else { "-" },
                    if k.retired_at.is_some() { "retired" } else { "active" }
                );
            }
        }
        SigningKeyCmd::Show { name } => {
            let k = codesign::get(&s, &name).await.map_err(err)?;
            let c = codesign::certificate(&s, &k).await.map_err(err)?;
            print(&k, Some(&c));
            if k.retired_at.is_none() {
                let (st, kk, cc) = (s.clone(), k.clone(), c.clone());
                tokio::task::spawn_blocking(move || codesign::load_key(&st, &kk, &cc)).await??;
                println!("  key check     the key opens and matches the certificate");
            }
        }
        SigningKeyCmd::Update { name, approval } => {
            let k = codesign::set_approval(&s, &name, approval, &actor).await.map_err(err)?;
            print(&k, None);
        }
        SigningKeyCmd::Retire { name } => {
            let k = codesign::retire(&s, &name, &actor).await.map_err(err)?;
            print(&k, None);
            if k.backend == "pkcs11" {
                println!("The key pair is still on the token; delete it there if you no longer need it.");
            }
        }
    }
    Ok(())
}

/// `tsa init` and `ocsp init`: a key (file or token) and a certificate from the intermediate.
async fn delegate_init(data: &DataDir, role: Delegate, a: DelegateInit) -> Result<()> {
    let s = load_state(data).await?;
    let (current, current_line) = match role {
        Delegate::Tsa => (s.tsa.as_ref().map(|t| t.cert_der()), keystore::describe_tsa(data, s.tsa.as_ref())),
        Delegate::Ocsp => (s.ocsp.as_ref().map(|r| r.cert_der()), keystore::describe_ocsp(data, s.ocsp.as_ref())),
    };
    if current.is_some() && !a.replace {
        bail!("the {} is already set up; use --replace to make a new one\n{current_line}", role.what());
    }
    let old_cfg = role.key_config(&s.cfg).clone();
    let mut new_cfg = if a.file {
        config::KeyConfig::default()
    } else if let Some(module) = a.pkcs11_module {
        config::KeyConfig {
            backend: config::KeyBackend::Pkcs11,
            module: Some(module),
            token_label: a.pkcs11_token,
            key_label: None,
            pin_file: a.pkcs11_pin_file,
        }
    } else if s.cfg.keys.intermediate.backend == config::KeyBackend::Pkcs11 {
        config::KeyConfig { key_label: None, ..s.cfg.keys.intermediate.clone() }
    } else {
        config::KeyConfig::default()
    };
    // Generate the key, but write nothing until the certificate is issued and checked.
    let (key, software) = if new_cfg.backend == config::KeyBackend::Pkcs11 {
        let today = time::OffsetDateTime::now_utc().date();
        new_cfg.key_label = Some(a.key_label.clone().unwrap_or_else(|| {
            format!("notario-{}-{}{:02}{:02}", role.name(), today.year(), u8::from(today.month()), today.day())
        }));
        (keystore::generate_delegate_on_token(&new_cfg, role, a.key_type)?, None)
    } else {
        let kp = a.key_type.generate()?;
        let copy = keys::load_pkcs8_der(&kp.serialize_der())?;
        (notario_core::CaKey::from(kp), Some(copy))
    };
    let subject =
        Subject { common_name: a.name.clone(), organization: s.ca.info().organization.clone(), ..Default::default() };
    let spki = notario_core::PublicKeyData::subject_public_key_info(&key);
    let urls = s.ca_urls();
    let (issued, backend, extra) = match role {
        Delegate::Tsa => {
            let issued = s.ca.issue_timestamping(&subject, &spki, a.days, &urls)?;
            let tsa = notario_core::tsa::Tsa::new(key, &issued.der, &[s.ca.cert_der().to_vec()], &s.cfg.tsa.policy_oid)
                .context("checking the new TSA certificate")?;
            let line = keystore::describe_tsa(data, Some(&tsa));
            (issued, tsa.key().backend(), (serde_json::json!({ "policy": tsa.policy() }), line))
        }
        Delegate::Ocsp => {
            let issued = s.ca.issue_ocsp_signing(&subject, &spki, a.days, &urls)?;
            let r = notario_core::ocsp::Responder::new(key, &issued.der, s.ca.cert_der())
                .context("checking the new OCSP responder certificate")?;
            let line = keystore::describe_ocsp(data, Some(&r));
            (issued, r.key().backend(), (serde_json::json!({}), line))
        }
    };

    let mut replaced = None;
    if let Some(old) = current {
        let serial = inspect::parse_der(old)?.serial;
        for p in [role.cert_path(data), role.key_path(data)] {
            if p.exists() {
                let to =
                    p.with_file_name(format!("{}.old-{serial}", p.file_name().unwrap_or_default().to_string_lossy()));
                std::fs::rename(&p, &to).with_context(|| format!("moving {} aside", p.display()))?;
            }
        }
        replaced = Some(serial);
    }
    if let Some(kp) = &software {
        keystore::write_sealed_delegate_key(data, &s.vault, role, kp)?;
    }
    if new_cfg != old_cfg {
        Config::set_key_configs(&data.config(), &[(role.name(), &new_cfg)])?;
    }
    std::fs::write(role.cert_path(data), &issued.pem)?;
    let profile = match role {
        Delegate::Tsa => notario_core::Profile::Timestamping,
        Delegate::Ocsp => notario_core::Profile::OcspSigning,
    };
    s.record_delegate_cert(&issued, profile).await.map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut detail = serde_json::json!({
        "subject": issued.info.subject,
        "backend": backend,
        "key_type": a.key_type.as_str(),
        "replaced": replaced,
    });
    if let (Some(d), Some(more)) = (detail.as_object_mut(), extra.0.as_object()) {
        d.extend(more.clone());
    }
    cli_audit(&s.db, &format!("{}.create", role.name()), &issued.info.serial, detail).await;
    if let Some(old) = &replaced {
        println!(
            "Replaced the {} certificate {old} (its files are kept as *.old-{old}; it is not revoked).",
            role.label()
        );
    }
    let path = match role {
        Delegate::Tsa => "tsa",
        Delegate::Ocsp => "ocsp",
    };
    println!(
        "{:<16}{}\nURL:            {}/{path} (also over HTTPS)\nRestart the server to start answering.",
        format!("{}:", role.name().to_uppercase()),
        extra.1,
        s.cfg.http_base()
    );
    Ok(())
}

fn import_intermediate(data: &DataDir, cert: &std::path::Path, root: &std::path::Path) -> Result<()> {
    let cert_pem = std::fs::read_to_string(cert)?;
    let root_pem = std::fs::read_to_string(root)?;
    let int_der = inspect::pem_bundle_to_ders(&cert_pem)?.remove(0);
    let root_der = inspect::pem_bundle_to_ders(&root_pem)?.remove(0);
    inspect::verify_signed_by(&root_der, &root_der).context("root certificate is not a self-signed CA")?;
    inspect::verify_signed_by(&int_der, &root_der).context("intermediate is not signed by this root")?;
    let cfg = Config::load(&data.config())?;
    let key = keystore::load_intermediate(data, &cfg)?;
    let ca = CertificateAuthority::new(&notario_core::export::cert_pem(&int_der), key)
        .context("intermediate certificate does not match the key created by `init`")?;
    std::fs::write(data.intermediate_cert(), notario_core::export::cert_pem(&int_der))?;
    std::fs::write(data.root_cert(), notario_core::export::cert_pem(&root_der))?;
    let root = inspect::parse_der(&root_der)?;
    println!(
        "Imported intermediate '{}' (valid until {}), signed by root '{}'.\nRoot SHA-256: {}\nStart the server with: notario-server --data-dir {} serve",
        ca.info().subject,
        db::fmt_date(ca.info().not_after.unix_timestamp()),
        root.subject,
        root.sha256,
        data.root().display()
    );
    Ok(())
}

async fn load_state(data: &DataDir) -> Result<AppState> {
    let cfg = Config::load(&data.config())?;
    if !data.intermediate_cert().exists() {
        bail!(
            "no intermediate certificate yet: sign {} with the offline root and run `notario-server import-intermediate`",
            data.intermediate_csr().display()
        );
    }
    let key = keystore::load_intermediate(data, &cfg)?;
    let ca = CertificateAuthority::new(&std::fs::read_to_string(data.intermediate_cert())?, key)
        .context("the intermediate key does not match intermediate.crt")?;
    let root_pem = std::fs::read_to_string(data.root_cert())?;
    let root_der = inspect::pem_bundle_to_ders(&root_pem)?.remove(0);
    inspect::verify_signed_by(ca.cert_der(), &root_der).context("intermediate is not signed by root.crt")?;
    let vault = crypto::KeyVault::new(&read_master(data)?);
    let ssh = keystore::load_ssh_cas(data, &cfg, &vault)?;
    let tsa = keystore::load_tsa(data, &cfg, &vault, ca.cert_der())?;
    let tsa_slots = tokio::sync::Semaphore::new(cfg.tsa.max_concurrent as usize);
    let ocsp = keystore::load_ocsp(data, &cfg, &vault, ca.cert_der())?;
    let ocsp_slots = tokio::sync::Semaphore::new(cfg.ocsp.max_concurrent as usize);
    let db = db::open(&data.db()).await?;
    let acme = acme::AcmeState::new(&cfg.acme)?;
    let oidc =
        if cfg.oidc.enabled { Some(oidc::Provider::new(&cfg.oidc, cfg.oidc_redirect_url(), &root_der)?) } else { None };
    Ok(AppState(Arc::new(Inner {
        cfg,
        data: data.clone(),
        db,
        ca,
        root_pem: notario_core::export::cert_pem(&root_der),
        root_der,
        vault,
        ssh,
        tsa_slots,
        sign_slots: tokio::sync::Semaphore::new(codesign::MAX_CONCURRENT),
        tsa,
        ocsp,
        ocsp_slots,
        ocsp_cache: Default::default(),
        crl_lock: tokio::sync::Mutex::new(()),
        krl_lock: tokio::sync::Mutex::new(()),
        scan_lock: tokio::sync::Mutex::new(()),
        acme,
        login_limiter: ratelimit::LoginLimiter::default(),
        pending_2fa: Default::default(),
        device: Default::default(),
        oidc,
        tls: std::sync::OnceLock::new(),
    })))
}

async fn status(data: &DataDir) -> Result<()> {
    let s = load_state(data).await?;
    let root = inspect::parse_der(&s.root_der)?;
    let int = s.ca.info();
    let st = db::stats(&s.db).await?;
    println!(
        "Root CA:        {}\n  expires       {}\n  SHA-256       {}\n  SHA-1         {}",
        root.subject,
        db::fmt_date(root.not_after.unix_timestamp()),
        root.sha256,
        s.root_thumbprint()
    );
    println!(
        "Intermediate:   {}\n  expires       {}\n  SHA-256       {}\n  key           {}",
        int.subject,
        db::fmt_date(int.not_after.unix_timestamp()),
        int.sha256,
        keystore::describe(s.ca.key())
    );
    for kind in SshCaKind::ALL {
        println!("SSH {} CA:    {}", kind.as_str(), keystore::describe_ssh(kind, s.ssh.get(kind)));
    }
    println!("TSA:            {}", keystore::describe_tsa(&s.data, s.tsa.as_ref()));
    println!("OCSP:           {}", keystore::describe_ocsp(&s.data, s.ocsp.as_ref()));
    println!(
        "Certificates:   {} active, {} expiring within 30 days, {} expired, {} revoked",
        st.active, st.expiring, st.expired, st.revoked
    );
    let f = &s.cfg.audit.forward;
    if f.enabled {
        let waiting =
            forward::cursor(&s.db).await?.map_or("not started yet".to_string(), |c| format!("{} waiting", c.lag));
        println!("Audit forward:  {} ({waiting})", f.target);
    }
    println!(
        "Web UI / API:   {}/\nACME:           {}/acme/directory\nInstallers:     {}/install",
        s.cfg.https_base(),
        s.cfg.https_base(),
        s.cfg.http_base()
    );
    Ok(())
}

async fn audit_verify(data: &DataDir, json: bool) -> Result<()> {
    let s = load_state(data).await?;
    let rep = audit_chain::verify(&s.db, s.ca.cert_der()).await?;
    audit_chain::store_result(&s.db, &rep).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!("Audit log {}", rep.summary());
        println!("Chain:          events #{} to #{} (anchor #{})", rep.anchor_id + 1, rep.head_id, rep.anchor_id);
        println!("Head:           {}", rep.head_hash);
        for p in &rep.problems {
            println!("PROBLEM:        {p}");
        }
    }
    if !rep.ok() {
        bail!("the audit log was changed: compare with the copy in the SIEM (notario.hash, audit.checkpoint)");
    }
    Ok(())
}

async fn audit_checkpoint(data: &DataDir) -> Result<()> {
    let s = load_state(data).await?;
    match audit_chain::checkpoint(&s).await? {
        Some(cp) => println!(
            "Checkpoint {}: events up to #{}, head {}{}",
            cp.id,
            cp.last_event_id,
            cp.head_hash,
            if cp.tst.is_some() { ", timestamped" } else { " (no TSA: not timestamped)" }
        ),
        None => println!("Nothing new since the last checkpoint."),
    }
    Ok(())
}

async fn forward_cursor(data: &DataDir, set: Option<i64>) -> Result<()> {
    let cfg = Config::load(&data.config())?;
    let db = db::open(&data.db()).await?;
    if let Some(id) = set {
        anyhow::ensure!(id >= 0, "--set takes an audit event id (0 = replay everything)");
        forward::set_cursor(&db, id).await?;
        cli_audit(&db, "audit.forward_cursor", &id.to_string(), serde_json::Value::Null).await;
    }
    let f = &cfg.audit.forward;
    println!(
        "Forwarding:     {}",
        if f.enabled { format!("to {} ({})", f.target, if f.tls { "TLS" } else { "plain TCP" }) } else { "off".into() }
    );
    match forward::cursor(&db).await? {
        Some(c) => println!(
            "Cursor:         event {} (moved {})\nWaiting:        {} event(s)",
            c.last_id,
            db::fmt_date(c.updated_at),
            c.lag
        ),
        None => println!("Cursor:         not set yet (the server starts after the newest event)"),
    }
    db.close().await;
    Ok(())
}

fn read_password_stdin() -> Result<String> {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s)?;
    let p = s.trim_end_matches(['\r', '\n']).to_string();
    if p.chars().count() < 10 {
        bail!("use at least 10 characters");
    }
    Ok(p)
}

async fn cli_audit(db: &db::Db, action: &str, target: &str, detail: serde_json::Value) {
    audit::record(db, &audit::Actor::cli(), action, Some(target), audit::Outcome::Ok, detail).await;
}

async fn user_cmd(data: &DataDir, cmd: UserCmd) -> Result<()> {
    let db = db::open(&data.db()).await?;
    let user = |name: String| {
        let db = db.clone();
        async move { db::user_by_name(&db, &name).await?.ok_or_else(|| anyhow::anyhow!("no user named '{name}'")) }
    };
    match cmd {
        UserCmd::SetPassword { .. } => unreachable!("handled in main"),
        UserCmd::Add { name, admin, password_stdin } => {
            db::validate_username(&name).map_err(anyhow::Error::msg)?;
            let password = if password_stdin { read_password_stdin()? } else { crypto::random_token(15) };
            db::create_user(&db, &name, &crypto::hash_password(&password)?, admin).await?;
            cli_audit(&db, "user.create", &name, serde_json::json!({ "admin": admin })).await;
            if password_stdin {
                println!("User {name} created{}.", if admin { " (administrator)" } else { "" });
            } else {
                eprintln!("User {name} created{}. Password:", if admin { " (administrator)" } else { "" });
                println!("{password}");
            }
        }
        UserCmd::Disable { name } => {
            let u = user(name).await?;
            if !db::set_user_disabled(&db, u.id, true).await? {
                bail!("{} is the last enabled administrator and cannot be disabled", u.username);
            }
            cli_audit(&db, "user.disable", &u.username, serde_json::json!({})).await;
            println!("User {} disabled; their sessions were ended.", u.username);
        }
        UserCmd::Enable { name } => {
            let u = user(name).await?;
            db::set_user_disabled(&db, u.id, false).await?;
            cli_audit(&db, "user.enable", &u.username, serde_json::json!({})).await;
            println!("User {} enabled.", u.username);
        }
        UserCmd::SetAdmin { name, off } => {
            let u = user(name).await?;
            if !db::set_user_admin(&db, u.id, !off).await? {
                bail!("{} is the last enabled administrator and must stay one", u.username);
            }
            cli_audit(&db, "user.admin", &u.username, serde_json::json!({ "admin": !off })).await;
            println!("{} is {} an administrator.", u.username, if off { "no longer" } else { "now" });
        }
        UserCmd::List => {
            let mfa = db::totp_user_ids(&db).await?;
            for u in db::list_users(&db).await? {
                let teams = db::memberships(&db, u.id)
                    .await?
                    .iter()
                    .map(|m| format!("{}:{}", m.team.name, m.role))
                    .collect::<Vec<_>>()
                    .join(",");
                let flags = [
                    (u.is_admin, "admin"),
                    (u.disabled, "disabled"),
                    (u.oidc_sub.is_some(), "sso"),
                    (mfa.contains(&u.id), "mfa"),
                ]
                .iter()
                .filter(|f| f.0)
                .map(|f| f.1)
                .collect::<Vec<_>>()
                .join(",");
                println!("{:<24} {:<16} {}", u.username, if flags.is_empty() { "-" } else { &flags }, teams);
            }
        }
        UserCmd::ResetMfa { name } => {
            let u = user(name).await?;
            if !db::totp_delete(&db, u.id).await? {
                bail!("{} has no two-factor login", u.username);
            }
            db::delete_user_sessions(&db, u.id).await?;
            cli_audit(&db, "mfa.reset", &u.username, serde_json::json!({})).await;
            println!("Two-factor login is off for {}; their sessions were ended.", u.username);
        }
        UserCmd::LinkOidc { name, sub } => {
            anyhow::ensure!(!sub.is_empty() && sub.len() <= 256, "the subject must have 1-256 characters");
            let u = user(name).await?;
            db::set_oidc_sub(&db, u.id, Some(&sub)).await?;
            cli_audit(&db, "user.oidc_link", &u.username, serde_json::json!({ "sub": sub })).await;
            println!("{} now logs in through single sign-on as {sub}.", u.username);
        }
        UserCmd::UnlinkOidc { name } => {
            let u = user(name).await?;
            db::set_oidc_sub(&db, u.id, None).await?;
            cli_audit(&db, "user.oidc_unlink", &u.username, serde_json::json!({})).await;
            if u.has_password() {
                println!("{} is no longer linked to single sign-on.", u.username);
            } else {
                println!(
                    "{} is no longer linked to single sign-on and has no password: set one with `user set-password`, or disable it.",
                    u.username
                );
            }
        }
    }
    Ok(())
}

async fn team_cmd(data: &DataDir, cmd: TeamCmd) -> Result<()> {
    let db = db::open(&data.db()).await?;
    let team = |name: String| {
        let db = db.clone();
        async move { db::team_by_name(&db, &name).await?.ok_or_else(|| anyhow::anyhow!("no team named '{name}'")) }
    };
    match cmd {
        TeamCmd::Create { name, names, profile, max_days, description, ssh_principals } => {
            db::validate_team_name(&name).map_err(anyhow::Error::msg)?;
            let ssh = db::validate_ssh_principals(&[ssh_principals.unwrap_or_default()]).map_err(anyhow::Error::msg)?;
            let spec = scope::TokenSpec {
                scopes: vec![],
                profiles: Some(profile),
                name_patterns: Some(names),
                max_days,
                expires_at: None,
                signing_keys: None,
            }
            .validate_team()
            .map_err(anyhow::Error::msg)?;
            let id = db::create_team(&db, &name, &description, &spec).await?;
            db::set_team_ssh_principals(&db, id, &ssh).await?;
            cli_audit(&db, "team.create", &name, serde_json::json!({ "policy": spec.limits(), "ssh_principals": ssh }))
                .await;
            println!("Team {name} created: {}", spec.limits().unwrap_or_default());
            if !ssh.is_empty() {
                println!("  SSH principals for operators and admins: {}", ssh.join(", "));
            }
        }
        TeamCmd::Update { name, names, profile, max_days, description, ssh_principals } => {
            let t = team(name).await?;
            let ssh = match &ssh_principals {
                Some(p) => db::validate_ssh_principals(std::slice::from_ref(p)).map_err(anyhow::Error::msg)?,
                None => t.ssh_principals(),
            };
            let old = t.spec(&["*"]);
            let profiles = match profile {
                Some(p) if p.iter().any(|x| x == "any") => None,
                Some(p) => Some(p),
                None => old.profiles.clone(),
            };
            let spec = scope::TokenSpec {
                scopes: vec![],
                profiles,
                name_patterns: names.or(old.name_patterns.clone()),
                max_days: match max_days {
                    Some(0) => None,
                    Some(d) => Some(d),
                    None => old.max_days,
                },
                expires_at: None,
                signing_keys: None,
            }
            .validate_team()
            .map_err(anyhow::Error::msg)?;
            db::update_team(&db, t.id, description.as_deref().unwrap_or(&t.description), &spec).await?;
            db::set_team_ssh_principals(&db, t.id, &ssh).await?;
            let mut detail = serde_json::json!({ "before": t.summary(), "policy": spec.limits() });
            if ssh != t.ssh_principals() {
                detail["ssh_principals"] = serde_json::json!({ "before": t.ssh_principals(), "after": ssh });
            }
            cli_audit(&db, "team.update", &t.name, detail).await;
            println!("Team {} updated: {}", t.name, spec.limits().unwrap_or_default());
            if !ssh.is_empty() {
                println!("  SSH principals for operators and admins: {}", ssh.join(", "));
            }
        }
        TeamCmd::List => {
            for t in db::list_teams(&db).await? {
                let ssh = t.ssh_principals();
                let ssh = if ssh.is_empty() { String::new() } else { format!("  ssh: {}", ssh.join(",")) };
                println!("{:<20} {:>3} members  {}{ssh}", t.name, t.members, t.summary());
            }
        }
        TeamCmd::Delete { name } => {
            let t = team(name).await?;
            let (_, accounts) = db::delete_team(&db, t.id).await?.unwrap_or_default();
            cli_audit(&db, "team.delete", &t.name, serde_json::json!({})).await;
            for id in accounts {
                cli_audit(
                    &db,
                    "acme.account.deactivate",
                    &id.to_string(),
                    serde_json::json!({ "team_deleted": t.name }),
                )
                .await;
            }
            println!("Team {} deleted.", t.name);
        }
        TeamCmd::AddMember { team: tname, user, role } => {
            let t = team(tname).await?;
            let role: authz::Role = role.parse().map_err(anyhow::Error::msg)?;
            let u = db::user_by_name(&db, &user).await?.ok_or_else(|| anyhow::anyhow!("no user named '{user}'"))?;
            let prev = db::set_member(&db, t.id, u.id, role.as_str()).await?;
            let action = if prev.is_some() { "team.member.update" } else { "team.member.add" };
            cli_audit(&db, action, &t.name, serde_json::json!({ "user": u.username, "role": role.as_str() })).await;
            println!("{} is {} in team {}.", u.username, role.as_str(), t.name);
        }
        TeamCmd::Notify { .. } => unreachable!("handled in main"),
        TeamCmd::RemoveMember { team: tname, user } => {
            let t = team(tname).await?;
            let u = db::user_by_name(&db, &user).await?.ok_or_else(|| anyhow::anyhow!("no user named '{user}'"))?;
            if !db::remove_member(&db, t.id, u.id).await? {
                bail!("{} is not in team {}", u.username, t.name);
            }
            cli_audit(&db, "team.member.remove", &t.name, serde_json::json!({ "user": u.username })).await;
            println!("{} removed from team {}.", u.username, t.name);
        }
    }
    Ok(())
}

async fn set_password(data: &DataDir, name: &str, stdin: bool) -> Result<()> {
    let password = if stdin {
        read_password_stdin()?
    } else {
        let p1 = rpassword::prompt_password(format!("New password for {name}: "))?;
        let p2 = rpassword::prompt_password("Repeat: ")?;
        if p1 != p2 {
            bail!("passwords differ");
        }
        p1
    };
    if password.chars().count() < 10 {
        bail!("use at least 10 characters");
    }
    let db = db::open(&data.db()).await?;
    db::upsert_user(&db, name, &crypto::hash_password(&password)?).await?;
    if let Some(u) = db::user_by_name(&db, name).await? {
        db::delete_user_sessions(&db, u.id).await?;
    }
    audit::record(
        &db,
        &audit::Actor::cli(),
        "auth.password_change",
        Some(name),
        audit::Outcome::Ok,
        serde_json::json!({}),
    )
    .await;
    println!("Password set for {name}.");
    Ok(())
}

async fn backup(data: &DataDir, out: &std::path::Path) -> Result<()> {
    let snapshot = data.root().join(".backup-snapshot.db");
    let _ = std::fs::remove_file(&snapshot);
    let db = db::open(&data.db()).await?;
    audit::record(
        &db,
        &audit::Actor::cli(),
        "backup.create",
        None,
        audit::Outcome::Ok,
        serde_json::json!({ "out": out.display().to_string() }),
    )
    .await;
    sqlx::query("VACUUM INTO ?").bind(snapshot.display().to_string()).execute(&db).await?;
    db.close().await;
    let file = std::fs::File::create(out)?;
    let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    for p in [
        data.config(),
        data.master_key(),
        data.intermediate_key(),
        data.intermediate_csr(),
        data.intermediate_cert(),
        data.root_cert(),
        data.ssh_user_ca_key(),
        data.ssh_host_ca_key(),
        data.tsa_key(),
        data.tsa_cert(),
        data.ocsp_key(),
        data.ocsp_cert(),
    ] {
        if p.exists() {
            tar.append_path_with_name(&p, p.file_name().unwrap())?;
        }
    }
    tar.append_path_with_name(&snapshot, "notario.db")?;
    tar.into_inner()?.finish()?;
    std::fs::remove_file(&snapshot)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600))?;
    }
    let cfg = Config::load(&data.config()).ok();
    let on_token = |k: &config::KeyConfig| k.backend == config::KeyBackend::Pkcs11;
    let token_keys: Vec<&str> = cfg
        .as_ref()
        .map(|c| {
            [
                ("the intermediate key", &c.keys.intermediate),
                ("the SSH user CA key", &c.keys.ssh_user),
                ("the SSH host CA key", &c.keys.ssh_host),
                ("the timestamp authority key", &c.keys.tsa),
                ("the OCSP responder key", &c.keys.ocsp),
            ]
            .into_iter()
            .filter(|(_, k)| on_token(k))
            .map(|(n, _)| n)
            .collect()
        })
        .unwrap_or_default();
    if cfg.as_ref().is_some_and(|c| on_token(&c.keys.intermediate)) {
        println!("Backup written to {} (contains master.key: keep it safe).", out.display());
    } else {
        println!("Backup written to {} (contains the intermediate key and master key: keep it safe).", out.display());
    }
    if !token_keys.is_empty() {
        println!(
            "On a PKCS#11 token and NOT in the backup: {}.\n\
             Losing the token means a new intermediate (signed by the offline root), new SSH CAs, a new TSA and OCSP responder.",
            token_keys.join(", ")
        );
    }
    Ok(())
}

async fn serve(data: DataDir) -> Result<()> {
    let state = load_state(&data).await?;
    tls::ensure_server_cert(&state).await?;
    let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(data.tls_cert(), data.tls_key()).await?;
    let _ = state.tls.set(tls_config.clone());
    state.current_crl().await.map_err(|e| anyhow::anyhow!("{e}"))?;
    match audit_chain::backfill(&state.db).await? {
        0 => {}
        n => tracing::info!("added {n} audit events to the hash chain"),
    }
    let forwarder = if state.cfg.audit.forward.enabled {
        Some(forward::Sender::new(&state.cfg.audit.forward, &state.root_der).context("audit.forward")?)
    } else {
        None
    };

    let http_addr: SocketAddr = state.cfg.http_listen.parse().context("invalid http_listen")?;
    let https_addr: SocketAddr = state.cfg.https_listen.parse().context("invalid https_listen")?;
    let https_base = state.cfg.https_base();

    let trusted = clientip::Trusted::parse(&state.cfg.proxy.trusted).context("invalid proxy.trusted")?;

    // Plain HTTP: CA files, CRL, installers, docs. Everything else goes to HTTPS.
    let redirect_base = https_base.clone();
    let http_app = public::router()
        .fallback(move |uri: axum::http::Uri| {
            let target = format!("{}{}", redirect_base, uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"));
            async move { axum::response::Redirect::permanent(&target) }
        })
        .layer(axum::middleware::from_fn_with_state(trusted.clone(), clientip::client_ip_layer))
        .with_state(state.clone());

    let https_app = axum::Router::new()
        .merge(public::router())
        .merge(web::router())
        .nest("/api/v1", api::router())
        .nest("/acme", acme::router(state.clone()))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(trusted.clone(), clientip::client_ip_layer))
        .with_state(state.clone());

    jobs::spawn(state.clone());
    if let Some(sender) = forwarder {
        forward::spawn(state.db.clone(), sender, state.cfg.hostname.clone());
    }

    let handle = axum_server::Handle::new();
    let h = handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutting down");
        h.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
    });

    tracing::info!("HTTP  on {http_addr} ({})", state.cfg.http_base());
    tracing::info!("HTTPS on {https_addr} ({https_base})");
    let http = axum_server::bind(http_addr)
        .handle(handle.clone())
        .serve(http_app.into_make_service_with_connect_info::<SocketAddr>());
    let https_svc = https_app.into_make_service_with_connect_info::<SocketAddr>();
    let https: std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>> =
        if state.cfg.proxy.https_proxy_protocol {
            tracing::info!("HTTPS expects a PROXY protocol v1 header from {:?}", state.cfg.proxy.trusted);
            let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(tls_config)
                .acceptor(clientip::ProxyProtocolAcceptor { trusted: trusted.clone() });
            Box::pin(axum_server::bind(https_addr).acceptor(acceptor).handle(handle.clone()).serve(https_svc))
        } else {
            Box::pin(axum_server::bind_rustls(https_addr, tls_config).handle(handle.clone()).serve(https_svc))
        };
    let metrics: std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>> =
        if state.cfg.metrics.enabled {
            let addr: SocketAddr = state.cfg.metrics.listen.parse().context("invalid metrics.listen")?;
            let token = metrics::read_token(&state.cfg.metrics)?;
            if token.is_none() && !addr.ip().is_loopback() {
                tracing::warn!("metrics on {addr} without a bearer token: anyone who can reach it can scrape it");
            }
            tracing::info!("metrics on http://{addr}/metrics{}", if token.is_some() { " (bearer token)" } else { "" });
            let app = metrics::router(state.clone(), token);
            Box::pin(axum_server::bind(addr).handle(handle.clone()).serve(app.into_make_service()))
        } else {
            Box::pin(async { Ok(()) })
        };
    tokio::try_join!(http, https, metrics).context("server error (ports 80/443 need root or CAP_NET_BIND_SERVICE)")?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}
