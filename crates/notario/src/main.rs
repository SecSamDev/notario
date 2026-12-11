//! notario: the Notario command line tool.

mod client;
mod root;
mod sign;
mod ssh;
mod trust;

use anyhow::Result;
use clap::{Parser, Subcommand};
use notario_core::KeyAlgorithm;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "notario", version, about = "Notario: offline root operations, certificates, trust")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Offline root CA operations (run on the air-gapped machine).
    Root {
        #[command(subcommand)]
        cmd: RootCmd,
    },
    /// Log in: approve in the browser (--web) or save an API token; pins the server's root CA.
    Login {
        /// e.g. `https://ca.lan` (default: the saved server)
        #[arg(long)]
        server: Option<String>,
        /// Open a command-line session approved in the browser (works with SSO and 2FA).
        #[arg(long)]
        web: bool,
        /// Hours the session lasts (--web; the server caps it, 12 by default).
        #[arg(long, requires = "web")]
        hours: Option<u32>,
        /// An API token made in the web UI.
        #[arg(long, env = "NOTARIO_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Expected root SHA-256 fingerprint (skips the interactive confirmation).
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// End the command-line session (`login --web`) and forget the saved token.
    Logout,
    /// Issue a certificate with a key generated on the server.
    Issue {
        /// Common name; for TLS profiles also the first DNS name / IP.
        name: String,
        /// Additional DNS names or IPs.
        #[arg(long = "san", short = 's')]
        sans: Vec<String>,
        /// tls-server, tls-client or code-signing.
        #[arg(long, default_value = "tls-server")]
        profile: String,
        #[arg(long)]
        days: Option<u32>,
        /// ecdsa-p256, ecdsa-p384, rsa2048, rsa3072, rsa4096.
        #[arg(long)]
        key_type: Option<String>,
        #[arg(long)]
        org: Option<String>,
        /// Also allow TLS client authentication (tls-server only).
        #[arg(long)]
        client_auth: bool,
        /// Also write a PFX/PKCS#12 protected with this password.
        #[arg(long)]
        pfx_password: Option<String>,
        #[arg(long, short = 'o', default_value = ".")]
        out: PathBuf,
    },
    /// Sign a CSR (the private key never leaves this machine).
    SignCsr {
        csr: PathBuf,
        #[arg(long, default_value = "tls-server")]
        profile: String,
        #[arg(long)]
        days: Option<u32>,
        /// Override the CSR's SANs.
        #[arg(long = "san", short = 's')]
        sans: Vec<String>,
        #[arg(long, short = 'o', default_value = ".")]
        out: PathBuf,
    },
    /// List certificates.
    List {
        /// valid, active, expiring, expired, revoked
        #[arg(long)]
        status: Option<String>,
        /// Search name / SAN / serial.
        #[arg(long, short = 'q')]
        query: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show one certificate.
    Show { serial: String },
    /// Download a certificate (and its key, when stored on the server).
    Fetch {
        serial: String,
        #[arg(long, short = 'o', default_value = ".")]
        out: PathBuf,
    },
    /// Renew a certificate (same names and key, new validity and serial).
    Renew {
        serial: String,
        #[arg(long)]
        days: Option<u32>,
        #[arg(long, short = 'o', default_value = ".")]
        out: PathBuf,
    },
    /// Revoke a certificate.
    Revoke {
        serial: String,
        /// unspecified, key-compromise, superseded, cessation-of-operation, affiliation-changed, privilege-withdrawn
        #[arg(long, default_value = "unspecified")]
        reason: String,
        /// When the key was compromised, with --reason key-compromise: 2026-12-01T08:00:00Z,
        /// 2026-12-01, or an age such as 2d. Written to the CRL as the invalidity date.
        #[arg(long)]
        compromised_at: Option<String>,
    },
    /// Show the TLS endpoints the server checks and what they serve.
    Endpoints {
        /// Only endpoints that need attention.
        #[arg(long)]
        problems: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show who you are logged in as and what you may do.
    Whoami {
        #[arg(long)]
        json: bool,
    },
    /// Show the audit log (needs a token with the `audit` scope).
    Audit {
        /// Only events newer than this: 7d, 12h, 2026-01-31 or RFC 3339.
        #[arg(long, default_value = "7d")]
        since: String,
        /// Action prefix, e.g. cert. or auth.login
        #[arg(long)]
        action: Option<String>,
        /// Actor substring, e.g. token:ci
        #[arg(long)]
        actor: Option<String>,
        /// Exact target, e.g. a certificate serial.
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = 200)]
        limit: u32,
        #[arg(long)]
        json: bool,
    },
    /// Certificates from other CAs: what the scanner found, and ones you import, with their
    /// expiry tracked like Notario's own.
    External {
        #[command(subcommand)]
        cmd: ExternalCmd,
    },
    /// SSH certificates: log in with a short-lived user certificate, list, revoke.
    Ssh {
        #[command(subcommand)]
        cmd: SshCmd,
    },
    /// Code signing with a managed key that never leaves the server (signtool /dg and /di).
    Sign {
        #[command(subcommand)]
        cmd: SignCmd,
    },
    /// Install the root CA into this machine's trust store (needs root / Administrator).
    Trust {
        #[command(subcommand)]
        cmd: TrustCmd,
    },
}

#[derive(Subcommand)]
enum RootCmd {
    /// Create the root CA key (passphrase-encrypted) and self-signed certificate.
    Init {
        #[arg(long, default_value = "./root")]
        dir: PathBuf,
        #[arg(long, default_value = "Homelab Root CA")]
        cn: String,
        #[arg(long)]
        org: Option<String>,
        #[arg(long, default_value = "ecdsa-p384")]
        key_type: KeyAlgorithm,
        /// Validity in days (default 20 years).
        #[arg(long)]
        days: Option<u32>,
    },
    /// Sign the intermediate CA CSR produced by `notario-server init`.
    SignIntermediate {
        #[arg(long, default_value = "./root")]
        dir: PathBuf,
        #[arg(long)]
        csr: PathBuf,
        #[arg(long, default_value = "intermediate.crt")]
        out: PathBuf,
        /// Validity in days (default 5 years).
        #[arg(long, default_value_t = notario_core::profiles::INTERMEDIATE_DAYS)]
        days: u32,
        /// Restrict the intermediate to these DNS suffixes (name constraints), e.g. --permit-dns lan.
        #[arg(long)]
        permit_dns: Vec<String>,
        /// Restrict the intermediate to these IP ranges, e.g. --permit-ip 10.0.0.0/8.
        #[arg(long)]
        permit_ip: Vec<String>,
    },
    /// Write a root CRL, e.g. to revoke a compromised intermediate.
    Crl {
        #[arg(long, default_value = "./root")]
        dir: PathBuf,
        #[arg(long, default_value = "root.crl")]
        out: PathBuf,
        /// Serial(s) of intermediates to revoke.
        #[arg(long)]
        revoke: Vec<String>,
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// CRL number (increase it every time).
        #[arg(long, default_value_t = 1)]
        number: u64,
    },
    /// Show the root certificate and the intermediates it signed.
    Info {
        #[arg(long, default_value = "./root")]
        dir: PathBuf,
    },
}

#[derive(clap::Args)]
struct SignCommon {
    /// The managed signing key.
    #[arg(long)]
    key: String,
    /// Digest algorithm: sha256 or sha384 (default: what the key signs; ECDSA P-384 keys need sha384).
    #[arg(long = "digest-alg")]
    alg: Option<String>,
    /// Why, for the audit log and the approver.
    #[arg(long, default_value = "")]
    reason: String,
    /// Seconds to wait for an approval (requests expire after an hour).
    #[arg(long, default_value_t = 3600)]
    wait: u64,
    /// Read the API token from this file instead of the saved login.
    #[arg(long)]
    token_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum SignCmd {
    /// Sign signtool digest files (`signtool sign /dg DIR`): writes `<file>.dig.signed` next to
    /// each, for `signtool sign /di DIR`.
    Digest {
        #[command(flatten)]
        common: SignCommon,
        /// Name recorded in the audit log (default: the .dig file name without .dig).
        #[arg(long)]
        file_name: Option<String>,
        /// The .dig files.
        #[arg(required = true)]
        digs: Vec<PathBuf>,
    },
    /// Sign files with signtool (Windows): /dg, the signing call, /di, then an RFC 3161
    /// timestamp from the server's TSA.
    File {
        #[command(flatten)]
        common: SignCommon,
        /// signtool.exe (default: NOTARIO_SIGNTOOL, else signtool on PATH).
        #[arg(long)]
        signtool: Option<PathBuf>,
        /// Timestamp URL, http:// only (default: the server's own TSA, from `GET /api/v1/ca`).
        #[arg(long)]
        tsa: Option<String>,
        /// Don't timestamp.
        #[arg(long)]
        no_timestamp: bool,
        /// Files to sign (.exe, .dll, .msi, .ps1, …).
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

impl From<SignCommon> for sign::Common {
    fn from(c: SignCommon) -> Self {
        sign::Common { key: c.key, alg: c.alg, reason: c.reason, wait: c.wait, token_file: c.token_file }
    }
}

#[derive(Subcommand)]
enum ExternalCmd {
    /// List them, soonest expiry first.
    List {
        /// Only those expiring within this many days (expired ones included).
        #[arg(long)]
        expiring: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Track a certificate from a PEM file (the first certificate in it).
    Import {
        file: PathBuf,
        /// A note shown with it, e.g. where to renew it.
        #[arg(long, default_value = "")]
        note: String,
    },
}

#[derive(Subcommand)]
enum SshCmd {
    /// Get an SSH user certificate for your key (creates ~/.ssh/notario_ed25519 if needed) and
    /// write it next to the key. Logs in through the browser first when needed.
    Login {
        /// Private key to certify (default ~/.ssh/notario_ed25519; created when missing).
        #[arg(long)]
        key: Option<PathBuf>,
        /// Only these login names (default: all you may use). Repeat for several.
        #[arg(long = "principal")]
        principals: Vec<String>,
        /// Hours the certificate lasts (default and maximum set by the server).
        #[arg(long)]
        hours: Option<u32>,
        /// Also load the key and certificate into ssh-agent until the certificate expires.
        #[arg(long)]
        agent: bool,
    },
    /// List SSH certificates (your own user certificates and the host certificates you may see).
    List {
        /// user or host
        #[arg(long)]
        kind: Option<String>,
        /// Not only your own: everything you may see.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Revoke an SSH certificate.
    Revoke { serial: String },
    /// Get host certificates for this machine's sshd host keys (needs the `ssh-host` scope for
    /// the names), written as `<key>-cert.pub` next to each key.
    HostCert {
        /// Host public key (default: every /etc/ssh/ssh_host_{ed25519,ecdsa,rsa}_key.pub). Repeat
        /// for several.
        #[arg(long = "key")]
        keys: Vec<PathBuf>,
        /// Name clients use to reach this host. Repeat for several. With --renew, defaults to the
        /// names in the current certificate.
        #[arg(long = "name")]
        names: Vec<String>,
        /// Days the certificate lasts (default and maximum set by the server).
        #[arg(long)]
        days: Option<u32>,
        /// Only replace a certificate that is missing, for another key or names, or has less than
        /// a third of its lifetime left.
        #[arg(long)]
        renew: bool,
        /// Read the API token from this file instead of the saved login (NOTARIO_TOKEN_FILE
        /// does the same for every command).
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TrustCmd {
    /// Download the root from the server, check its fingerprint and install it.
    Install {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Remove the root from the trust store.
    Uninstall,
    /// Show whether the root is installed.
    Status {
        #[arg(long)]
        server: Option<String>,
    },
}

fn main() -> Result<()> {
    client::ensure_provider();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Root { cmd } => match cmd {
            RootCmd::Init { dir, cn, org, key_type, days } => root::init(&dir, &cn, org, key_type, days),
            RootCmd::SignIntermediate { dir, csr, out, days, permit_dns, permit_ip } => {
                root::sign_intermediate(&dir, &csr, &out, days, permit_dns, permit_ip)
            }
            RootCmd::Crl { dir, out, revoke, days, number } => root::crl(&dir, &out, revoke, days, number),
            RootCmd::Info { dir } => root::info(&dir),
        },
        Cmd::Login { server, web: true, hours, fingerprint, .. } => {
            client::login_web(server.as_deref(), fingerprint.as_deref(), hours)
        }
        Cmd::Login { server, token: Some(token), fingerprint, .. } => {
            client::login(server.as_deref(), &token, fingerprint.as_deref())
        }
        Cmd::Login { .. } => anyhow::bail!("use --web to log in through the browser, or --token with an API token"),
        Cmd::Logout => client::logout(),
        Cmd::Issue { name, sans, profile, days, key_type, org, client_auth, pfx_password, out } => {
            client::issue(client::IssueArgs {
                name,
                sans,
                profile,
                days,
                key_type,
                org,
                client_auth,
                out,
                pfx_password,
            })
        }
        Cmd::SignCsr { csr, profile, days, sans, out } => client::sign_csr(&csr, &profile, days, sans, &out),
        Cmd::List { status, query, json } => client::list(status, query, json),
        Cmd::Show { serial } => client::show(&serial),
        Cmd::Fetch { serial, out } => client::fetch(&serial, &out),
        Cmd::Renew { serial, days, out } => client::renew(&serial, days, &out),
        Cmd::Revoke { serial, reason, compromised_at } => client::revoke(&serial, &reason, compromised_at.as_deref()),
        Cmd::Whoami { json } => client::whoami(json),
        Cmd::Endpoints { problems, json } => client::endpoints(problems, json),
        Cmd::Audit { since, action, actor, target, limit, json } => {
            client::audit(client::AuditArgs { since: Some(since), action, actor, target, limit, json })
        }
        Cmd::External { cmd } => match cmd {
            ExternalCmd::List { expiring, json } => client::external_list(expiring, json),
            ExternalCmd::Import { file, note } => client::external_import(&file, &note),
        },
        Cmd::Ssh { cmd } => match cmd {
            SshCmd::Login { key, principals, hours, agent } => {
                ssh::login(ssh::LoginArgs { key, principals, hours, agent })
            }
            SshCmd::List { kind, all, json } => ssh::list(kind, all, json),
            SshCmd::Revoke { serial } => ssh::revoke(&serial),
            SshCmd::HostCert { keys, names, days, renew, token_file } => {
                ssh::host_cert(ssh::HostCertArgs { keys, names, days, renew, token_file })
            }
        },
        Cmd::Sign { cmd } => match cmd {
            SignCmd::Digest { common, file_name, digs } => sign::digest(common.into(), digs, file_name),
            SignCmd::File { common, signtool, tsa, no_timestamp, files } => {
                sign::file(sign::FileArgs { common: common.into(), files, signtool, tsa, no_timestamp })
            }
        },
        Cmd::Trust { cmd } => match cmd {
            TrustCmd::Install { server, fingerprint } => trust::install(server, fingerprint),
            TrustCmd::Uninstall => trust::uninstall(),
            TrustCmd::Status { server } => trust::status(server),
        },
    }
}
