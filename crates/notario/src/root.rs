//! Offline root CA operations. Run these on a machine that is not connected to the network,
//! with the root directory on removable media.

use anyhow::{Context, Result, bail};
use notario_core::ca::{RevokedEntry, create_root};
use notario_core::csr::parse_csr;
use notario_core::{CertificateAuthority, IntermediateOptions, KeyAlgorithm, Subject, export, inspect, keys};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

fn key_path(dir: &Path) -> PathBuf {
    dir.join("root.key")
}
fn cert_path(dir: &Path) -> PathBuf {
    dir.join("root.crt")
}
fn serial_log(dir: &Path) -> PathBuf {
    dir.join("issued.log")
}

fn passphrase(confirm: bool) -> Result<String> {
    if let Ok(p) = std::env::var("NOTARIO_ROOT_PASSPHRASE") {
        return Ok(p);
    }
    let p1 = rpassword::prompt_password("Root key passphrase: ")?;
    if confirm {
        let p2 = rpassword::prompt_password("Repeat passphrase: ")?;
        if p1 != p2 {
            bail!("passphrases differ");
        }
        if p1.chars().count() < 12 {
            bail!("use a passphrase of at least 12 characters for the root key");
        }
    }
    Ok(p1)
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o400).open(path)?;
        f.write_all(data)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, data)?;
    Ok(())
}

pub fn init(dir: &Path, cn: &str, org: Option<String>, key: KeyAlgorithm, days: Option<u32>) -> Result<()> {
    if key_path(dir).exists() {
        bail!("{} already exists; refusing to overwrite a root key", key_path(dir).display());
    }
    std::fs::create_dir_all(dir)?;
    let pass = passphrase(true)?;
    let subject = Subject { common_name: cn.to_string(), organization: org, ..Default::default() };
    let (kp, cert) = create_root(&subject, key, days)?;
    write_private(&key_path(dir), keys::encrypt_pem(&kp, &pass)?.as_bytes())?;
    std::fs::write(cert_path(dir), &cert.pem)?;
    println!(
        "Created root CA '{}'\n  valid until {}\n  SHA-256     {}\n\n\
         {} (encrypted with your passphrase) never leaves this machine/USB stick.\n\
         {} is public: it gets installed on every client.\n\n\
         Next: copy intermediate.csr from the server (notario-server init) here and run\n  \
         notario root sign-intermediate --dir {} --csr intermediate.csr --out intermediate.crt",
        cert.info.subject,
        cert.info.not_after.date(),
        cert.info.sha256,
        key_path(dir).display(),
        cert_path(dir).display(),
        dir.display()
    );
    Ok(())
}

fn load(dir: &Path) -> Result<CertificateAuthority> {
    let key_pem =
        std::fs::read_to_string(key_path(dir)).with_context(|| format!("reading {}", key_path(dir).display()))?;
    let cert_pem =
        std::fs::read_to_string(cert_path(dir)).with_context(|| format!("reading {}", cert_path(dir).display()))?;
    let key = if keys::is_encrypted_pem(&key_pem) {
        keys::decrypt_pem(&key_pem, &passphrase(false)?)?
    } else {
        keys::load_pem(&key_pem)?
    };
    Ok(CertificateAuthority::new(&cert_pem, key)?)
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8)> {
    let (ip, prefix) = s.split_once('/').context("expected CIDR like 10.0.0.0/8")?;
    Ok((ip.parse()?, prefix.parse()?))
}

pub fn sign_intermediate(
    dir: &Path,
    csr: &Path,
    out: &Path,
    days: u32,
    permit_dns: Vec<String>,
    permit_ip: Vec<String>,
) -> Result<()> {
    let csr_bytes = std::fs::read(csr)?;
    let parsed = parse_csr(&csr_bytes)?;
    if !parsed.requests_ca {
        bail!("this CSR does not request a CA certificate; is it really from `notario-server init`?");
    }
    println!(
        "CSR subject: CN={}{}",
        parsed.subject.common_name,
        parsed.subject.organization.as_deref().map(|o| format!(", O={o}")).unwrap_or_default()
    );
    let root = load(dir)?;
    let opts = IntermediateOptions {
        days,
        permitted_dns: permit_dns,
        permitted_ips: permit_ip.iter().map(|s| parse_cidr(s)).collect::<Result<_>>()?,
    };
    let int = root.sign_intermediate(&parsed, &opts)?;
    std::fs::write(out, &int.pem)?;
    use std::io::Write;
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(serial_log(dir))?;
    writeln!(
        log,
        "{}\t{}\t{}\t{}",
        time::OffsetDateTime::now_utc().date(),
        int.info.serial,
        int.info.not_after.date(),
        int.info.subject
    )?;
    println!(
        "Signed intermediate '{}'\n  serial      {}\n  valid until {}\n  SHA-256     {}{}\n\n\
         Copy {} and {} to the server and run:\n  notario-server import-intermediate --cert intermediate.crt --root root.crt",
        int.info.subject,
        int.info.serial,
        int.info.not_after.date(),
        int.info.sha256,
        if opts.permitted_dns.is_empty() && opts.permitted_ips.is_empty() {
            String::new()
        } else {
            format!("\n  name constraints: {:?} {:?}", opts.permitted_dns, permit_ip)
        },
        out.display(),
        cert_path(dir).display()
    );
    Ok(())
}

pub fn crl(dir: &Path, out: &Path, revoke: Vec<String>, days: u32, number: u64) -> Result<()> {
    let root = load(dir)?;
    let now = time::OffsetDateTime::now_utc();
    let entries = revoke
        .iter()
        .map(|s| {
            let hexs: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let hexs = if hexs.len() % 2 == 1 { format!("0{hexs}") } else { hexs };
            Ok(RevokedEntry {
                serial: hex::decode(&hexs)?,
                revoked_at: now,
                reason: Some(notario_core::RevocationReason::CaCompromise),
                invalidity_date: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let der = root.crl(&entries, number, now, now + time::Duration::days(days as i64), &[])?;
    std::fs::write(out, export::crl_pem(&der))?;
    println!("Wrote root CRL #{number} with {} revoked intermediate(s) to {}", entries.len(), out.display());
    Ok(())
}

pub fn info(dir: &Path) -> Result<()> {
    let pem = std::fs::read_to_string(cert_path(dir))?;
    let i = inspect::parse_pem(&pem)?;
    println!(
        "Root CA:     {}\nValid:       {} → {}\nKey:         {}\nSHA-256:     {}\nSHA-1:       {}",
        i.subject,
        i.not_before.date(),
        i.not_after.date(),
        i.key_type,
        i.sha256,
        inspect::sha1_thumbprint(&pem::parse(&pem)?.into_contents())
    );
    if let Ok(log) = std::fs::read_to_string(serial_log(dir)) {
        println!("\nIntermediates signed (date, serial, expiry, subject):\n{log}");
    }
    Ok(())
}
