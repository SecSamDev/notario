//! Install the root CA into the operating system trust store.

use crate::client::{confirm_root, fetch_root_unverified, load_config, root_file};
use anyhow::{Context, Result, bail};
use std::process::Command;

const NAME: &str = "notario-root";

fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd.status().with_context(|| format!("running {cmd:?}"))?;
    if !status.success() {
        bail!("{cmd:?} failed with {status}");
    }
    Ok(())
}

fn get_root(server: Option<String>, fingerprint: Option<String>) -> Result<String> {
    let server = server.or(load_config().server);
    match server {
        Some(s) => {
            let pem = fetch_root_unverified(&s)?;
            confirm_root(&pem, fingerprint.as_deref())?;
            Ok(pem)
        }
        None => std::fs::read_to_string(root_file())
            .context("no --server given and no saved root (run `notario login` first)"),
    }
}

#[cfg(target_os = "linux")]
fn linux_store() -> Result<(std::path::PathBuf, Vec<&'static str>)> {
    use std::path::Path;
    let candidates: [(&str, &[&str]); 3] = [
        ("/etc/pki/trust/anchors", &["update-ca-certificates"]),
        ("/etc/pki/ca-trust/source/anchors", &["update-ca-trust", "extract"]),
        ("/etc/ca-certificates/trust-source/anchors", &["update-ca-trust", "extract"]),
    ];
    for (dir, cmd) in candidates {
        if Path::new(dir).is_dir() {
            return Ok((Path::new(dir).join(format!("{NAME}.crt")), cmd.to_vec()));
        }
    }
    if Path::new("/usr/local/share/ca-certificates").is_dir() || Path::new("/usr/sbin/update-ca-certificates").exists()
    {
        std::fs::create_dir_all("/usr/local/share/ca-certificates")?;
        return Ok((
            Path::new("/usr/local/share/ca-certificates").join(format!("{NAME}.crt")),
            vec!["update-ca-certificates"],
        ));
    }
    bail!("no supported CA trust store found")
}

pub fn install(server: Option<String>, fingerprint: Option<String>) -> Result<()> {
    let pem = get_root(server, fingerprint)?;
    let info = notario_core::inspect::parse_pem(&pem)?;
    #[cfg(target_os = "linux")]
    {
        let (path, cmd) = linux_store()?;
        std::fs::write(&path, &pem).with_context(|| format!("writing {} (run with sudo)", path.display()))?;
        run(Command::new(cmd[0]).args(&cmd[1..]))?;
        println!("Installed '{}' into {} and refreshed the system store.", info.subject, path.display());
        println!(
            "Browsers with their own NSS store (Firefox, Chrome profiles): use the server's /install/linux.sh, which also handles those."
        );
    }
    #[cfg(windows)]
    {
        let tmp = std::env::temp_dir().join(format!("{NAME}.crt"));
        std::fs::write(&tmp, &pem)?;
        run(Command::new("certutil").args(["-addstore", "-f", "Root"]).arg(&tmp))
            .context("certutil failed (run from an elevated prompt)")?;
        let _ = std::fs::remove_file(&tmp);
        println!("Installed '{}' into LocalMachine\\Root.", info.subject);
    }
    #[cfg(target_os = "macos")]
    {
        let tmp = std::env::temp_dir().join(format!("{NAME}.crt"));
        std::fs::write(&tmp, &pem)?;
        run(Command::new("security")
            .args(["add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain"])
            .arg(&tmp))?;
        println!("Installed '{}' into the System keychain.", info.subject);
    }
    Ok(())
}

pub fn uninstall() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let (path, cmd) = linux_store()?;
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("removing {} (run with sudo)", path.display()))?;
        }
        run(Command::new(cmd[0]).args(&cmd[1..]))?;
        println!("Removed {}.", path.display());
    }
    #[cfg(windows)]
    {
        let pem =
            std::fs::read_to_string(root_file()).context("no saved root; cannot tell which certificate to remove")?;
        let der = pem::parse(&pem)?.into_contents();
        let thumb = notario_core::inspect::sha1_thumbprint(&der);
        run(Command::new("certutil").args(["-delstore", "Root", &thumb]))?;
        println!("Removed {thumb} from LocalMachine\\Root.");
    }
    #[cfg(target_os = "macos")]
    {
        let pem = std::fs::read_to_string(root_file()).context("no saved root")?;
        let name = notario_core::inspect::parse_pem(&pem)?.common_name;
        run(Command::new("security").args(["delete-certificate", "-c", &name, "/Library/Keychains/System.keychain"]))?;
    }
    Ok(())
}

pub fn status(server: Option<String>) -> Result<()> {
    let pem = match server.or(load_config().server) {
        Some(s) => fetch_root_unverified(&s)?,
        None => std::fs::read_to_string(root_file()).context("no --server and no saved root")?,
    };
    let info = notario_core::inspect::parse_pem(&pem)?;
    println!("Root: {}\nSHA-256: {}", info.subject, info.sha256);
    #[cfg(target_os = "linux")]
    {
        let (path, _) = linux_store()?;
        let installed = std::fs::read_to_string(&path).map(|p| p.trim() == pem.trim()).unwrap_or(false);
        println!("System store ({}): {}", path.display(), if installed { "installed" } else { "not installed" });
    }
    #[cfg(windows)]
    {
        let der = pem::parse(&pem)?.into_contents();
        let thumb = notario_core::inspect::sha1_thumbprint(&der);
        let ok = Command::new("certutil")
            .args(["-verifystore", "Root", &thumb])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        println!("LocalMachine\\Root: {}", if ok { "installed" } else { "not installed" });
    }
    Ok(())
}
