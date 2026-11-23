//! Layout of the data directory.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct DataDir(pub PathBuf);

impl DataDir {
    pub fn root(&self) -> &Path {
        &self.0
    }
    pub fn config(&self) -> PathBuf {
        self.0.join("config.toml")
    }
    pub fn db(&self) -> PathBuf {
        self.0.join("notario.db")
    }
    pub fn master_key(&self) -> PathBuf {
        self.0.join("master.key")
    }
    pub fn intermediate_key(&self) -> PathBuf {
        self.0.join("intermediate.key")
    }
    pub fn intermediate_csr(&self) -> PathBuf {
        self.0.join("intermediate.csr")
    }
    pub fn intermediate_cert(&self) -> PathBuf {
        self.0.join("intermediate.crt")
    }
    pub fn root_cert(&self) -> PathBuf {
        self.0.join("root.crt")
    }
    pub fn tls_dir(&self) -> PathBuf {
        self.0.join("tls")
    }
    pub fn tls_cert(&self) -> PathBuf {
        self.tls_dir().join("server.crt")
    }
    pub fn tls_key(&self) -> PathBuf {
        self.tls_dir().join("server.key")
    }
}

/// Write a file readable only by the owner.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(data)
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::File::create(path)?;
        f.write_all(data)
    }
}
