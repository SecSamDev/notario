use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("invalid PEM: {0}")]
    Pem(#[from] pem::PemError),
    #[error("could not parse X.509 data: {0}")]
    X509(String),
    #[error("invalid CSR: {0}")]
    Csr(String),
    #[error("key error: {0}")]
    Key(String),
    #[error("PKCS#12 error: {0}")]
    Pkcs12(String),
    #[error("policy violation: {0}")]
    Policy(String),
    #[error("hardware key: {0}")]
    Hsm(String),
    #[error("SSH: {0}")]
    Ssh(String),
    #[error("chain verification failed: {0}")]
    Chain(String),
}

pub type Result<T> = std::result::Result<T, Error>;
