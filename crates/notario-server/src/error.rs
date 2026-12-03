//! Error type shared by the service layer, REST API and web UI.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug)]
pub enum ServiceError {
    BadRequest(String),
    NotFound(String),
    Unauthorized(String),
    Forbidden(String),
    /// Something the server needs is not set up (503).
    Unavailable(String),
    Internal(anyhow::Error),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::BadRequest(m)
            | ServiceError::NotFound(m)
            | ServiceError::Unauthorized(m)
            | ServiceError::Forbidden(m)
            | ServiceError::Unavailable(m) => f.write_str(m),
            ServiceError::Internal(e) => write!(f, "internal error: {e:#}"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl ServiceError {
    pub fn status(&self) -> StatusCode {
        match self {
            ServiceError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ServiceError::NotFound(_) => StatusCode::NOT_FOUND,
            ServiceError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ServiceError::Forbidden(_) => StatusCode::FORBIDDEN,
            ServiceError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ServiceError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
    pub fn bad(m: impl Into<String>) -> Self {
        ServiceError::BadRequest(m.into())
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        ServiceError::NotFound(m.into())
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        ServiceError::Forbidden(m.into())
    }
}

impl From<notario_core::Error> for ServiceError {
    fn from(e: notario_core::Error) -> Self {
        use notario_core::Error as E;
        match e {
            // Issuance errors are almost always caused by the request (bad names, bad CSR, policy).
            E::Policy(_) | E::Csr(_) | E::Pem(_) | E::X509(_) | E::Key(_) | E::Rcgen(_) => {
                ServiceError::BadRequest(e.to_string())
            }
            other => ServiceError::Internal(other.into()),
        }
    }
}

impl From<anyhow::Error> for ServiceError {
    fn from(e: anyhow::Error) -> Self {
        ServiceError::Internal(e)
    }
}

impl From<sqlx::Error> for ServiceError {
    fn from(e: sqlx::Error) -> Self {
        ServiceError::Internal(e.into())
    }
}

/// Default rendering: JSON error document (used by the REST API).
impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        if let ServiceError::Internal(e) = &self {
            tracing::error!("{e:#}");
        }
        let body = serde_json::json!({ "error": self.to_string(), "status": self.status().as_u16() });
        (self.status(), axum::Json(body)).into_response()
    }
}

pub type ServiceResult<T> = Result<T, ServiceError>;
