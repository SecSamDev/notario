//! Background maintenance: CRL refresh, server certificate renewal, ACME cleanup, audit
//! retention, endpoint scans, daily notifications.

use crate::state::AppState;
use std::time::Duration;

pub fn spawn(state: AppState) {
    if state.cfg.scanner.enabled {
        let s = state.clone();
        tokio::spawn(async move {
            // Give the server (and anything starting with it) a minute before the first scan.
            tokio::time::sleep(Duration::from_secs(60)).await;
            let every = Duration::from_secs(u64::from(s.cfg.scanner.interval_hours.max(1)) * 3600);
            loop {
                if let Err(e) = crate::scanner::run_all(&s).await {
                    tracing::error!("endpoint scan failed: {e:#}");
                }
                tokio::time::sleep(every).await;
            }
        });
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut n: u64 = 0;
        loop {
            tick.tick().await;
            if let Err(e) = state.current_crl().await {
                tracing::error!("CRL refresh failed: {e}");
            }
            // Expired SSH certificates leave the KRL.
            if (state.ssh.user.is_some() || state.ssh.host.is_some())
                && let Err(e) = crate::ssh::refresh_krl(&state).await
            {
                tracing::error!("KRL refresh failed: {e}");
            }
            match crate::tls::ensure_server_cert(&state).await {
                Ok(true) => tracing::info!("server certificate renewed and reloaded"),
                Ok(false) => {}
                Err(e) => tracing::error!("server certificate renewal failed: {e:#}"),
            }
            if let Err(e) = crate::notify::daily(&state).await {
                tracing::error!("notifications failed: {e:#}");
            }
            if let Err(e) = crate::codesign::sweep(&state).await {
                tracing::error!("signing request housekeeping failed: {e:#}");
            }
            if let Err(e) = crate::audit_chain::checkpoint(&state).await {
                tracing::error!("audit checkpoint failed: {e:#}");
            }
            if n.is_multiple_of(24) {
                if let Err(e) = crate::acme::cleanup(&state).await {
                    tracing::error!("ACME cleanup failed: {e:#}");
                }
                match crate::audit::purge(&state.db, state.cfg.audit.retention_days).await {
                    Ok(0) => {}
                    Ok(n) => {
                        tracing::info!("purged {n} audit events older than {} days", state.cfg.audit.retention_days)
                    }
                    Err(e) => tracing::error!("audit purge failed: {e:#}"),
                }
                match crate::audit_chain::verify(&state.db, state.ca.cert_der()).await {
                    Ok(rep) => {
                        if rep.ok() {
                            tracing::info!("audit log {}", rep.summary());
                        } else {
                            tracing::error!("audit log {}", rep.summary());
                            for p in &rep.problems {
                                tracing::error!("audit log: {p}");
                            }
                        }
                        if let Err(e) = crate::audit_chain::store_result(&state.db, &rep).await {
                            tracing::error!("storing the audit verification failed: {e:#}");
                        }
                    }
                    Err(e) => tracing::error!("audit log verification failed: {e:#}"),
                }
                let int_days = (state.ca.info().not_after - time::OffsetDateTime::now_utc()).whole_days();
                if let Some(tsa) = &state.tsa
                    && let Ok(info) = notario_core::inspect::parse_der(tsa.cert_der())
                {
                    let days = (info.not_after - time::OffsetDateTime::now_utc()).whole_days();
                    if days < 180 {
                        tracing::warn!(
                            "the timestamp authority certificate expires in {days} days: rotate it with `notario-server tsa init --replace` and restart"
                        );
                    }
                }
                if let Some(r) = &state.ocsp
                    && let Ok(info) = notario_core::inspect::parse_der(r.cert_der())
                {
                    let days = (info.not_after - time::OffsetDateTime::now_utc()).whole_days();
                    if days < 30 {
                        tracing::warn!(
                            "the OCSP responder certificate expires in {days} days: rotate it with `notario-server ocsp init --replace` and restart"
                        );
                    }
                }
                if int_days < 180 {
                    tracing::warn!(
                        "the intermediate CA expires in {int_days} days: create a new one with `notario-server init` on a new data dir and the offline root"
                    );
                }
            }
            n += 1;
        }
    });
}
