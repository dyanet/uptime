use std::error::Error;
use std::time::Duration;

use log::{error, info};
use reqwest::Client;
use sha2::{Digest, Sha256};

use crate::types::CheckResult;

/// Check a domain with the standalone monitor's TLS configuration and timeout.
pub async fn check_domain(domain: &str, timeout: Duration) -> CheckResult {
    let mut tls = crate::tls::client_config();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    match Client::builder()
        .timeout(timeout)
        .tls_backend_preconfigured(tls)
        .tls_info(true)
        .build()
    {
        Ok(client) => check_domain_report(domain, client).await.result,
        Err(error) => CheckResult {
            domain: domain.into(),
            dns_ok: true,
            error: Some(format!("failed to build HTTP client: {error}")),
            ..Default::default()
        },
    }
}

/// Verified HTTP result and peer certificate for hosted expiry monitoring.
pub struct TransportCheck {
    pub result: CheckResult,
    pub certificate_der: Option<Vec<u8>>,
}

/// The supplied client controls resolution, redirects and certificate verification.
/// Build it with `tls_info(true)` to include the final HTTPS peer's certificate.
pub async fn check_domain_report(domain: &str, client: Client) -> TransportCheck {
    let mut report = TransportCheck {
        result: CheckResult {
            domain: domain.into(),
            dns_ok: true,
            ..Default::default()
        },
        certificate_der: None,
    };
    let result = &mut report.result;

    // --- HTTPS GET request ---
    let url = format!("https://{domain}/");
    let mut response = match send_with_http_fallback(&client, domain, &url).await {
        Ok(resp) => resp,
        Err(e) => {
            let detail = error_detail(&e);
            error!("{domain}: {detail}");
            if e.is_dns() {
                result.dns_ok = false;
                result.error = Some(format!("DNS resolution failed: {detail}"));
            } else if is_tls_error(&e) {
                result.ssl_error = Some(format!("SSL error: {detail}"));
            } else if e.is_timeout() {
                result.error = Some("request timed out".into());
            } else if e.is_connect() {
                result.error = Some(format!("connection refused or failed: {detail}"));
            } else {
                result.error = Some(format!("request failed: {detail}"));
            }
            return report;
        }
    };

    if response.url().scheme() == "https" {
        report.certificate_der = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|tls| tls.peer_certificate())
            .map(|der| der.to_vec());
        if report.certificate_der.is_none() {
            result.ssl_error = Some(
                "HTTPS peer certificate unavailable. Enable tls_info(true) on the client.".into(),
            );
        }
    }

    result.redirected = response.url().as_str() != url;
    let status = response.status().as_u16();
    result.http_status = Some(status);
    info!("{domain}: HTTP status {status}");

    // --- Body processing for 2xx responses ---
    if (200..300).contains(&status) {
        match read_bounded_body(&mut response).await {
            Ok(Some(body)) => {
                let size = body.len() as u64;
                let hash = compute_sha256(&body);
                result.body_hash = Some(hash);
                result.body_size = Some(size);
                info!("{domain}: body size={size}, hash computed");
            }
            Ok(None) => info!("{domain}: skipping content hash, body exceeds the 8 MiB limit"),
            Err(e) => {
                let msg = format!("failed to read response body: {e}");
                error!("{domain}: {msg}");
                result.error = Some(msg);
            }
        }
    }

    report
}

/// A monitor should not download an unlimited streaming response into memory.
/// This ceiling still permits ordinary pages while bounding concurrent checks.
async fn read_bounded_body(response: &mut reqwest::Response) -> reqwest::Result<Option<Vec<u8>>> {
    const MAX_BODY: usize = 8 * 1024 * 1024;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > MAX_BODY.saturating_sub(body.len()) {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// Send a GET to the HTTPS URL, falling back to HTTP on a plain connectivity failure.
///
/// Some apex domains only listen on port 80 to issue a redirect to an HTTPS host
/// on a different name; connecting to `:443` on the apex then times out or is
/// refused. In that case we retry over `http://<domain>/` and let reqwest follow
/// the redirect chain (including the upgrade back to HTTPS), so the site is
/// correctly reported as up.
///
/// A DNS or certificate failure is reported directly. If both connections
/// fail, keep the HTTPS error unless the fallback encountered a DNS, TLS or
/// redirect policy error of its own.
async fn send_with_http_fallback(
    client: &Client,
    domain: &str,
    https_url: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    let https_error = match client.get(https_url).send().await {
        Ok(response) => return Ok(response),
        Err(error) => error,
    };
    if https_error.is_dns()
        || !(https_error.is_timeout() || https_error.is_connect())
        || is_tls_error(&https_error)
    {
        return Err(https_error);
    }

    match client.get(format!("http://{domain}/")).send().await {
        Ok(response) => {
            info!("{domain}: HTTPS unreachable, recovered via HTTP fallback");
            Ok(response)
        }
        Err(error) if error.is_dns() || error.is_redirect() || is_tls_error(&error) => Err(error),
        Err(_) => Err(https_error),
    }
}

fn is_tls_error(error: &reqwest::Error) -> bool {
    // The outer reqwest error contains the URL, which can itself contain "tls".
    let mut source = error.source();
    while let Some(cause) = source {
        let message = cause.to_string().to_ascii_lowercase();
        if cause.is::<rustls::Error>()
            || message.contains("certificate")
            || message.contains("tls")
            || message.contains("ssl")
        {
            return true;
        }
        source = cause.source();
    }
    false
}

fn error_detail(error: &reqwest::Error) -> String {
    let mut detail = error.to_string();
    let mut source = error.source();
    while let Some(error) = source {
        detail.push_str(": ");
        detail.push_str(&error.to_string());
        source = error.source();
    }
    detail
}

/// Compute the hex-encoded SHA-256 hash of a byte slice.
pub fn compute_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

/// Classify an HTTP status code as an error (4xx/5xx) or not.
pub fn is_http_error(status: u16) -> bool {
    (400..600).contains(&status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_deterministic() {
        let data = b"hello world";
        let h1 = compute_sha256(data);
        let h2 = compute_sha256(data);
        assert_eq!(h1, h2);
    }

    #[test]
    fn sha256_known_value() {
        // SHA-256 of empty string
        let hash = compute_sha256(b"");
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn http_error_classification() {
        assert!(!is_http_error(200));
        assert!(!is_http_error(301));
        assert!(!is_http_error(399));
        assert!(is_http_error(400));
        assert!(is_http_error(404));
        assert!(is_http_error(500));
        assert!(is_http_error(599));
        assert!(!is_http_error(600));
    }
}
