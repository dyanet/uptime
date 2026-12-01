use std::error::Error;
use std::time::Duration;

use log::{error, info};
use reqwest::Client;
use sha2::{Digest, Sha256};

use crate::types::CheckResult;

/// Check a domain using the system resolver and the same trust roots as the expiry probe.
pub async fn check_domain(domain: &str, timeout: Duration) -> CheckResult {
    let mut tls = crate::tls::client_config();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let client = match Client::builder()
        .timeout(timeout)
        .tls_backend_preconfigured(tls)
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            return CheckResult {
                domain: domain.into(),
                dns_ok: true,
                error: Some(format!("failed to build HTTP client: {error}")),
                ..Default::default()
            };
        }
    };
    check_domain_with_client(domain, client).await
}

/// Use the caller's resolver, trust roots and redirect policy.
pub async fn check_domain_with_client(domain: &str, client: Client) -> CheckResult {
    check_domain_report(domain, client).await.result
}

/// Verified HTTP result and peer certificate for hosted expiry monitoring.
pub struct TransportCheck {
    pub result: CheckResult,
    pub certificate_der: Option<Vec<u8>>,
}

/// Enable `tls_info(true)` on the client to include the final HTTPS peer's certificate.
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

    report.certificate_der = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|tls| tls.peer_certificate())
        .map(|der| der.to_vec());

    // --- Detect redirect by comparing final URL to original request URL ---
    if response.url().as_str() != url {
        result.redirected = true;
    }

    // --- Record HTTP status ---
    let status = response.status().as_u16();
    result.http_status = Some(status);
    info!("{domain}: HTTP status {status}");

    // --- Body processing for 2xx responses ---
    if (200..300).contains(&status) {
        match read_bounded_body(&mut response).await {
            Ok(body) => {
                let size = body.len() as u64;
                let hash = compute_sha256(&body);
                result.body_hash = Some(hash);
                result.body_size = Some(size);
                info!("{domain}: body size={size}, hash computed");
            }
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
async fn read_bounded_body(response: &mut reqwest::Response) -> Result<Vec<u8>, String> {
    const MAX_BODY: usize = 8 * 1024 * 1024;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if chunk.len() > MAX_BODY.saturating_sub(body.len()) {
            return Err("response body exceeds 8 MiB monitoring limit".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Send a GET to the HTTPS URL, falling back to HTTP on a plain connectivity failure.
///
/// Some apex domains only listen on port 80 to issue a redirect to an HTTPS host
/// on a different name; connecting to `:443` on the apex then times out or is
/// refused. In that case we retry over `http://<domain>/` and let reqwest follow
/// the redirect chain (including the upgrade back to HTTPS), so the site is
/// correctly reported as up.
///
/// DNS, TLS and redirect failures on either attempt must reach the alert logic.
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
    // The outer error includes the request URL. A hostname can contain "tls" or "ssl".
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.is::<rustls::Error>() {
            return true;
        }
        // hyper-rustls wraps the tokio-rustls I/O error in another io::Error.
        // io::Error::source() can skip the wrapped error itself.
        source = match cause
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.get_ref())
        {
            Some(inner) => Some(inner as &dyn Error),
            None => cause.source(),
        };
        if source.is_none() && error.is_connect() {
            // Some handshake failures (including EOF) have only a text cause.
            let message = cause.to_string().to_ascii_lowercase();
            return message.contains("certificate")
                || message.contains("tls")
                || message.contains("ssl");
        }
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

    #[tokio::test]
    async fn http_fallback_surfaces_redirect_policy_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = http.local_addr().unwrap();
        // Model ports 80 and 443 with an HTTP listener and a closed loopback port.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = http.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let host = "tls-site.invalid";
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .resolve(host, address)
            .redirect(reqwest::redirect::Policy::custom(|hop| {
                hop.error("test redirect policy")
            }))
            .build()
            .unwrap();
        let https = format!("https://{host}:{}/", closed.port());
        let domain = format!("{host}:{}", address.port());
        let error = send_with_http_fallback(&client, &domain, &https)
            .await
            .unwrap_err();
        assert!(error.is_redirect(), "{}", error_detail(&error));
    }

    async fn body_response(length: usize) -> reqwest::Response {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await;
            let header =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
            socket.write_all(header.as_bytes()).await.unwrap();
            let _ = socket.write_all(&vec![b'x'; length]).await;
        });
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn bounded_body_preserves_small_response() {
        let mut response = body_response(128).await;
        assert_eq!(
            read_bounded_body(&mut response).await.unwrap(),
            vec![b'x'; 128]
        );
    }

    #[tokio::test]
    async fn bounded_body_rejects_oversized_response() {
        let mut response = body_response(8 * 1024 * 1024 + 1).await;
        assert!(
            read_bounded_body(&mut response)
                .await
                .unwrap_err()
                .contains("8 MiB")
        );
    }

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
