use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::NaiveDate;
use rcgen::{CertificateParams, KeyPair, date_time_ymd};
use reqwest::dns::{Name, Resolve, Resolving};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use uptime::alerter::{AlertDecision, decide_alert};
use uptime::checker::{check_domain, check_domain_report, compute_sha256};
use uptime::ssl_expiry::{certificate_expiry_date, should_alert};

const HOST: &str = "monitor.invalid";
const LIMIT: usize = 8 * 1024 * 1024;

struct HttpsSite {
    address: SocketAddr,
    certificate: CertificateDer<'static>,
}

impl HttpsSite {
    fn start(content_length: usize, body_length: usize) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![HOST.into(), "127.0.0.1".into()]).unwrap();
        params.not_after = date_time_ymd(2099, 1, 2) + Duration::from_secs(30 * 60 + 17);
        let certificate = params.self_signed(&key).unwrap().der().clone();
        let config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || -> io::Result<()> {
            let (socket, _) = listener.accept()?;
            socket.set_read_timeout(Some(Duration::from_secs(10)))?;
            socket.set_write_timeout(Some(Duration::from_secs(10)))?;
            let connection = rustls::ServerConnection::new(config.into()).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            BufReader::new(&mut stream).read_line(&mut String::new())?;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
            )?;
            stream.write_all(&vec![b'x'; body_length])?;
            stream.conn.send_close_notify();
            stream.flush()
        });
        Self {
            address,
            certificate,
        }
    }

    fn client(&self, tls_info: bool) -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .resolve(HOST, self.address)
            .tls_certs_only([reqwest::Certificate::from_der(&self.certificate).unwrap()])
            .tls_info(tls_info)
            .build()
            .unwrap()
    }
}

#[tokio::test]
async fn hosted_client_resolves_the_peer_and_returns_its_exact_expiry() {
    let site = HttpsSite::start(LIMIT, LIMIT);
    let report = check_domain_report(HOST, site.client(true)).await;
    let result = report.result;
    assert!(result.dns_ok);
    assert_eq!(decide_alert(&result), AlertDecision::None);
    assert_eq!(result.http_status, Some(200));
    assert_eq!(result.body_size, Some(LIMIT as u64));
    assert_eq!(result.body_hash, Some(compute_sha256(&vec![b'x'; LIMIT])));

    let der = report.certificate_der.unwrap();
    assert_eq!(der.as_slice(), site.certificate.as_ref());
    let expiry = certificate_expiry_date(&der).unwrap();
    let day = NaiveDate::from_ymd_opt(2099, 1, 2).unwrap();
    assert_eq!(expiry, day.and_hms_opt(0, 30, 17).unwrap());
    let previous_evening = day.pred_opt().unwrap().and_hms_opt(23, 30, 17).unwrap();
    assert_eq!(
        should_alert((expiry - previous_evening).num_days(), Some(1)),
        Some(0)
    );
}

#[test]
fn malformed_certificate_reports_a_parse_error() {
    assert!(
        certificate_expiry_date(b"invalid DER")
            .unwrap_err()
            .contains("x509")
    );
}

#[tokio::test]
async fn oversized_body_skips_the_hash_and_preserves_health() {
    let site = HttpsSite::start(LIMIT + 1, LIMIT + 1);
    let report = check_domain_report(HOST, site.client(true)).await;
    let result = report.result;
    assert_eq!(result.http_status, Some(200));
    assert_eq!(result.body_size, None);
    assert_eq!(result.body_hash, None);
    assert_eq!(decide_alert(&result), AlertDecision::None);
    assert!(report.certificate_der.is_some());
}

#[tokio::test]
async fn truncated_body_preserves_the_read_error() {
    let site = HttpsSite::start(100, 4);
    let result = check_domain_report(HOST, site.client(true)).await.result;
    assert_eq!(result.http_status, Some(200));
    assert_eq!(result.body_hash, None);
    assert!(
        result
            .error
            .unwrap()
            .contains("failed to read response body")
    );
}

#[tokio::test]
async fn https_without_tls_info_reports_the_client_setting() {
    let site = HttpsSite::start(2, 2);
    let report = check_domain_report(HOST, site.client(false)).await;
    assert_eq!(report.result.http_status, Some(200));
    assert!(report.result.ssl_error.unwrap().contains("tls_info(true)"));
    assert_eq!(report.certificate_der, None);
}

#[tokio::test]
async fn standalone_rejects_the_sites_private_ca_as_a_tls_failure() {
    let site = HttpsSite::start(2, 2);
    let result = check_domain(&site.address.to_string(), Duration::from_secs(5)).await;
    assert!(result.dns_ok);
    assert!(result.ssl_error.unwrap().contains("certificate"));
    assert_eq!(result.http_status, None);
}

#[tokio::test]
async fn resolver_rejection_is_a_dns_failure_without_an_http_retry() {
    struct Reject(Arc<AtomicUsize>);
    impl Resolve for Reject {
        fn resolve(&self, name: Name) -> Resolving {
            assert_eq!(name.as_str(), HOST);
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(io::Error::other("rejected by test resolver").into()) })
        }
    }

    let lookups = Arc::new(AtomicUsize::new(0));
    let client = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Reject(lookups.clone()))
        .build()
        .unwrap();
    let result = check_domain_report(HOST, client).await.result;
    assert!(!result.dns_ok);
    assert!(result.error.unwrap().contains("rejected by test resolver"));
    assert_eq!(result.http_status, None);
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
}
