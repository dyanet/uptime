use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use reqwest::dns::{Name, Resolve, Resolving};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use uptime::checker::{check_domain, check_domain_report, check_domain_with_client};

const HOST: &str = "monitor.invalid";
const TIMEOUT: Duration = Duration::from_secs(5);

fn local_https_site() -> (SocketAddr, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![HOST.into(), "127.0.0.1".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap().der().clone();
    let server = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || -> io::Result<()> {
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        let connection = rustls::ServerConnection::new(server.into()).unwrap();
        let mut stream = rustls::StreamOwned::new(connection, socket);
        BufReader::new(&mut stream).read_line(&mut String::new())?;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
        stream.conn.send_close_notify();
        stream.flush()
    });
    (address, cert)
}

#[tokio::test]
async fn standalone_reports_untrusted_certificate_as_ssl_error() {
    let (address, _) = local_https_site();
    let result = check_domain(&address.to_string(), TIMEOUT).await;
    assert!(result.dns_ok);
    assert!(
        result
            .ssl_error
            .as_deref()
            .is_some_and(|e| e.contains("certificate")),
        "expected a certificate failure, got SSL {:?}, error {:?}, HTTP {:?}",
        result.ssl_error,
        result.error,
        result.http_status
    );
    assert_eq!(result.error, None);
    assert_eq!(result.http_status, None);
}

#[tokio::test]
async fn supplied_client_controls_dns_and_trust_and_exposes_verified_peer() {
    for tls_info in [false, true] {
        let (address, cert) = local_https_site();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(TIMEOUT)
            .resolve(HOST, address)
            .tls_certs_only([reqwest::Certificate::from_der(&cert).unwrap()])
            .tls_info(tls_info)
            .build()
            .unwrap();
        let report = check_domain_report(HOST, client).await;
        assert!(report.result.dns_ok);
        assert_eq!(report.result.ssl_error, None);
        assert_eq!(report.result.http_status, Some(200));
        assert_eq!(
            report.certificate_der.as_deref(),
            tls_info.then_some(cert.as_ref())
        );
    }
}

#[tokio::test]
async fn resolver_failure_is_reported_without_an_http_retry() {
    struct Reject(Arc<AtomicUsize>);
    impl Resolve for Reject {
        fn resolve(&self, name: Name) -> Resolving {
            assert_eq!(name.as_str(), HOST);
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(io::Error::other("test lookup failed").into()) })
        }
    }

    let lookups = Arc::new(AtomicUsize::new(0));
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(TIMEOUT)
        .dns_resolver(Reject(lookups.clone()))
        .build()
        .unwrap();
    let result = check_domain_with_client(HOST, client).await;
    assert!(!result.dns_ok);
    assert!(result.error.unwrap().contains("test lookup failed"));
    assert_eq!(result.http_status, None);
    assert_eq!(result.ssl_error, None);
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
}
