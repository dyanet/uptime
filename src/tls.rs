use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};

/// Both standalone probes verify server certificates with the same Mozilla roots.
pub(crate) fn client_config() -> ClientConfig {
    ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .expect("AWS-LC supports the default TLS protocol versions")
        .with_root_certificates(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth()
}
