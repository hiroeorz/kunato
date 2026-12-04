use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ResolvesServerCert;

use crate::error::Error;

pub fn load_server_config(cert_file: &Path, key_file: &Path) -> Result<Arc<ServerConfig>, Error> {
    warn_private_key_permissions(key_file);
    let (certificates, private_key) = load_material(cert_file, key_file)?;
    build_server_config(
        certificates,
        private_key,
        &[b"h2".as_slice(), b"http/1.1".as_slice()],
    )
}

/// Load a console TLS configuration.
///
/// The certificate chain comes from `cert_file`. Without `key_file`, the
/// private key is read from the same file, which matches the combined
/// key-and-chain bundle the ACME cache stores as `cert.pem`. The console
/// serves HTTP/1.1 only, so that is the only advertised ALPN protocol.
pub fn load_console_server_config(
    cert_file: &Path,
    key_file: Option<&Path>,
) -> Result<Arc<ServerConfig>, Error> {
    let (certificates, private_key) = match key_file {
        Some(key_file) => {
            warn_private_key_permissions(key_file);
            load_material(cert_file, key_file)?
        }
        None => {
            warn_private_key_permissions(cert_file);
            let certificates = load_certificates(cert_file)?;
            let private_key = PrivateKeyDer::from_pem_file(cert_file).map_err(|err| {
                Error::Tls(format!(
                    "failed to read private key from `{}`: {err}",
                    cert_file.display()
                ))
            })?;
            (certificates, private_key)
        }
    };
    build_server_config(certificates, private_key, &[b"http/1.1".as_slice()])
}

pub(crate) fn certificate_expiry(cert_file: &Path) -> Option<u64> {
    let certificates = load_certificates(cert_file).ok()?;
    crate::acme::certificate_expiry(certificates.first()?.as_ref())
}

pub fn load_quic_server_config(
    cert_file: &Path,
    key_file: &Path,
) -> Result<Arc<ServerConfig>, Error> {
    let (certificates, private_key) = load_material(cert_file, key_file)?;
    build_server_config(certificates, private_key, &[b"h3".as_slice()])
}

fn load_material(
    cert_file: &Path,
    key_file: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Error> {
    let certificates = load_certificates(cert_file)?;
    let private_key = PrivateKeyDer::from_pem_file(key_file).map_err(|err| {
        Error::Tls(format!(
            "failed to read private key from `{}`: {err}",
            key_file.display()
        ))
    })?;
    Ok((certificates, private_key))
}

/// Warn when the TLS private key is accessible to users outside its owner and
/// group. The installer copies the key with `0640 root:kunato`; a manual copy
/// often leaves it world-readable.
#[cfg(unix)]
fn warn_private_key_permissions(key_file: &Path) {
    use std::os::unix::fs::PermissionsExt;
    use tracing::warn;

    let Ok(metadata) = std::fs::metadata(key_file) else {
        return;
    };
    let mode = metadata.permissions().mode() & 0o777;
    if private_key_is_world_accessible(mode) {
        warn!(
            path = %key_file.display(),
            mode = %format!("{mode:04o}"),
            "TLS private key has permissions for users outside its owner and group; \
             install it with mode 0640 and the service user's group"
        );
    }
}

#[cfg(unix)]
fn private_key_is_world_accessible(mode: u32) -> bool {
    mode & 0o007 != 0
}

#[cfg(not(unix))]
fn warn_private_key_permissions(_key_file: &Path) {}

fn build_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| Error::Tls(format!("failed to initialize TLS: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .map_err(|err| Error::Tls(format!("invalid certificate or private key: {err}")))?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();

    Ok(Arc::new(config))
}

/// Build a server config whose certificate comes from a resolver. Used for
/// ACME-managed certificates that rotate at runtime.
pub(crate) fn server_config_with_resolver(
    resolver: Arc<dyn ResolvesServerCert>,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| Error::Tls(format!("failed to initialize TLS: {err}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();

    Ok(Arc::new(config))
}

fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let iterator = CertificateDer::pem_file_iter(path).map_err(|err| {
        Error::Tls(format!(
            "failed to open certificate file `{}`: {err}",
            path.display()
        ))
    })?;

    let mut certificates = Vec::new();
    for certificate in iterator {
        certificates.push(certificate.map_err(|err| {
            Error::Tls(format!(
                "failed to read certificates from `{}`: {err}",
                path.display()
            ))
        })?);
    }

    if certificates.is_empty() {
        return Err(Error::Tls(format!(
            "no certificates found in `{}`",
            path.display()
        )));
    }

    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_files() {
        let error = load_server_config(
            Path::new("/nonexistent/kunato-cert.pem"),
            Path::new("/nonexistent/kunato-key.pem"),
        )
        .expect_err("must fail");
        assert!(matches!(error, Error::Tls(_)));
    }

    #[test]
    fn rejects_invalid_pem_contents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_file = dir.path().join("cert.pem");
        let key_file = dir.path().join("key.pem");
        std::fs::write(&cert_file, "not a certificate").expect("write cert");
        std::fs::write(&key_file, "not a key").expect("write key");

        let error = load_server_config(&cert_file, &key_file).expect_err("must fail");
        assert!(matches!(error, Error::Tls(_)));
    }

    #[test]
    fn quic_config_only_offers_h3_alpn() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_file = dir.path().join("cert.pem");
        let key_file = dir.path().join("key.pem");
        std::fs::write(&cert_file, certified.cert.pem()).expect("write cert");
        std::fs::write(&key_file, certified.signing_key.serialize_pem()).expect("write key");

        let config = load_quic_server_config(&cert_file, &key_file).expect("valid config");
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
    }

    #[cfg(unix)]
    #[test]
    fn flags_world_accessible_private_key_modes() {
        assert!(!private_key_is_world_accessible(0o600));
        assert!(!private_key_is_world_accessible(0o640));
        assert!(private_key_is_world_accessible(0o604));
        assert!(private_key_is_world_accessible(0o644));
    }

    fn write_test_cert(
        dir: &tempfile::TempDir,
    ) -> (
        std::path::PathBuf,
        std::path::PathBuf,
        CertificateDer<'static>,
    ) {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert_file = dir.path().join("cert.pem");
        let key_file = dir.path().join("key.pem");
        std::fs::write(&cert_file, certified.cert.pem()).expect("write cert");
        std::fs::write(&key_file, certified.signing_key.serialize_pem()).expect("write key");
        (cert_file, key_file, certified.cert.der().clone())
    }

    fn run_handshake(
        client: &mut rustls::ClientConnection,
        server: &mut rustls::ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            let mut progressed = false;

            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).expect("client write");
            }
            if !buf.is_empty() {
                progressed = true;
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    let read = server.read_tls(&mut slice).expect("server read");
                    assert!(read > 0, "server read_tls stalled");
                    server.process_new_packets()?;
                }
            }

            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).expect("server write");
            }
            if !buf.is_empty() {
                progressed = true;
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    let read = client.read_tls(&mut slice).expect("client read");
                    assert!(read > 0, "client read_tls stalled");
                    client.process_new_packets()?;
                }
            }

            assert!(progressed, "TLS handshake stalled without progress");
        }
        Ok(())
    }

    fn tls12_only_client_hello() -> Vec<u8> {
        let mut extensions = Vec::new();
        // supported_groups (0x000a): X25519 (0x001d), secp256r1 (0x0017)
        extensions.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
        // signature_algorithms (0x000d): ecdsa_secp256r1_sha256 (0x0403), rsa_pss_rsae_sha256 (0x0804)
        extensions.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x42; 32]); // client random
        body.push(0x00); // empty session_id
        // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f]);
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let body_len = body.len() as u32;
        handshake.extend_from_slice(&body_len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn server_config_negotiates_tls13_and_x25519mlkem768_by_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert_file, key_file, cert_der) = write_test_cert(&dir);
        let server_config = load_server_config(&cert_file, &key_file).expect("server config");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("add root");
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let mut client =
            rustls::ClientConnection::new(client_config, server_name).expect("client conn");
        let mut server = rustls::ServerConnection::new(server_config).expect("server conn");

        run_handshake(&mut client, &mut server).expect("handshake succeeds");
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn server_config_falls_back_to_classical_x25519_for_non_pq_tls13_client() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert_file, key_file, cert_der) = write_test_cert(&dir);
        let server_config = load_server_config(&cert_file, &key_file).expect("server config");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("add root");
        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let mut client =
            rustls::ClientConnection::new(client_config, server_name).expect("client conn");
        let mut server = rustls::ServerConnection::new(server_config).expect("server conn");

        run_handshake(&mut client, &mut server).expect("classical fallback succeeds");
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519)
        );
    }

    #[test]
    fn server_config_rejects_tls12_only_client_hello() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert_file, key_file, _) = write_test_cert(&dir);
        let server_config = load_server_config(&cert_file, &key_file).expect("server config");
        let mut server = rustls::ServerConnection::new(server_config).expect("server conn");

        let client_hello = tls12_only_client_hello();
        let mut slice = client_hello.as_slice();
        server.read_tls(&mut slice).expect("read tls12 record");
        let err = server
            .process_new_packets()
            .expect_err("TLS 1.2 ClientHello must be rejected");
        assert!(
            matches!(
                err,
                rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::SupportedVersionsExtensionRequired
                        | rustls::PeerIncompatible::Tls12NotOfferedOrEnabled
                )
            ),
            "unexpected TLS 1.2 rejection error: {err:?}"
        );

        let mut alert = Vec::new();
        server.write_tls(&mut alert).expect("write alert");
        // TLS alert record (0x15), fatal level (0x02), protocol_version (0x46 = 70)
        assert!(
            alert.len() >= 7 && alert[0] == 0x15 && alert[5] == 0x02 && alert[6] == 70,
            "expected fatal protocol_version alert, got {alert:02x?}"
        );
    }

    #[test]
    fn console_config_negotiates_tls13_and_x25519mlkem768() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert_file, key_file, cert_der) = write_test_cert(&dir);
        let server_config =
            load_console_server_config(&cert_file, Some(&key_file)).expect("console config");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("add root");
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let mut client =
            rustls::ClientConnection::new(client_config, server_name).expect("client conn");
        let mut server = rustls::ServerConnection::new(server_config).expect("server conn");

        run_handshake(&mut client, &mut server).expect("console handshake succeeds");
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn server_config_supports_static_ml_dsa_65_certificate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("ML-DSA-65 keypair");
        let cert = params.self_signed(&key_pair).expect("ML-DSA-65 cert");
        let cert_file = dir.path().join("mldsa-cert.pem");
        let key_file = dir.path().join("mldsa-key.pem");
        std::fs::write(&cert_file, cert.pem()).expect("write cert");
        std::fs::write(&key_file, key_pair.serialize_pem()).expect("write key");

        let expiry = certificate_expiry(&cert_file).expect("ML-DSA certificate expiry parsed");
        assert!(expiry > 0);

        let server_config =
            load_server_config(&cert_file, &key_file).expect("ML-DSA server config");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).expect("add ML-DSA root");
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let mut client =
            rustls::ClientConnection::new(client_config, server_name).expect("client conn");
        let mut server = rustls::ServerConnection::new(server_config).expect("server conn");

        run_handshake(&mut client, &mut server).expect("end-to-end PQ TLS 1.3 handshake");
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn server_config_supports_ecdsa_p384_certificate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 keypair");
        let cert = params.self_signed(&key_pair).expect("P-384 cert");
        let cert_file = dir.path().join("p384-cert.pem");
        let key_file = dir.path().join("p384-key.pem");
        std::fs::write(&cert_file, cert.pem()).expect("write cert");
        std::fs::write(&key_file, key_pair.serialize_pem()).expect("write key");

        let expiry = certificate_expiry(&cert_file).expect("P-384 certificate expiry parsed");
        assert!(expiry > 0);

        let server_config = load_server_config(&cert_file, &key_file).expect("P-384 server config");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).expect("add P-384 root");
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let mut client =
            rustls::ClientConnection::new(client_config, server_name).expect("client conn");
        let mut server = rustls::ServerConnection::new(server_config).expect("server conn");

        run_handshake(&mut client, &mut server).expect("P-384 + X25519MLKEM768 handshake");
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }
}
