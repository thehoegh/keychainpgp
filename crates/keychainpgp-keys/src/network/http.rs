//! Shared HTTP client for keyserver and WKD requests.
//!
//! A configured proxy stays on the client. Redirects may drop from HTTPS to
//! HTTP only when the original URL was already HTTP. Response bodies are capped
//! so a keyserver cannot stream an unbounded payload into the process.

use std::time::Duration;

use reqwest::Url;
use reqwest::redirect::Policy;

/// Largest key or index body that is kept.
pub(crate) const KEY_BODY_LIMIT: usize = 1024 * 1024;

/// How much of an error response is logged. The UI sees the status and URL only.
const ERROR_TEXT_LIMIT: usize = 4 * 1024;

const MAX_REDIRECTS: usize = 10;

/// Build the client used for keyserver, WKD, and the proxy connection test.
pub fn build_http_client(
    timeout_secs: u64,
    proxy_url: Option<&str>,
) -> Result<reqwest::Client, String> {
    client_builder(timeout_secs, proxy_url)?
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))
}

fn client_builder(
    timeout_secs: u64,
    proxy_url: Option<&str>,
) -> Result<reqwest::ClientBuilder, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(redirect_policy());

    if let Some(proxy) = proxy_url {
        let proxy = reqwest::Proxy::all(proxy).map_err(|e| format!("Invalid proxy URL: {e}"))?;
        builder = builder.proxy(proxy);
    }

    Ok(builder)
}

pub(crate) fn redirect_policy() -> Policy {
    Policy::custom(
        |attempt| match check_redirect(attempt.previous(), attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        },
    )
}

/// Allow a scheme downgrade only when the request started as `http`.
pub(crate) fn check_redirect(previous: &[Url], next: &Url) -> Result<(), String> {
    if previous.len() >= MAX_REDIRECTS {
        return Err("too many redirects".into());
    }
    let original = previous
        .first()
        .map(|url| url.scheme())
        .unwrap_or(next.scheme());
    if original == "https" && next.scheme() != "https" {
        return Err(format!(
            "refusing to follow a redirect from https to {}",
            next.scheme()
        ));
    }
    Ok(())
}

/// Read a response body, rejecting anything larger than `limit`.
pub(crate) async fn read_limited(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let (body, truncated) = read_prefix(response, limit).await?;
    if truncated {
        return Err(format!("response body exceeds {limit} bytes"));
    }
    Ok(body)
}

/// Status and URL for a failed response. The body is logged, not returned.
pub(crate) async fn error_status(response: reqwest::Response) -> String {
    let status = response.status();
    let url = response.url().to_string();
    match read_prefix(response, ERROR_TEXT_LIMIT).await {
        Ok((body, _)) => {
            tracing::debug!(
                %status,
                %url,
                body = %String::from_utf8_lossy(&body),
                "HTTP error body"
            );
        }
        Err(error) => {
            tracing::debug!(%status, %url, %error, "failed to read HTTP error body");
        }
    }
    format!("request failed with status {status} for {url}")
}

async fn read_prefix(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read response body: {e}"))?
    {
        if body.len() + chunk.len() > limit {
            let room = limit.saturating_sub(body.len());
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}

/// `application/x-www-form-urlencoded` body built with the URL query encoder.
pub(crate) fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut url = Url::parse("http://form.invalid/").expect("static form url");
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in pairs {
            query.append_pair(key, value);
        }
    }
    url.query().unwrap_or("").to_owned()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn https_redirect_to_http_is_refused() {
        let previous = vec![Url::parse("https://keys.example/pks/lookup").unwrap()];
        let next = Url::parse("http://keys.example/pks/lookup").unwrap();
        let err = check_redirect(&previous, &next).unwrap_err();
        assert!(err.contains("https"), "{err}");
    }

    #[test]
    fn http_redirect_to_http_is_allowed() {
        let previous = vec![Url::parse("http://keys.example/a").unwrap()];
        let next = Url::parse("http://keys.example/b").unwrap();
        assert!(check_redirect(&previous, &next).is_ok());
    }

    fn serve_http(
        status_and_headers: String,
        body: Vec<u8>,
        on_hit: Option<Arc<AtomicBool>>,
    ) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            if let Some(flag) = on_hit {
                flag.store(true, Ordering::SeqCst);
            }
            let _ = sock.write_all(status_and_headers.as_bytes());
            let _ = sock.write_all(&body);
        });
        port
    }

    #[tokio::test]
    async fn proxy_setting_is_kept() {
        let port = serve_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n".into(),
            b"ok".to_vec(),
            None,
        );
        let client = build_http_client(2, Some("socks5h://127.0.0.1:1")).unwrap();
        let result = client.get(format!("http://127.0.0.1:{port}/")).send().await;
        assert!(
            result.is_err(),
            "a client with a proxy contacted the origin directly: {result:?}"
        );
    }

    #[tokio::test]
    async fn http_keyserver_redirect_is_followed() {
        let body = b"arrived".to_vec();
        let dest = serve_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n".into(),
            body,
            None,
        );
        let origin = serve_http(
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{dest}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            Vec::new(),
            None,
        );
        let client = build_http_client(5, None).unwrap();
        let response = client
            .get(format!("http://127.0.0.1:{origin}/"))
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        let bytes = read_limited(response, KEY_BODY_LIMIT).await.unwrap();
        assert_eq!(bytes, b"arrived");
    }

    #[tokio::test]
    async fn response_over_the_limit_is_rejected() {
        let port = serve_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n".into(),
            b"01234567".to_vec(),
            None,
        );
        let client = build_http_client(5, None).unwrap();
        let response = client
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap();
        let err = read_limited(response, 4).await.unwrap_err();
        assert!(err.contains("exceeds 4"), "{err}");
    }

    #[tokio::test]
    async fn https_redirect_to_http_is_not_followed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let hit = Arc::new(AtomicBool::new(false));
        let http_port = serve_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n".into(),
            b"downgraded".to_vec(),
            Some(hit.clone()),
        );

        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        let cert = params.self_signed(&key).unwrap();
        let cert_pem = cert.pem();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
        );
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_port = listener.local_addr().unwrap().port();
        let location = format!("http://127.0.0.1:{http_port}/");
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut buf = [0u8; 2048];
            let _ = tls.read(&mut buf);
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tls.write_all(response.as_bytes());
        });

        let root = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
        let client = client_builder(5, None)
            .unwrap()
            .add_root_certificate(root)
            .build()
            .unwrap();
        let err = client
            .get(format!("https://127.0.0.1:{tls_port}/"))
            .send()
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("https"),
            "redirect error was: {err}"
        );
        assert!(
            !hit.load(Ordering::SeqCst),
            "the https client followed a redirect to http"
        );
    }
}
