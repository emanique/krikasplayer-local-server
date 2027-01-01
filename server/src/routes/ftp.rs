use crate::outbound::{self, ThisComputer};
use crate::routes::compat;
use crate::state::AppState;
use axum::{
    Router,
    body::Body,
    extract::{Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::StreamExt;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct FtpQuery {
    pub lz: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtpStreamBody {
    pub ftp_url: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/create", get(ftp_unsupported).post(ftp_unsupported))
        .route("/create/{key}", get(ftp_unsupported).post(ftp_unsupported))
        .route("/stream", get(ftp_unsupported))
        .route("/stream/{key}/{*file}", get(ftp_unsupported))
        .route("/{filename}", get(stream_ftp))
}

async fn ftp_unsupported() -> Response {
    compat::unsupported("FTP create/session compatibility routes")
}

async fn stream_ftp(Path(filename): Path<String>, Query(params): Query<FtpQuery>) -> Response {
    let lz_data = match params.lz {
        Some(lz) => lz,
        None => return (StatusCode::BAD_REQUEST, "Missing lz parameter").into_response(),
    };

    // Decompress lz-string (returns Vec<u16>)
    let utf16_data = match lz_str::decompress_from_encoded_uri_component(&lz_data) {
        Some(s) => s,
        None => return (StatusCode::BAD_REQUEST, "Failed to decompress lz data").into_response(),
    };
    let json_str = match String::from_utf16(&utf16_data) {
        Ok(s) => s,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid UTF-16 in lz data").into_response(),
    };

    let body: FtpStreamBody = match serde_json::from_str(&json_str) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("Failed to parse FTP body: {}", e),
            )
                .into_response();
        }
    };

    let Ok(url) = url::Url::parse(&body.ftp_url) else {
        return (StatusCode::BAD_REQUEST, "Invalid FTP address").into_response();
    };
    match url.scheme() {
        "http" | "https" => stream_http(url, &filename).await,
        "ftp" | "ftps" => stream_via_curl(url, &filename).await,
        _ => (StatusCode::BAD_REQUEST, "Only ftp, ftps, http and https addresses are allowed").into_response(),
    }
}

async fn stream_http(url: url::Url, filename: &str) -> Response {
    let headers = axum::http::HeaderMap::new();
    let response = match outbound::send(reqwest::Method::GET, url, headers, None, ThisComputer::Refused).await {
        Ok(r) => r,
        Err(e) => return (e.status(), format!("Failed to fetch URL: {e}")).into_response(),
    };

    if !response.status().is_success() {
        return (
            StatusCode::BAD_GATEWAY,
            format!("Upstream returned {}", response.status()),
        )
            .into_response();
    }

    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            mime_guess::from_path(filename)
                .first_or_octet_stream()
                .to_string()
        });

    let stream = response
        .bytes_stream()
        .map(|result| result.map_err(std::io::Error::other));

    Response::builder()
        .header(axum::http::header::CONTENT_TYPE, outbound::safe_type(&content_type))
        .header(outbound::HARMLESS[0].0, outbound::HARMLESS[0].1)
        .header(outbound::HARMLESS[1].0, outbound::HARMLESS[1].1)
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            compat::content_disposition_inline(filename),
        )
        .header("transferMode.dlna.org", compat::DLNA_TRANSFER_MODE)
        .header("contentFeatures.dlna.org", compat::DLNA_CONTENT_FEATURES)
        .body(Body::from_stream(stream))
        .unwrap()
}

/// curl also reads files and speaks many protocols: here it may only speak FTP, with the address that
/// was looked at, and the link is never taken for an option.
fn curl_arguments(url: &url::Url, addresses: &[std::net::SocketAddr]) -> Vec<String> {
    let mut arguments: Vec<String> =
        ["-q", "-s", "--globoff", "--proto", "=ftp,ftps", "--ftp-skip-pasv-ip"].map(String::from).to_vec();
    if let (Some(name), Some(first)) = (url.domain(), addresses.first()) {
        let all: Vec<String> =
            addresses.iter().map(|a| if a.is_ipv6() { format!("[{}]", a.ip()) } else { a.ip().to_string() }).collect();
        arguments.extend(["--resolve".to_owned(), format!("{name}:{}:{}", first.port(), all.join(","))]);
    }
    arguments.extend(["--".to_owned(), url.to_string()]);
    arguments
}

async fn stream_via_curl(url: url::Url, filename: &str) -> Response {
    use tokio_util::io::ReaderStream;

    let addresses = match outbound::look_up(&url, &reqwest::Method::GET, ThisComputer::Refused).await {
        Ok(addresses) => addresses,
        Err(e) => return (e.status(), e.to_string()).into_response(),
    };

    // curl is typically available on Linux/macOS, less so on Windows
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(curl_arguments(&url, &addresses))
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            // On Windows, curl might not be available
            let msg = if cfg!(windows) {
                format!("FTP streaming requires curl to be installed: {}", e)
            } else {
                format!("Failed to spawn curl: {}", e)
            };
            return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response();
        }
    };

    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => return (StatusCode::INTERNAL_SERVER_ERROR, "No stdout").into_response(),
    };

    let stream = ReaderStream::new(stdout);

    let content_type = mime_guess::from_path(filename)
        .first_or_octet_stream()
        .to_string();

    Response::builder()
        .header(axum::http::header::CONTENT_TYPE, outbound::safe_type(&content_type))
        .header(outbound::HARMLESS[0].0, outbound::HARMLESS[0].1)
        .header(outbound::HARMLESS[1].0, outbound::HARMLESS[1].1)
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            compat::content_disposition_inline(filename),
        )
        .header("transferMode.dlna.org", compat::DLNA_TRANSFER_MODE)
        .header("contentFeatures.dlna.org", compat::DLNA_CONTENT_FEATURES)
        .body(Body::from_stream(stream))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn ask(address: &str) -> StatusCode {
        let body = serde_json::json!({ "ftpUrl": address }).to_string();
        let params = Query(FtpQuery { lz: Some(lz_str::compress_to_encoded_uri_component(&body)) });
        stream_ftp(Path("film.mkv".to_owned()), params).await.status()
    }

    #[tokio::test]
    async fn only_ftp_and_web_addresses_are_read() {
        for address in ["file:///etc/passwd", "--version", "-K/etc/passwd", "scp://192.0.2.1/x", "gopher://192.0.2.1/x"] {
            assert_eq!(ask(address).await, StatusCode::BAD_REQUEST, "{address}");
        }
        for address in ["ftp://127.0.0.1/x", "http://127.0.0.1:11470/settings", "ftp://localhost/x"] {
            assert_eq!(ask(address).await, StatusCode::FORBIDDEN, "{address}");
        }
    }

    #[test]
    fn curl_gets_the_address_that_was_looked_at() {
        let url = url::Url::parse("ftp://films.example/a%20film.mkv").unwrap();
        let arguments = curl_arguments(&url, &["192.0.2.1:21".parse().unwrap()]).join(" ");
        assert!(arguments.contains("--proto =ftp,ftps") && arguments.contains("--resolve films.example:21:192.0.2.1"));
        assert!(arguments.ends_with("-- ftp://films.example/a%20film.mkv"));
    }
}
