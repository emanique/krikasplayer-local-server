use crate::outbound::{self, ThisComputer};
use crate::state::AppState;
use axum::{
    Router,
    extract::{Path, Query},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::any,
};
use reqwest::Method;
use std::collections::HashMap;
use url::Url;

pub fn router() -> Router<AppState> {
    Router::new()
        // The original JS uses /proxy/:opts/:pathname*
        // We can use a wildcard capturing the whole path.
        .route("/{*rest}", any(proxy_handler))
}

pub async fn proxy_handler(
    Path(rest): Path<String>,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    // Porting the logic from express_805.js
    // Format 1: ?d=URL (standard)
    // Format 2: /<query_params>/<path> (Core) where query_params contains d=ORIGIN&h=HEADER&r=RESPONSE_HEADER

    let mut target_url = String::new();
    let mut custom_headers = HashMap::new();
    let mut custom_response_headers = HashMap::new();
    let mut is_path_format = false;

    // Check for standard query param '?d='
    if let Some(d) = params.get("d") {
        target_url = d.clone();
        // Fallback: If rest is not empty and d is just origin, we might need to append rest?
        // But usually ?d=FULL_URL
    } else {
        is_path_format = true;
        // Handle path-based format: /proxy/d=...&h=.../path/to/file
        // Split rest by first slash to get query_segment and path
        let (query_seg, path_seg) = match rest.split_once('/') {
            Some((q, p)) => (q, p),
            None => (rest.as_str(), ""),
        };

        // Parse the query segment
        for (key, val) in url::form_urlencoded::parse(query_seg.as_bytes()) {
            match key.as_ref() {
                "d" => target_url = val.into_owned(),
                "h" => {
                    // Header format "Name:Value"
                    if let Some((name, value)) = val.split_once(':') {
                        custom_headers.insert(name.trim().to_string(), value.trim().to_string());
                    }
                }
                "r" => {
                    // Response header format "Name:Value"
                    if let Some((name, value)) = val.split_once(':') {
                        custom_response_headers
                            .insert(name.trim().to_string(), value.trim().to_string());
                    }
                }
                _ => {}
            }
        }

        // If we found 'd', construct the full URL
        if !target_url.is_empty() {
            // target_url is the origin (e.g. http://example.com)
            // path_seg is the relative path (e.g. video.mp4)
            // Join them carefully
            if !path_seg.is_empty() {
                if !target_url.ends_with('/') {
                    target_url.push('/');
                }
                target_url.push_str(path_seg);
            }
        } else {
            // Fallback: assume whole rest is the URL (legacy/simple proxy)
            target_url = rest.clone();
        }
    }

    let mut url = match Url::parse(&target_url) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid target URL").into_response(),
    };

    if is_path_format && let Some(q) = raw_query {
        url.set_query(Some(&q));
    }

    let mut asked = HeaderMap::new();

    // Forward standard headers
    let allowed_req_headers = [
        "accept",
        "accept-encoding",
        "accept-language",
        "connection",
        "transfer-encoding",
        "range",
        "if-range",
        "user-agent",
    ];

    for name in allowed_req_headers {
        if let Some(value) = headers.get(name) {
            asked.insert(name, value.clone());
        }
    }

    // Apply custom headers from query params (Core format)
    for (name, value) in custom_headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
            asked.insert(name, value);
        }
    }

    let response = match outbound::send(method, url, asked, None, ThisComputer::Refused).await {
        Ok(resp) => resp,
        Err(e) => return (e.status(), format!("Proxy error: {e}")).into_response(),
    };
    // Where the redirections ended: the parts of a playlist are relative to it.
    let url = response.url().clone();

    let status = response.status();
    let mut answer = HeaderMap::new();

    let allowed_res_headers = [
        "accept-ranges",
        "content-type",
        "content-length",
        "content-range",
        "connection",
        "transfer-encoding",
        "last-modified",
        "etag",
        "server",
        "date",
    ];

    let res_headers = response.headers().clone();
    for name in allowed_res_headers {
        if let Some(value) = res_headers.get(name) {
            answer.insert(name, value.clone());
        }
    }

    // Apply custom response headers (Core format)
    for (name, value) in custom_response_headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value))
            && (allowed_res_headers.contains(&name.as_str())
                || [header::CONTENT_DISPOSITION, header::CACHE_CONTROL].contains(&name))
        {
            answer.insert(name, value);
        }
    }

    // CORS headers
    answer.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    answer.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    answer.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("*"));

    // A page that came through here would be part of the web player, session included.
    let kind = answer.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    if let Ok(kind) = HeaderValue::try_from(outbound::safe_type(&kind)) {
        answer.insert(header::CONTENT_TYPE, kind);
    }
    for (name, value) in outbound::HARMLESS {
        answer.insert(name, HeaderValue::from_static(value));
    }

    let content_type = res_headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let is_playlist = url.path().ends_with(".m3u8")
        || url.path().ends_with(".m3u")
        || content_type.contains("mpegurl");

    if is_playlist {
        // We need to rewrite the playlist.
        // For now, let's just stream it without rewriting as a first step,
        // then add rewriting if segments fail.
        let body = response.text().await.unwrap_or_default();
        let rewritten = rewrite_playlist(&body, &url);
        // The list is not as long as it was before.
        for length in [header::CONTENT_LENGTH, header::CONTENT_RANGE, header::TRANSFER_ENCODING] {
            answer.remove(length);
        }
        answer.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/vnd.apple.mpegurl"));
        return (status, answer, rewritten.into_bytes()).into_response();
    }

    let stream = response.bytes_stream();
    (status, answer, axum::body::Body::from_stream(stream)).into_response()
}

fn rewrite_playlist(body: &str, base_url: &Url) -> String {
    let mut rewritten = String::new();
    for line in body.lines() {
        if line.is_empty() {
            rewritten.push('\n');
            continue;
        }
        if line.starts_with("#") {
            // Handle URI="url" in tags like #EXT-X-MEDIA
            if let Some(start) = line.find("URI=\"") {
                let rest = &line[start + 5..];
                if let Some(end) = rest.find("\"") {
                    let uri = &rest[..end];
                    let absolute_uri = if uri.contains("://") {
                        uri.to_string()
                    } else {
                        base_url
                            .join(uri)
                            .map(|u: Url| u.to_string())
                            .unwrap_or_else(|_| uri.to_string())
                    };
                    let proxy_uri = format!("/proxy/?d={}", urlencoding::encode(&absolute_uri));
                    rewritten.push_str(&line[..start + 5]);
                    rewritten.push_str(&proxy_uri);
                    rewritten.push_str(&rest[end..]);
                    rewritten.push('\n');
                    continue;
                }
            }
            rewritten.push_str(line);
            rewritten.push('\n');
        } else {
            // It's a URL
            let absolute_uri = if line.contains("://") {
                line.to_string()
            } else {
                base_url
                    .join(line)
                    .map(|u: Url| u.to_string())
                    .unwrap_or_else(|_| line.to_string())
            };
            let proxy_uri = format!("/proxy/?d={}", urlencoding::encode(&absolute_uri));
            rewritten.push_str(&proxy_uri);
            rewritten.push('\n');
        }
    }
    rewritten
}
