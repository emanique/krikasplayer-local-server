//! Copyright (C) 2026 KriKas (KriKas Player)
//!
//! Who may manage this server: its settings, the films it keeps, its updates.
//!
//! Two things are looked at. A page of another site, open in the browser of someone in this network,
//! may not do any of it nor read the answers. And what changes something needs an account of this
//! server: the players speak to `/api` with their session when they open, and the device they speak
//! from is then known for some days. The apps need nothing else. A program on this same computer is
//! the server of its own device and needs no account, and neither does a server that has none yet.

use crate::state::AppState;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Playing, add-ons, sign-in: these have their own rules.
    Nothing,
    /// Not from a page of another site.
    OwnPage,
    /// That, and an account of this server.
    Account,
}

pub fn need(method: &Method, path: &str) -> Need {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    if *method == Method::OPTIONS {
        return Need::Nothing;
    }
    let mut parts = path.trim_start_matches('/').split('/');
    let (first, second, third, fourth) =
        (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    match (first, second, third, fourth) {
        ("cache", _, "file", _) | ("cache", _, "subtitle", "") if reads => Need::Nothing,
        ("cache", "list", ..) | ("cache", _, "files", _) | ("cache", _, "central", "") if reads => Need::OwnPage,
        ("cache", ..) | ("removeAll", ..) | (_, "remove", "", _) => Need::Account,
        (_, "downloader", "add" | "pause" | "resume" | "remove", _) => Need::Account,
        ("settings" | "package-update", ..) | ("iptv", "manage", ..) if !reads => Need::Account,
        ("settings" | "package-update" | "update" | "diagnostics" | "dashboard.json" | "system.json" | "list", ..)
        | ("iptv", "manage", ..) => Need::OwnPage,
        _ => Need::Nothing,
    }
}

fn is_near(host: &str) -> bool {
    let name = host.trim_start_matches('[').trim_end_matches(']');
    match name.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        Ok(IpAddr::V6(ip)) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
        Err(_) => name == "localhost" || name == crate::https::DOMAIN || name.ends_with(&format!(".{}", crate::https::DOMAIN)),
    }
}

/// The page that asks is this server's, or of another server in the same network: the web player of
/// one can be used with another.
fn is_own_page(page: &str, host: Option<&str>) -> bool {
    let Ok(page) = url::Url::parse(page) else { return false };
    let Some(name) = page.host_str().filter(|_| matches!(page.scheme(), "http" | "https")) else { return false };
    let host = host.and_then(|h| url::Url::parse(&format!("http://{h}")).ok());
    is_near(name) || host.is_some_and(|h| h.host_str() == Some(name))
}

fn from_own_page(need: Need, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    let of = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    // HTTP/2 names the server in the address.
    let host = uri.authority().map(|a| a.as_str()).or_else(|| of("host"));
    if let Some(origin) = of(header::ORIGIN.as_str()) {
        return is_own_page(origin, host);
    }
    // A picture or a link of another site asks without `Origin`, and some changes are plain GETs.
    if need != Need::Account || *method != Method::GET {
        return true;
    }
    match (of("sec-fetch-site"), of(header::REFERER.as_str())) {
        (Some("same-origin" | "none"), _) => true,
        (_, Some(page)) => is_own_page(page, host),
        (Some(_), None) => false,
        // Only browsers call themselves this. Our apps do not.
        (None, None) => !of(header::USER_AGENT.as_str()).is_some_and(|agent| agent.starts_with("Mozilla/")),
    }
}

pub async fn guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let need = need(request.method(), request.uri().path());
    if need == Need::Nothing {
        return next.run(request).await;
    }
    if !from_own_page(need, request.method(), request.uri(), request.headers()) {
        return (StatusCode::FORBIDDEN, "abra o web player deste servidor para fazer isto").into_response();
    }
    if need == Need::Account {
        let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0.ip().to_canonical());
        if !peer.is_some_and(|ip| ip.is_loopback() || state.accounts.knows(ip)) {
            return (StatusCode::FORBIDDEN, "entre numa conta deste servidor para fazer isto").into_response();
        }
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playing_needs_nothing_and_managing_does() {
        let get = |path: &str| need(&Method::GET, path);
        let hash = "0123456789abcdef0123456789abcdef01234567";
        for path in [
            "/", "/web/index.html", "/heartbeat", "/myplaylist/manifest.json", "/subtitles.vtt", "/api/getUser",
            "/iptv/manifest.json", &format!("/{hash}/0"), &format!("/{hash}/create"), &format!("/cache/{hash}/file/0"),
            &format!("/cache/{hash}/subtitle"), "/hlsv2/probe", "/myplaylist/subtitles/movie/tt1",
        ] {
            assert_eq!(get(path), Need::Nothing, "{path}");
        }
        for path in ["/settings", "/cache/list", &format!("/cache/{hash}/files"), &format!("/cache/{hash}/central"), "/update/status", "/diagnostics/logs"] {
            assert_eq!(get(path), Need::OwnPage, "{path}");
        }
        for path in [
            "/removeAll", &format!("/{hash}/remove"), &format!("/cache/{hash}/delete"), &format!("/cache/{hash}/pin"),
            &format!("/cache/{hash}/subtitle/delete"), &format!("/cache/{hash}/central/generate"),
        ] {
            assert_eq!(get(path), Need::Account, "{path}");
        }
        assert_eq!(need(&Method::POST, "/settings"), Need::Account);
        assert_eq!(need(&Method::POST, "/cache/upload"), Need::Account);
        assert_eq!(need(&Method::POST, "/package-update"), Need::Account);
        assert_eq!(need(&Method::POST, "/iptv/manage/source"), Need::Account);
    }

    fn from(need: Need, method: Method, headers: &[(&'static str, &str)]) -> bool {
        let mut map = HeaderMap::new();
        map.insert(header::HOST, "192.168.1.20:11470".parse().unwrap());
        for (name, value) in headers {
            map.insert(*name, value.parse().unwrap());
        }
        from_own_page(need, &method, &"/removeAll".parse().unwrap(), &map)
    }

    #[test]
    fn another_site_is_refused() {
        for origin in ["https://example.com", "null", "https://krikasplayer.rock.example.com", "http://192.168.1.20.example.com"] {
            assert!(!from(Need::OwnPage, Method::GET, &[("origin", origin)]), "{origin}");
        }
        let browser = ("user-agent", "Mozilla/5.0");
        assert!(!from(Need::Account, Method::GET, &[browser]));
        assert!(!from(Need::Account, Method::GET, &[browser, ("referer", "https://example.com/")]));
        assert!(!from(Need::Account, Method::GET, &[browser, ("sec-fetch-site", "cross-site")]));
    }

    #[test]
    fn the_web_player_and_the_apps_are_accepted() {
        for origin in ["http://192.168.1.20:11470", "https://192.168.1.20:12470", "http://192.168.1.99:11470", "https://krikasplayer.rock:12470"] {
            assert!(from(Need::Account, Method::POST, &[("origin", origin)]), "{origin}");
        }
        assert!(from(Need::Account, Method::GET, &[("user-agent", "Mozilla/5.0"), ("referer", "http://192.168.1.20:11470/web/")]));
        assert!(from(Need::Account, Method::GET, &[("user-agent", "KriKas-Player/1")]));
        assert!(from(Need::Account, Method::GET, &[]));
    }
}
