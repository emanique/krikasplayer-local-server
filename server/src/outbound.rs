//! Copyright (C) 2026 KriKas (KriKas Player)
//!
//! Requests that this server makes to an address somebody else chose: an add-on, a playlist, a link.
//! Whoever asks must not reach, through this server, what only answers to this same computer. So
//! every address is looked up first, and the connection goes to the address that was looked at, in
//! each step of a redirection too.

use reqwest::header::{AUTHORIZATION, COOKIE, HeaderMap, LOCATION};
use reqwest::{Method, Response, StatusCode, redirect::Policy};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use url::Url;

const MAX_STEPS: usize = 10;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// The http port of this server, when it is not the usual one.
static OWN_PORT: AtomicU16 = AtomicU16::new(crate::DEFAULT_HTTP_PORT);

pub fn set_own_port(port: u16) {
    OWN_PORT.store(port, Ordering::Relaxed);
}

/// How a program of this same computer, on an address that nobody outside reaches, is treated.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ThisComputer {
    Refused,
    /// For subtitles of an add-on that runs here; the caller checks that the answer is one.
    Allowed,
}

#[derive(Debug)]
pub enum Refused {
    Address(&'static str),
    Network(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(why) => f.write_str(why),
            Self::Network(why) => f.write_str(why),
        }
    }
}

impl Refused {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Address(_) => StatusCode::FORBIDDEN,
            Self::Network(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Addresses that only mean something inside this computer or on its cable.
fn is_inside(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_loopback() || ip.octets()[0] == 0 || ip.is_link_local() || ip.is_broadcast() || ip.is_multicast()
        }
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unspecified() || ip.is_unicast_link_local() || ip.is_multicast(),
    }
}

/// An address of a home or office network, where programs rarely have a real certificate.
fn is_home(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
    }
}

fn is_own(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || ip.is_unspecified()
        || if_addrs::get_if_addrs().is_ok_and(|all| all.iter().any(|i| i.ip().to_canonical() == ip))
}

fn judge(address: SocketAddr, method: &Method, path: &str, inside: ThisComputer) -> Result<(), Refused> {
    let (ip, port) = (address.ip(), address.port());
    let ours = [OWN_PORT.load(Ordering::Relaxed), crate::DEFAULT_HTTP_PORT, crate::DEFAULT_HTTPS_PORT];
    if ours.contains(&port) && is_own(ip) {
        // Films and subtitles of this server, yes; its settings and its files, no.
        return match crate::guard::need(method, path) {
            crate::guard::Need::Nothing => Ok(()),
            _ => Err(Refused::Address("this address of the server cannot be asked for from here")),
        };
    }
    let allowed = inside == ThisComputer::Allowed && ip.to_canonical().is_loopback();
    if is_inside(ip) && !allowed {
        return Err(Refused::Address("addresses inside the server are not allowed"));
    }
    Ok(())
}

/// The addresses behind a link, when all of them may be asked.
pub async fn look_up(url: &Url, method: &Method, inside: ThisComputer) -> Result<Vec<SocketAddr>, Refused> {
    let port = url.port_or_known_default().or(match url.scheme() {
        "ftps" => Some(990),
        _ => None,
    });
    let port = port.ok_or(Refused::Address("this kind of address is not allowed"))?;
    let found: Vec<SocketAddr> = match url.host() {
        Some(url::Host::Ipv4(ip)) => vec![(ip, port).into()],
        Some(url::Host::Ipv6(ip)) => vec![(ip, port).into()],
        Some(url::Host::Domain(name)) => tokio::net::lookup_host((name, port))
            .await
            .map_err(|e| Refused::Network(format!("{name} was not found: {e}")))?
            .collect(),
        None => return Err(Refused::Address("the address names no server")),
    };
    if found.is_empty() {
        return Err(Refused::Network("the server of this address was not found".to_owned()));
    }
    for address in &found {
        judge(*address, method, url.path(), inside)?;
    }
    Ok(found)
}

/// Asks for a link and follows where it leads. `timeout` covers the whole answer, body included.
pub async fn send(
    mut method: Method,
    mut url: Url,
    mut headers: HeaderMap,
    timeout: Option<Duration>,
    inside: ThisComputer,
) -> Result<Response, Refused> {
    for _ in 0..MAX_STEPS {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Refused::Address("only http and https addresses are allowed"));
        }
        let addresses = look_up(&url, &method, inside).await?;
        let mut client = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .danger_accept_invalid_certs(addresses.iter().all(|a| is_home(a.ip())));
        if let Some(name) = url.domain() {
            client = client.resolve_to_addrs(name, &addresses);
        }
        if let Some(timeout) = timeout {
            client = client.timeout(timeout);
        }
        let client = client.build().map_err(|e| Refused::Network(e.to_string()))?;
        let answer = client
            .request(method.clone(), url.clone())
            .headers(headers.clone())
            .send()
            .await
            .map_err(|e| Refused::Network(e.without_url().to_string()))?;
        let next = matches!(answer.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            .then(|| answer.headers().get(LOCATION).and_then(|to| to.to_str().ok()).and_then(|to| url.join(to).ok()))
            .flatten();
        let Some(next) = next else { return Ok(answer) };
        if answer.status() == StatusCode::SEE_OTHER && method != Method::HEAD {
            method = Method::GET;
        }
        if next.origin() != url.origin() {
            for secret in [AUTHORIZATION, COOKIE] {
                headers.remove(secret);
            }
            headers.remove("host");
        }
        url = next;
    }
    Err(Refused::Network("the address leads to too many others".to_owned()))
}

/// What the browser is told that a file from outside is. A page or a script would run as if it
/// were part of the web player, so anything that is not for playing or reading becomes plain data.
pub fn safe_type(content_type: &str) -> String {
    let kind = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let plays = kind.starts_with("video/")
        || kind.starts_with("audio/")
        || (kind.starts_with("image/") && !kind.contains("svg") && !kind.contains("xml"))
        || matches!(
            kind.as_str(),
            "text/vtt" | "text/plain" | "text/srt" | "application/x-subrip" | "application/json" | "application/ogg"
                | "application/mp4" | "application/vnd.apple.mpegurl" | "application/x-mpegurl" | "application/dash+xml"
        );
    if plays { content_type.to_owned() } else { "application/octet-stream".to_owned() }
}

/// For answers with something from outside: no guessing of the type, and nothing in it runs.
pub const HARMLESS: [(&str, &str); 2] =
    [("x-content-type-options", "nosniff"), ("content-security-policy", "sandbox; default-src 'none'")];

#[cfg(test)]
mod tests {
    use super::*;

    async fn may(url: &str, inside: ThisComputer) -> bool {
        look_up(&Url::parse(url).unwrap(), &Method::GET, inside).await.is_ok()
    }

    #[tokio::test]
    async fn what_only_answers_to_this_computer_is_refused() {
        for url in [
            "http://127.0.0.1:8080/",
            "http://localhost:8080/",
            "http://2130706433:8080/",
            "http://0.0.0.0:8080/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]:8080/",
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:11470/update/check",
            "http://127.0.0.1:11470/settings",
            "ftp://127.0.0.1/file",
        ] {
            assert!(!may(url, ThisComputer::Refused).await, "{url}");
        }
        assert!(may("http://192.0.2.7:8080/film.mkv", ThisComputer::Refused).await);
        assert!(may("http://10.0.0.7:8080/film.mkv", ThisComputer::Refused).await);
    }

    #[tokio::test]
    async fn subtitles_of_this_server_and_of_add_ons_here_are_reached() {
        assert!(may("http://127.0.0.1:11470/central-subtitles/x.vtt", ThisComputer::Refused).await);
        assert!(may("http://127.0.0.1:7000/sub.srt", ThisComputer::Allowed).await);
        assert!(!may("http://127.0.0.1:11470/diagnostics/logs", ThisComputer::Allowed).await);
        assert!(!may("http://127.0.0.1:11470/cache/x/delete", ThisComputer::Allowed).await);
        assert!(!may("http://169.254.169.254/", ThisComputer::Allowed).await);
    }

    #[tokio::test]
    async fn a_redirection_does_not_lead_inside() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let _ = peer.read(&mut [0; 1024]).await;
            let answer = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:11470/settings\r\nContent-Length: 0\r\n\r\n";
            let _ = peer.write_all(answer.as_bytes()).await;
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let answer = send(Method::GET, url, HeaderMap::new(), None, ThisComputer::Allowed).await;
        assert!(matches!(answer, Err(Refused::Address(_))));
    }

    #[test]
    fn pages_and_scripts_become_plain_data() {
        for page in ["text/html; charset=utf-8", "application/xhtml+xml", "image/svg+xml", "text/javascript", "text/xml", ""] {
            assert_eq!(safe_type(page), "application/octet-stream", "{page}");
        }
        for media in ["video/mp4", "application/vnd.apple.mpegurl", "text/vtt; charset=utf-8", "image/png"] {
            assert_eq!(safe_type(media), media);
        }
    }
}
