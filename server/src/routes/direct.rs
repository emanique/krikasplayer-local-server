//! Copyright (C) 2026 KriKas (KriKas Player)
//!
//! Films that an add-on gives as a plain link instead of a torrent. The browser only plays what this
//! server converts, so a link gets an id with the shape of an info hash and from there on goes
//! through the same playlists and segments as a torrent.

use enginefs::hls::{HlsEngine, ProbeResult};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;
use tokio::sync::OnceCell;

/// Links remembered at the same time; the one used longest ago makes room for a new one.
const MAX_LINKS: usize = 64;

pub struct DirectLink {
    pub url: String,
    probe: OnceCell<ProbeResult>,
}

impl DirectLink {
    pub async fn probe(&self) -> anyhow::Result<ProbeResult> {
        self.probe
            .get_or_try_init(|| async {
                let probe = HlsEngine::probe_video(&self.url).await?;
                anyhow::ensure!(probe.is_hls_ready(), "the link did not answer with a video");
                Ok(probe)
            })
            .await
            .cloned()
    }
}

static LINKS: LazyLock<Mutex<HashMap<String, (Instant, Arc<DirectLink>)>>> =
    LazyLock::new(Default::default);

/// Torrents are asked for as /{info hash}/{file} or /stream/{info hash}/{file} of this server. A link
/// of a debrid service can have an info hash further along its path and is still a plain link.
fn is_direct(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && !url
                .path_segments()
                .is_some_and(|mut parts| parts.by_ref().take(2).any(super::compat::is_info_hash))
    })
}

/// Id of the link, or None when it is a torrent of this server.
pub fn remember(url: &str) -> Option<(String, Arc<DirectLink>)> {
    if !is_direct(url) {
        return None;
    }

    let id: String = Sha1::digest(url.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
    let mut links = LINKS.lock().unwrap();
    if !links.contains_key(&id) && links.len() >= MAX_LINKS {
        let oldest = links.iter().min_by_key(|(_, (used, _))| *used).map(|(id, _)| id.clone());
        oldest.and_then(|id| links.remove(&id));
    }

    let entry = links.entry(id.clone()).or_insert_with(|| {
        let link = DirectLink { url: url.to_string(), probe: OnceCell::new() };
        (Instant::now(), Arc::new(link))
    });
    entry.0 = Instant::now();
    Some((id, entry.1.clone()))
}

pub fn find(id: &str) -> Option<Arc<DirectLink>> {
    let mut links = LINKS.lock().unwrap();
    let entry = links.get_mut(&id.to_ascii_lowercase())?;
    entry.0 = Instant::now();
    Some(entry.1.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn torrents_of_this_server_are_not_direct_links() {
        assert!(!is_direct(&format!("http://127.0.0.1:11470/{HASH}/0")));
        assert!(!is_direct(&format!("https://10.0.0.2:12470/stream/{HASH}/3?enginefs-intent=hls")));
        assert!(!is_direct("file:///etc/passwd"));
        assert!(remember(&format!("http://127.0.0.1:11470/{HASH}/0")).is_none());
    }

    #[test]
    fn plain_links_get_an_id_that_finds_them() {
        assert!(is_direct(&format!("https://debrid.example/resolve/key/{HASH}/null/0/film.mkv")));

        let url = "http://films.example/film.mkv?token=1";
        let (id, _) = remember(url).unwrap();
        assert!(super::super::compat::is_info_hash(&id));
        assert_eq!(find(&id).unwrap().url, url);
        assert_eq!(remember(url).unwrap().0, id);
        assert!(find(HASH).is_none());
    }
}
