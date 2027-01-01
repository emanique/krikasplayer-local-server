//! Films larger than the free disk. Only a part of the film is kept: when the player comes to its
//! end, the torrent is opened again at that point and the next part takes the place of the one
//! already seen. The player only notices a longer wait for the next bytes.

use crate::routes::stream::StreamLifecycleGuard;
use crate::state::AppState;
use anyhow::{Context, anyhow};
use axum::body::Bytes;
use enginefs::backend::priorities::PlaybackIntent;
use enginefs::{EngineFS, passing};
use futures_util::{Stream, stream};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const MB: u64 = 1024 * 1024;
/// Left free for the device itself.
const MARGIN: u64 = 512 * MB;
/// Players read the index at the end of the file whatever the point they start from.
const TAIL: u64 = 64 * MB;
/// Outside the part, a player may be only looking for an index. After this much it is watching.
const LOOKING: u64 = 16 * MB;
const SMALLEST_PART: u64 = 192 * MB;

/// One torrent at a time changes of part.
static MOVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

type Engine = Arc<enginefs::engine::Engine<<enginefs::backend::libtorrent::LibtorrentBackend as enginefs::backend::TorrentBackend>::Handle>>;
type File = enginefs::files::FileHandle<<enginefs::backend::libtorrent::LibtorrentBackend as enginefs::backend::TorrentBackend>::Handle>;

/// What a player asked for: bytes `start..end` of a file with `size` bytes.
pub(crate) struct View {
    pub engines: Arc<EngineFS>,
    pub info_hash: String,
    pub file_idx: usize,
    pub size: u64,
    pub start: u64,
    pub end: u64,
    pub trackers: Vec<String>,
}

/// Bytes of a film to keep at a time, or None when all of it fits. `kept` is what the disk already
/// has of it.
fn part_size(size: u64, kept: u64, free: u64) -> Option<u64> {
    let room = free.saturating_add(kept);
    let margin = MARGIN.min(room / 4);
    if size.saturating_add(margin) <= room {
        return None;
    }
    Some(room.saturating_sub(margin + TAIL).max(SMALLEST_PART))
}

fn part_from(start: u64, size: u64, length: u64) -> Range<u64> {
    let start = if start.saturating_add(TAIL) >= size { 0 } else { start };
    start..start.saturating_add(length).min(size)
}

/// Whether the one who reads at `pos`, after `read` bytes, needs another part.
fn needs_another(part: &Range<u64>, pos: u64, read: u64, size: u64) -> bool {
    !part.contains(&pos) && pos.saturating_add(TAIL) < size && (pos == part.end || read >= LOOKING)
}

fn kept(root: &Path, info_hash: &str) -> u64 {
    let own = root.join(info_hash);
    if own.is_dir() { crate::cache_admin::disk_usage(&[own]).0 } else { 0 }
}

/// Called before a film is opened. Ok(None) when it fits on the disk, after deleting what was
/// unused if necessary. Ok(Some(engine)) when it goes by parts; the engine, when it is another one.
pub(crate) async fn prepare(
    state: &AppState,
    info_hash: &str,
    file_idx: usize,
    size: u64,
    start: u64,
    is_new: bool,
    trackers: Vec<String>,
) -> anyhow::Result<Option<Option<Engine>>> {
    let _one = MOVING.lock().await;
    let engines = state.stream_engine();
    match passing::part(info_hash) {
        Some((idx, _)) if !is_new && idx == file_idx => return Ok(Some(None)),
        Some(_) => passing::clear(info_hash),
        None => {}
    }
    let root = engines.download_dir.clone();
    let length = |root: &Path| crate::free_space(root).and_then(|free| part_size(size, kept(root, info_hash), free));
    if length(&root).is_none() {
        return Ok(None);
    }
    for other in crate::cache_admin::unused(state).await {
        if other != info_hash {
            crate::cache_admin::forget(state, &other).await;
            if length(&root).is_none() {
                return Ok(None);
            }
        }
    }
    let Some(length) = length(&root) else { return Ok(None) };
    let empty = kept(&root, info_hash) > length;
    let engine = open(&engines, info_hash, file_idx, part_from(start, size, length), trackers, empty).await?;
    Ok(Some(Some(engine)))
}

/// Opens the torrent again with another part of the film. With `empty`, what the disk has goes first.
async fn open(engines: &Arc<EngineFS>, info_hash: &str, file_idx: usize, part: Range<u64>, trackers: Vec<String>, empty: bool) -> anyhow::Result<Engine> {
    tracing::info!(info_hash, from = part.start / MB, to = part.end / MB, empty, "film larger than the free disk: part, in MB");
    engines.drop_torrent(info_hash).await;
    let own = engines.download_dir.join(info_hash);
    if empty && own.is_dir() {
        // Its files may still be closing.
        for _ in 0..10 {
            if tokio::fs::remove_dir_all(&own).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    passing::set(info_hash, file_idx, part);
    let source = enginefs::backend::TorrentSource::Url(format!("magnet:?xt=urn:btih:{info_hash}"));
    engines.add_torrent(source, Some(trackers)).await
}

/// The bytes of `view`, one part of the film after another.
pub(crate) fn read(
    state: AppState,
    view: View,
    file: File,
    lifecycle: StreamLifecycleGuard,
) -> impl Stream<Item = std::io::Result<Bytes>> {
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let _lifecycle = lifecycle;
        let _state = state;
        let mut file = Some(file);
        let mut pos = view.start;
        while pos < view.end {
            let part = passing::part(&view.info_hash).map(|(_, part)| part);
            if part.is_none_or(|part| needs_another(&part, pos, pos - view.start, view.size)) {
                drop(file.take());
                match next_part(&view, pos).await {
                    Ok(next) => file = Some(next),
                    Err(error) => {
                        tracing::error!(%error, "the next part of the film was not opened");
                        let _ = tx.send(Err(std::io::Error::other(error.to_string()))).await;
                        return;
                    }
                }
            }
            let Some(open) = file.as_mut() else { return };
            let mut bytes = vec![0; (view.end - pos).min(256 * 1024) as usize];
            let read = tokio::select! {
                read = open.read(&mut bytes) => read,
                _ = tx.closed() => return,
            };
            let sent = match read {
                Ok(0) => return,
                Ok(n) => {
                    bytes.truncate(n);
                    pos += n as u64;
                    tx.send(Ok(Bytes::from(bytes))).await
                }
                Err(error) => {
                    let _ = tx.send(Err(error)).await;
                    return;
                }
            };
            if sent.is_err() {
                return;
            }
        }
    });
    stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) })
}

async fn next_part(view: &View, pos: u64) -> anyhow::Result<File> {
    let _one = MOVING.lock().await;
    let root = &view.engines.download_dir;
    let free = crate::free_space(root).context("free space unknown")?;
    let length = part_size(view.size, kept(root, &view.info_hash), free).unwrap_or(view.size);
    let part = part_from(pos, view.size, length);
    let engine = open(&view.engines, &view.info_hash, view.file_idx, part, view.trackers.clone(), true).await?;
    let mut file = engine
        .get_file_with_intent(view.file_idx, pos, 1, PlaybackIntent::DirectSeek)
        .await
        .ok_or_else(|| anyhow!("the film was not opened"))?;
    file.seek(std::io::SeekFrom::Start(pos)).await?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1024 * MB;

    #[test]
    fn a_film_goes_by_parts_only_when_it_does_not_fit() {
        assert_eq!(part_size(2 * GB, 0, 3 * GB), None);
        assert_eq!(part_size(2 * GB, 2 * GB, 600 * MB), None, "already on the disk");
        assert_eq!(part_size(6 * GB, 0, 3 * GB), Some(3 * GB - MARGIN - TAIL));
        assert_eq!(part_size(6 * GB, GB, 2 * GB), Some(3 * GB - MARGIN - TAIL), "its own space counts");
        assert_eq!(part_size(6 * GB, 0, 100 * MB), Some(SMALLEST_PART));
    }

    #[test]
    fn a_part_starts_where_it_is_watched() {
        assert_eq!(part_from(5 * GB, 6 * GB, 2 * GB), 5 * GB..6 * GB);
        assert_eq!(part_from(6 * GB - MB, 6 * GB, 2 * GB), 0..2 * GB, "the index at the end");
    }

    #[test]
    fn the_next_part_comes_at_the_end_of_this_one() {
        let part = GB..2 * GB;
        let another = |pos, read| needs_another(&part, pos, read, 6 * GB);
        assert!(!another(GB + 1, 0));
        assert!(another(2 * GB, 0));
        assert!(!another(0, MB), "the start of the file, for its index");
        assert!(another(LOOKING, LOOKING), "gone back to the start");
        assert!(another(3 * GB, LOOKING));
        assert!(!another(6 * GB - MB, 0), "the index at the end");
    }
}
