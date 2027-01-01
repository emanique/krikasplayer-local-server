use crate::routes::compat;
use crate::state::AppState;
use axum::{
    body::Body,
    extract::{Path, RawQuery, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

use axum::http::HeaderMap;
use enginefs::backend::{HotFilePriorityPlan, TorrentHandle, priorities::PlaybackIntent};
use futures_util::Stream;
#[cfg(not(unix))]
use std::path::Path as FsPath;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
#[cfg(not(unix))]
use std::time::Duration;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

static NEXT_STREAM_ID: AtomicU64 = AtomicU64::new(1);

/// Guard that calls on_stream_end when dropped.
pub(crate) struct StreamLifecycleGuard {
    engine: Arc<enginefs::EngineFS>,
    info_hash: String,
    file_idx: usize,
    stream_id: u64,
    notified: bool,
}

impl StreamLifecycleGuard {
    fn new(
        engine: Arc<enginefs::EngineFS>,
        info_hash: String,
        file_idx: usize,
        stream_id: u64,
    ) -> Self {
        crate::diagnostics::logging::direct_stream_started();
        Self {
            engine,
            info_hash,
            file_idx,
            stream_id,
            notified: false,
        }
    }

    fn notify_end(&mut self) {
        if self.notified {
            return;
        }
        self.notified = true;
        crate::diagnostics::logging::direct_stream_ended();

        let engine = self.engine.clone();
        let info_hash = self.info_hash.clone();
        let file_idx = self.file_idx;
        let stream_id = self.stream_id;

        tokio::spawn(async move {
            engine.on_stream_end(&info_hash, file_idx).await;
            tracing::debug!(
                stream_id,
                info_hash = %info_hash,
                file_idx,
                "Stream lifecycle guard notified stream end"
            );
        });
    }
}

impl Drop for StreamLifecycleGuard {
    fn drop(&mut self) {
        self.notify_end();
    }
}

/// Guard that keeps the stream lifecycle alive for the response body.
struct StreamGuard<S> {
    inner: S,
    _lifecycle: StreamLifecycleGuard,
}

impl<S: Stream + Unpin> Stream for StreamGuard<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

/// Counts a request as active while its magnet metadata and automatic file
/// selection are being resolved. A normal `FileHandle` takes over this count
/// once streaming begins.
struct MetadataResolutionGuard {
    active_readers: Arc<AtomicUsize>,
}

impl MetadataResolutionGuard {
    async fn acquire<H: TorrentHandle>(engine: &Arc<enginefs::engine::Engine<H>>) -> Self {
        let active_readers = engine.active_streams.clone();
        active_readers.fetch_add(1, Ordering::SeqCst);
        let guard = Self { active_readers };

        engine.touch();
        if !engine.handle.manages_playback_lifecycle() && engine.idle_paused.load(Ordering::SeqCst)
        {
            if let Err(error) = engine.handle.resume_torrent().await {
                tracing::warn!(
                    info_hash = %engine.info_hash,
                    %error,
                    "Failed to resume torrent while resolving stream metadata"
                );
            } else {
                engine.idle_paused.store(false, Ordering::SeqCst);
                tracing::info!(
                    info_hash = %engine.info_hash,
                    "torrent_resumed_for_metadata_resolution"
                );
            }
        }

        guard
    }
}

impl Drop for MetadataResolutionGuard {
    fn drop(&mut self) {
        let previous = self.active_readers.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(previous > 0, "metadata activity counter underflowed");
    }
}

fn parse_trackers(query_str: Option<&str>) -> Vec<String> {
    compat::normalize_tracker_sources(compat::query_values(query_str, "tr"))
}

/// A player asks how a film is going before it plays it, and that question does not say where the film
/// was found. The trackers of the source come with the first request to play, and without them a film
/// may never find anyone to download from.
async fn learn_trackers<H: TorrentHandle>(engine: &enginefs::engine::Engine<H>, query_str: Option<&str>) {
    let trackers = parse_trackers(query_str);
    if !trackers.is_empty()
        && let Err(error) = engine.handle.add_trackers(trackers).await
    {
        tracing::warn!(info_hash = %engine.info_hash, %error, "trackers of the source not added");
    }
}

#[derive(Default)]
struct PlaybackQuery {
    download: bool,
    hls: bool,
    filters: Vec<String>,
}

impl PlaybackQuery {
    fn parse(query: Option<&str>) -> Self {
        let mut parsed = Self::default();
        let Some(query) = query else {
            return parsed;
        };

        for field in query.split('&') {
            let (key, raw_value) = field.split_once('=').unwrap_or((field, ""));
            match key {
                "download" => parsed.download = query_value_is_true(raw_value),
                "hls" => parsed.hls = query_value_is_true(raw_value),
                "enginefs-intent" if raw_value.eq_ignore_ascii_case("hls") => {
                    parsed.hls = true;
                }
                "f" => {
                    if let Some((_, value)) = url::form_urlencoded::parse(field.as_bytes()).next() {
                        parsed.filters.push(value.into_owned());
                    }
                }
                // Tracker values can be numerous and heavily escaped. They are
                // decoded lazily only if this request must create an engine.
                _ => {}
            }
        }
        parsed
    }
}

fn query_value_is_true(value: &str) -> bool {
    value == "1" || value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("yes")
}

fn playback_intent_for_request(
    is_hls: bool,
    priority: u8,
    start: u64,
    requested_len: u64,
    file_size: u64,
    is_download: bool,
    is_partial: bool,
) -> PlaybackIntent {
    if priority == 255 {
        return PlaybackIntent::InternalProbe;
    }
    if priority == 0 {
        return PlaybackIntent::Background;
    }
    if is_download && (!is_partial || requested_len >= file_size.saturating_sub(start)) {
        return PlaybackIntent::DownloadFull;
    }
    if is_download && is_partial {
        return PlaybackIntent::DownloadRange;
    }
    if enginefs::backend::priorities::is_container_metadata_request(start, requested_len, file_size)
    {
        return PlaybackIntent::ContainerMetadata;
    }

    match (is_hls, start == 0) {
        (true, true) => PlaybackIntent::HlsInitial,
        (true, false) => PlaybackIntent::HlsSeek,
        (false, true) => PlaybackIntent::DirectInitial,
        (false, false) => PlaybackIntent::DirectSeek,
    }
}

fn content_type_for_name(name: &str) -> &'static str {
    if name.ends_with(".mp4") {
        "video/mp4"
    } else if name.ends_with(".mkv") {
        "video/x-matroska"
    } else if name.ends_with(".ts") {
        "video/mp2t"
    } else if name.ends_with(".avi") {
        "video/x-msvideo"
    } else if name.ends_with(".mov") {
        "video/quicktime"
    } else if name.ends_with(".wmv") {
        "video/x-ms-wmv"
    } else if name.ends_with(".webm") {
        "video/webm"
    } else if name.ends_with(".mp3") {
        "audio/mpeg"
    } else if name.ends_with(".m4a") {
        "audio/mp4"
    } else if name.ends_with(".aac") {
        "audio/aac"
    } else if name.ends_with(".flac") {
        "audio/flac"
    } else if name.ends_with(".wav") {
        "audio/wav"
    } else if name.ends_with(".ogg") {
        "audio/ogg"
    } else if name.ends_with(".opus") {
        "audio/opus"
    } else if name.ends_with(".ac3") {
        "audio/ac3"
    } else if name.ends_with(".eac3") || name.ends_with(".ec3") {
        "audio/eac3"
    } else {
        "application/octet-stream"
    }
}

// Refreshing the full disk list is a relatively expensive syscall sweep over
// every mounted volume. A player fires a burst of probe requests at stream
// start, each of which would otherwise re-run it on a tokio worker thread.
// Free space does not change meaningfully between those, so cache the result
// per root with a short TTL.
#[cfg(not(unix))]
type DiskSpaceCache =
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, (Instant, Option<u64>)>>;
#[cfg(not(unix))]
static DISK_SPACE_CACHE: std::sync::OnceLock<DiskSpaceCache> = std::sync::OnceLock::new();
#[cfg(not(unix))]
const DISK_SPACE_CACHE_TTL: Duration = Duration::from_secs(3);

#[cfg(not(unix))]
pub(crate) fn available_space_for_path(path: &FsPath) -> Option<u64> {
    let cache =
        DISK_SPACE_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Ok(map) = cache.lock()
        && let Some((at, value)) = map.get(path)
        && at.elapsed() < DISK_SPACE_CACHE_TTL
    {
        return *value;
    }

    let value = available_space_for_path_uncached(path);
    if let Ok(mut map) = cache.lock() {
        map.insert(path.to_path_buf(), (Instant::now(), value));
    }
    value
}

#[cfg(not(unix))]
fn available_space_for_path_uncached(path: &FsPath) -> Option<u64> {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let mut best_match_len = 0usize;
    let mut best_available = None;

    for disk in disks.list() {
        let mount = disk.mount_point();
        if path.starts_with(mount) {
            let len = mount.as_os_str().len();
            if len >= best_match_len {
                best_match_len = len;
                best_available = Some(disk.available_space());
            }
        }
    }

    best_available
}

pub async fn head_stream_video(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((info_hash, requested_idx)): Path<(String, String)>,
    RawQuery(query_str): RawQuery,
) -> Response {
    let request_start = Instant::now();
    let info_hash = info_hash.to_lowercase();
    let query = PlaybackQuery::parse(query_str.as_deref());
    let is_download = query.download;
    let prefer_disk_stream = state.download_engine_disk_backed;
    let engine_fs = if prefer_disk_stream {
        state.download_engine.clone()
    } else {
        state.engine.clone()
    };

    let engine = if let Some(e) = engine_fs.get_engine(&info_hash).await {
        learn_trackers(&e, query_str.as_deref()).await;
        e
    } else {
        let trackers = parse_trackers(query_str.as_deref());
        let magnet = format!("magnet:?xt=urn:btih:{}", info_hash);
        let source = enginefs::backend::TorrentSource::Url(magnet);
        match engine_fs.add_torrent(source, Some(trackers.clone())).await {
            Ok(e) => e,
            Err(e) => {
                tracing::error!("head_stream_video: Failed to create engine: {}", e);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to create engine: {}", e),
                )
                    .into_response();
            }
        }
    };

    let _metadata_resolution = MetadataResolutionGuard::acquire(&engine).await;
    let files = engine.handle.get_files().await;
    let candidates = files
        .iter()
        .enumerate()
        .map(|(index, file)| compat::FileCandidate {
            index,
            name: file.name.clone(),
            length: file.length,
        })
        .collect::<Vec<_>>();
    let idx = match compat::resolve_file_idx(&requested_idx, &candidates, &query.filters) {
        Ok(idx) => idx,
        Err(err) => {
            tracing::warn!(
                info_hash = %info_hash,
                requested_idx = %requested_idx,
                error = %err,
                "head_stream_video could not resolve file index"
            );
            return (StatusCode::NOT_FOUND, err).into_response();
        }
    };
    let Some(file_info) = files.get(idx) else {
        return (StatusCode::NOT_FOUND, "File not found").into_response();
    };
    let size = file_info.length;
    let name = &file_info.name;

    let range_header = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let (start, end, is_partial) = if let Some(range) = &range_header {
        if let Some((start, end)) = parse_range(range, size) {
            (start, end, true)
        } else {
            return (StatusCode::RANGE_NOT_SATISFIABLE, "Range Not Satisfiable").into_response();
        }
    } else {
        (0, size.saturating_sub(1), false)
    };

    let content_length = end.saturating_sub(start) + 1;
    let mut res_headers = header::HeaderMap::new();
    res_headers.insert(
        header::CONTENT_TYPE,
        content_type_for_name(name).parse().unwrap(),
    );
    res_headers.insert(header::CONTENT_LENGTH, content_length.into());
    res_headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    if is_partial {
        res_headers.insert(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, size).parse().unwrap(),
        );
    }
    if is_download {
        res_headers.insert(
            header::CONTENT_DISPOSITION,
            compat::content_disposition_attachment(name),
        );
    }
    compat::add_dlna_headers(&mut res_headers);

    tracing::debug!(
        "head_stream_video: Responded in {:?} for {} idx={} range {}-{}",
        request_start.elapsed(),
        info_hash,
        idx,
        start,
        end
    );

    if is_partial {
        (StatusCode::PARTIAL_CONTENT, res_headers, Body::empty()).into_response()
    } else {
        (StatusCode::OK, res_headers, Body::empty()).into_response()
    }
}

pub async fn stream_video(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((info_hash, requested_idx)): Path<(String, String)>,
    RawQuery(query_str): RawQuery,
) -> Response {
    let request_start = Instant::now();
    let info_hash = info_hash.to_lowercase();
    let stream_id = NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed);
    let query = PlaybackQuery::parse(query_str.as_deref());
    let is_download = query.download;
    let prefer_disk_stream = state.download_engine_disk_backed;
    let engine_fs = if prefer_disk_stream {
        state.download_engine.clone()
    } else {
        state.engine.clone()
    };
    let download_storage_mode = if prefer_disk_stream {
        "diskBacked"
    } else {
        "memoryOnly"
    };

    tracing::debug!(
        stream_id,
        info_hash = %info_hash,
        file_idx = %requested_idx,
        "stream_video request"
    );

    // Try to get existing engine, or auto-create from info hash
    let mut is_new = false;
    let mut engine = if let Some(e) = engine_fs.get_engine(&info_hash).await {
        tracing::debug!(stream_id, "stream_video engine found in cache");
        learn_trackers(&e, query_str.as_deref()).await;
        e
    } else {
        is_new = true;
        // Auto-create engine from magnet link
        tracing::debug!(
            stream_id,
            info_hash = %info_hash,
            "stream_video auto-creating engine"
        );
        let trackers = parse_trackers(query_str.as_deref());
        let magnet = format!("magnet:?xt=urn:btih:{}", info_hash);
        // Note: usage of enginefs::backend::TorrentSource requires enginefs dependency or import
        let source = enginefs::backend::TorrentSource::Url(magnet);

        match engine_fs.add_torrent(source, Some(trackers.clone())).await {
            Ok(e) => {
                tracing::debug!(stream_id, "stream_video engine created successfully");
                e
            }
            Err(e) => {
                tracing::error!(stream_id, error = %e, "stream_video failed to create engine");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to create engine: {}", e),
                )
                    .into_response();
            }
        }
    };

    let metadata_resolution = MetadataResolutionGuard::acquire(&engine).await;
    let files = engine.handle.get_files().await;
    let candidates = files
        .iter()
        .enumerate()
        .map(|(index, file)| compat::FileCandidate {
            index,
            name: file.name.clone(),
            length: file.length,
        })
        .collect::<Vec<_>>();
    let idx = match compat::resolve_file_idx(&requested_idx, &candidates, &query.filters) {
        Ok(idx) => idx,
        Err(err) => {
            tracing::warn!(
                stream_id,
                info_hash = %info_hash,
                requested_idx = %requested_idx,
                error = %err,
                "stream_video could not resolve file index"
            );
            return (StatusCode::NOT_FOUND, err).into_response();
        }
    };
    let Some(file_info) = files.get(idx) else {
        tracing::warn!(
            stream_id,
            info_hash = %info_hash,
            file_idx = idx,
            "stream_video file index not found before stream start"
        );
        return (StatusCode::NOT_FOUND, "File not found").into_response();
    };
    let size = file_info.length;
    let name = file_info.name.clone();

    let range_header = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let (start, end, is_partial) = if let Some(range) = &range_header {
        if let Some((start, end)) = parse_range(range, size) {
            (start, end, true)
        } else {
            tracing::warn!(
                stream_id,
                info_hash = %info_hash,
                file_idx = idx,
                range = %range,
                "stream_video invalid range header"
            );
            return (StatusCode::RANGE_NOT_SATISFIABLE, "Range Not Satisfiable").into_response();
        }
    } else {
        (0, size.saturating_sub(1), false)
    };
    let requested_content_length = if size == 0 {
        0
    } else {
        end.saturating_sub(start) + 1
    };
    let passing = prefer_disk_stream
        && !is_download
        && match crate::passing::prepare(&state, &info_hash, idx, size, start, is_new, parse_trackers(query_str.as_deref())).await {
            Ok(None) => false,
            Ok(Some(None)) => true,
            Ok(Some(Some(fresh))) => {
                engine = fresh;
                true
            }
            Err(error) => {
                tracing::error!(stream_id, %error, "the film does not fit, and its part could not be prepared");
                return (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response();
            }
        };
    drop(metadata_resolution);
    let _metadata_resolution = MetadataResolutionGuard::acquire(&engine).await;
    let start_offset_hint = start;
    // Parse priority from enginefs-prio header
    let priority: u8 = if let Some(prio_val) = headers.get("enginefs-prio") {
        prio_val.to_str().unwrap_or("1").parse().unwrap_or(1)
    } else {
        1
    };
    let playback_intent = playback_intent_for_request(
        query.hls,
        priority,
        start,
        requested_content_length,
        size,
        is_download,
        is_partial,
    );
    let native_lifecycle = engine.handle.manages_playback_lifecycle();
    if !is_download && !is_partial && start == 0 {
        tracing::info!(
            stream_id,
            info_hash = %info_hash,
            file_idx = idx,
            intent = ?playback_intent,
            "playback request without Range; treating as direct initial, not full download"
        );
    }

    // --- Stream Lifecycle: Notify start only after validation has succeeded. ---
    engine_fs.on_stream_start(&info_hash, idx).await;
    if query.hls {
        engine_fs
            .refresh_hls_playback(&info_hash, idx, "hls-loopback")
            .await;
    }
    if !native_lifecycle {
        engine_fs
            .activate_multifile_file_for_playback(
                &info_hash,
                idx,
                Some(HotFilePriorityPlan {
                    file_idx: idx,
                    start_offset: start_offset_hint,
                    priority,
                    intent: playback_intent,
                    bitrate_bytes_per_sec: None,
                }),
                "stream-read",
            )
            .await;
    }
    let lifecycle = StreamLifecycleGuard::new(engine_fs.clone(), info_hash.clone(), idx, stream_id);
    if !native_lifecycle {
        engine_fs.focus_torrent(&info_hash).await;
    }

    // Await the async get_file
    tracing::debug!(
        stream_id,
        info_hash = %info_hash,
        file_idx = idx,
        start_offset = start_offset_hint,
        priority,
        intent = ?playback_intent,
        "stream_video calling get_file"
    );
    if let Some(mut file) = engine
        .get_file_with_intent(idx, start_offset_hint, priority, playback_intent)
        .await
    {
        tracing::debug!(
            stream_id,
            info_hash = %info_hash,
            file_idx = idx,
            size = file.size,
            "stream_video get_file returned success"
        );
        let size = file.size;
        let name = if file.name.is_empty() {
            name
        } else {
            file.name.clone()
        };

        tracing::debug!(
            stream_id,
            info_hash = %info_hash,
            file_idx = idx,
            "stream_video range request: {}-{} (total {})",
            start,
            end,
            size
        );

        if start >= size {
            tracing::warn!(
                stream_id,
                info_hash = %info_hash,
                file_idx = idx,
                start,
                size,
                "stream_video range not satisfiable"
            );
            return (StatusCode::RANGE_NOT_SATISFIABLE, "Range Not Satisfiable").into_response();
        }

        // Seek to the start position
        if start > 0 {
            tracing::debug!(
                stream_id,
                info_hash = %info_hash,
                file_idx = idx,
                start,
                "stream_video seeking"
            );
            if let Err(e) = file.seek(std::io::SeekFrom::Start(start)).await {
                tracing::warn!(
                    stream_id,
                    info_hash = %info_hash,
                    file_idx = idx,
                    error = %e,
                    "stream_video seek error"
                );
                return (StatusCode::INTERNAL_SERVER_ERROR, "Seek failed").into_response();
            }
            tracing::debug!(stream_id, "stream_video seek complete");
        }

        let content_length = requested_content_length;
        let mut res_headers = header::HeaderMap::new();

        let mime = content_type_for_name(&name);

        // Log detected file type
        tracing::debug!(
            stream_id,
            info_hash = %info_hash,
            file_idx = idx,
            content_type = mime,
            file_name = %name,
            "media file detected"
        );

        res_headers.insert(header::CONTENT_TYPE, mime.parse().unwrap());

        res_headers.insert(header::CONTENT_LENGTH, content_length.into());
        res_headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
        if is_partial {
            res_headers.insert(
                header::CONTENT_RANGE,
                format!("bytes {}-{}/{}", start, end, size).parse().unwrap(),
            );
        }
        if is_download {
            res_headers.insert(
                header::CONTENT_DISPOSITION,
                compat::content_disposition_attachment(&name),
            );
        }
        compat::add_dlna_headers(&mut res_headers);

        if passing {
            let view = crate::passing::View {
                engines: engine_fs.clone(),
                info_hash: info_hash.clone(),
                file_idx: idx,
                size,
                start,
                end: start + content_length,
                trackers: parse_trackers(query_str.as_deref()),
            };
            let body = Body::from_stream(crate::passing::read(state.clone(), view, file, lifecycle));
            let status = if is_partial { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
            return (status, res_headers, body).into_response();
        }

        // Limit the body to the requested range while the reader waits asynchronously
        // for torrent pieces that have not arrived yet.
        let reader = file.take(content_length);

        // Use ReaderStream to convert AsyncRead to Stream for Axum Body
        // OPTIMIZATION: Use 256KB buffer for improved throughput with large pieces
        // Larger buffer = fewer poll_read calls = less priority calculation overhead
        let base_stream = tokio_util::io::ReaderStream::with_capacity(reader, 262144);

        // Wrap with StreamGuard to notify when stream ends
        let guarded_stream = StreamGuard {
            inner: base_stream,
            _lifecycle: lifecycle,
        };
        let body = Body::from_stream(guarded_stream);

        let response_elapsed_ms = request_start.elapsed().as_millis() as u64;
        if response_elapsed_ms >= 100 {
            tracing::info!(
                stream_id,
                info_hash = %info_hash,
                file_idx = idx,
                elapsed_ms = response_elapsed_ms,
                range_start = start,
                range_end = end,
                partial = is_partial,
                download_storage_mode,
                stage = "http_response_ready",
                "startup: direct stream response ready"
            );
        } else {
            tracing::debug!(
                stream_id,
                info_hash = %info_hash,
                file_idx = idx,
                elapsed_ms = response_elapsed_ms,
                range_start = start,
                range_end = end,
                partial = is_partial,
                download_storage_mode,
                stage = "http_response_ready",
                "startup: direct stream response ready"
            );
        }

        if is_partial {
            (StatusCode::PARTIAL_CONTENT, res_headers, body).into_response()
        } else {
            (StatusCode::OK, res_headers, body).into_response()
        }
    } else {
        tracing::warn!(
            stream_id,
            info_hash = %info_hash,
            file_idx = idx,
            "stream_video get_file returned none after stream start"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to open stream reader",
        )
            .into_response()
    }
}

fn parse_range(header: &str, size: u64) -> Option<(u64, u64)> {
    let prefix = "bytes=";
    if !header.starts_with(prefix) || size == 0 {
        return None;
    }

    let range_str = &header[prefix.len()..];
    let parts: Vec<&str> = range_str.split('-').collect();
    if parts.len() != 2 {
        return None;
    }

    let start_str = parts[0];
    let end_str = parts[1];

    if start_str.is_empty() {
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = size.saturating_sub(suffix);
        return Some((start, size - 1));
    }

    let start: u64 = start_str.parse().ok()?;
    let end = if end_str.is_empty() {
        size - 1
    } else {
        end_str.parse().ok()?
    };

    if start > end || start >= size {
        return None;
    }

    Some((start, end.min(size - 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_resolution_guard_balances_the_active_reader_count() {
        let active_readers = Arc::new(AtomicUsize::new(0));
        {
            let _guard = MetadataResolutionGuard {
                active_readers: active_readers.clone(),
            };
            active_readers.fetch_add(1, Ordering::SeqCst);
            assert_eq!(active_readers.load(Ordering::SeqCst), 1);
        }
        assert_eq!(active_readers.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn parses_standard_ranges() {
        assert_eq!(parse_range("bytes=0-0", 10), Some((0, 0)));
        assert_eq!(parse_range("bytes=5-", 10), Some((5, 9)));
        assert_eq!(parse_range("bytes=-4", 10), Some((6, 9)));
    }

    #[test]
    fn rejects_invalid_ranges() {
        assert_eq!(parse_range("items=0-1", 10), None);
        assert_eq!(parse_range("bytes=9-1", 10), None);
        assert_eq!(parse_range("bytes=10-11", 10), None);
        assert_eq!(parse_range("bytes=0-0", 0), None);
    }

    #[test]
    fn full_download_uses_download_full_intent() {
        assert_eq!(
            playback_intent_for_request(false, 1, 0, 10_000, 10_000, true, false),
            PlaybackIntent::DownloadFull
        );
    }

    #[test]
    fn ranged_download_uses_download_range_intent() {
        assert_eq!(
            playback_intent_for_request(false, 1, 500, 1, 10_000, true, true),
            PlaybackIntent::DownloadRange
        );
    }

    #[test]
    fn full_file_range_download_uses_download_full_intent() {
        assert_eq!(
            playback_intent_for_request(false, 1, 0, 10_000, 10_000, true, true),
            PlaybackIntent::DownloadFull
        );
    }

    #[test]
    fn resumed_full_remaining_download_uses_download_full_intent() {
        assert_eq!(
            playback_intent_for_request(false, 1, 5_000, 5_000, 10_000, true, true),
            PlaybackIntent::DownloadFull
        );
    }

    #[test]
    fn playback_without_range_is_direct_initial_not_download() {
        assert_eq!(
            playback_intent_for_request(false, 1, 0, 10_000, 10_000, false, false),
            PlaybackIntent::DirectInitial
        );
    }

    #[test]
    fn tail_playback_range_is_container_metadata() {
        let file_size = 100 * 1024 * 1024;
        let tail = enginefs::backend::priorities::container_metadata_start(file_size);
        assert_eq!(
            playback_intent_for_request(false, 1, tail, 1024, file_size, false, true),
            PlaybackIntent::ContainerMetadata
        );
    }

    #[test]
    fn large_tail_playback_range_stays_direct_seek() {
        let file_size = 100 * 1024 * 1024;
        let tail = enginefs::backend::priorities::container_metadata_start(file_size);
        assert_eq!(
            playback_intent_for_request(
                false,
                1,
                tail,
                enginefs::backend::priorities::MAX_CONTAINER_METADATA_WINDOW_BYTES + 1,
                file_size,
                false,
                true
            ),
            PlaybackIntent::DirectSeek
        );
    }

    #[test]
    fn small_file_non_tail_range_stays_direct_seek() {
        let file_size = 8 * 1024 * 1024;
        assert_eq!(
            playback_intent_for_request(false, 1, 1024 * 1024, 1024, file_size, false, true),
            PlaybackIntent::DirectSeek
        );
    }

    #[test]
    fn playback_query_extracts_controls_without_decoding_trackers() {
        let query = PlaybackQuery::parse(Some(
            "tr=udp%3A%2F%2Fone&tr=https%3A%2F%2Ftwo&f=Episode+02&download=1&hls=true",
        ));

        assert!(query.download);
        assert!(query.hls);
        assert_eq!(query.filters, ["Episode 02"]);
    }
}
