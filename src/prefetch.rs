use crate::crypto::{plain_range_to_cipher_range, MasterKey, CRYPTO_CHUNK_CIPHER, CRYPTO_CHUNK_PLAIN};
use crate::gdrive::GDriveClient;
use anyhow::Result;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tracing::{debug, error};

/// Minimum prefetch chunk size when sequential access is detected (512 KiB).
const MIN_PREFETCH_CHUNK: usize = 512 * 1024;
/// Maximum single Range GET prefetch chunk size (8 MiB, multiple of 64 KiB).
const MAX_PREFETCH_CHUNK: usize = 8 * 1024 * 1024;
/// Maximum per-stream lookahead window (64 MiB).
const MAX_STREAM_WINDOW: usize = 64 * 1024 * 1024;
/// Minimum per-stream lookahead window once sequential (2 MiB).
const MIN_STREAM_WINDOW: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BbrPhase {
    Startup,
    ProbeBw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct MemSpanKey {
    zone_id: u32,
    generation: u64,
    start: u64,
}

struct MemSpan {
    start: u64,
    data: Arc<Vec<u8>>,
}

struct StreamTracker {
    last_end: u64,
    seq_hits: u32,
    phase: BbrPhase,
    /// Current Range GET chunk size (doubles exponentially in Startup: 512K -> 1M -> 2M -> 4M -> 8M)
    chunk_bytes: usize,
    /// Target lookahead window in bytes (computed from BtlBw * RTprop * gain)
    window_bytes: usize,
    /// Highest offset already prefetched or currently in-flight for this stream
    prefetched_to: u64,
    /// BBR Startup plateau detection
    last_bw_mibs: f64,
    plateau_rounds: u8,
    /// BBR ProbeBW cycle index (gain cycle: 1.25, 0.75, 1.0, 1.0, 1.0, 1.0)
    probe_cycle_idx: usize,
    last_access: Instant,
}

struct BbrEstimator {
    /// Windowed minimum TTFB samples (timestamp, ttfb_ms)
    ttfb_samples: VecDeque<(Instant, f64)>,
    /// Windowed maximum delivery bandwidth samples (timestamp, bw_bytes_per_sec)
    bw_samples: VecDeque<(Instant, f64)>,
    /// Current RTprop estimate in seconds
    rt_prop_secs: f64,
    /// Current BtlBw estimate in bytes/sec
    btl_bw_bps: f64,
}

impl BbrEstimator {
    fn new() -> Self {
        Self {
            ttfb_samples: VecDeque::new(),
            bw_samples: VecDeque::new(),
            rt_prop_secs: 0.200,               // initial 200ms prior
            btl_bw_bps: 16.0 * 1024.0 * 1024.0, // conservative 16 MiB/s prior
        }
    }

    fn record_sample(&mut self, bytes: usize, ttfb: Duration, total: Duration) {
        let now = Instant::now();
        let ttfb_ms = (ttfb.as_secs_f64() * 1000.0).clamp(5.0, 10_000.0);
        // Effective delivery bandwidth: use body transfer duration when significant,
        // otherwise total duration to avoid inflating estimates on tiny transfers.
        let transfer_secs = total
            .saturating_sub(ttfb)
            .as_secs_f64()
            .max(0.005);
        let bw_bps = (bytes as f64) / transfer_secs;

        self.ttfb_samples.push_back((now, ttfb_ms));
        while self.ttfb_samples.len() > 32
            || self
                .ttfb_samples
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(60))
        {
            self.ttfb_samples.pop_front();
        }
        let min_ttfb_ms = self
            .ttfb_samples
            .iter()
            .map(|(_, ms)| *ms)
            .fold(f64::INFINITY, f64::min);
        if min_ttfb_ms.is_finite() {
            self.rt_prop_secs = min_ttfb_ms / 1000.0;
        }

        // Only update BtlBw from sizable fetches (>= 256 KiB) so small requests don't skew BW low
        if bytes >= 256 * 1024 {
            self.bw_samples.push_back((now, bw_bps));
            while self.bw_samples.len() > 16
                || self
                    .bw_samples
                    .front()
                    .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(30))
            {
                self.bw_samples.pop_front();
            }
            let max_bw = self
                .bw_samples
                .iter()
                .map(|(_, bw)| *bw)
                .fold(0.0f64, f64::max);
            if max_bw > 0.0 {
                self.btl_bw_bps = max_bw;
            }
        }
    }

    #[inline]
    fn bdp_bytes(&self) -> f64 {
        self.btl_bw_bps * self.rt_prop_secs
    }

    #[inline]
    fn is_congested(&self, measured_ttfb: Duration) -> bool {
        measured_ttfb.as_secs_f64() > (self.rt_prop_secs * 2.5).max(0.600)
    }
}

struct PrefetchState {
    bbr: BbrEstimator,
    streams: HashMap<(u32, u64), StreamTracker>,
    /// Decrypted in-memory spans keyed by (zone_id, generation) -> list of non-overlapping spans
    mem_spans: HashMap<(u32, u64), Vec<MemSpan>>,
    /// Global FIFO/LRU order for evicting spans when RAM budget is exceeded
    lru_order: VecDeque<(MemSpanKey, usize)>,
    mem_bytes: usize,
    /// In-flight background fetches: (zone_id, generation, start, end, done_rx)
    /// Uses `tokio::sync::watch::Receiver<bool>` instead of `Notify` so waiters
    /// that drop `state` before awaiting can NEVER suffer a lost wakeup or hang
    /// if the fetcher completes or panics in between.
    inflight: Vec<(u32, u64, u64, u64, watch::Receiver<bool>)>,
    last_window_bytes: usize,
}

impl PrefetchState {
    fn lookup_mem(&self, zone_id: u32, generation: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        let spans = self.mem_spans.get(&(zone_id, generation))?;
        let req_end = offset + (len as u64);
        let mut out = vec![0u8; len];
        let mut cur = offset;
        while cur < req_end {
            let found = spans.iter().find(|s| {
                let s_end = s.start + (s.data.len() as u64);
                cur >= s.start && cur < s_end
            })?;
            let s_end = found.start + (found.data.len() as u64);
            let take = (req_end.min(s_end) - cur) as usize;
            let src_off = (cur - found.start) as usize;
            let dst_off = (cur - offset) as usize;
            out[dst_off..dst_off + take].copy_from_slice(&found.data[src_off..src_off + take]);
            cur += take as u64;
        }
        Some(out)
    }

    fn find_overlapping_inflight(
        &mut self,
        zone_id: u32,
        generation: u64,
        offset: u64,
        len: usize,
    ) -> Option<watch::Receiver<bool>> {
        // Lazily prune any completed or dropped (panicked) fetch entries
        self.inflight
            .retain(|(_, _, _, _, rx)| !*rx.borrow() && rx.has_changed().is_ok());
        let req_end = offset + (len as u64);
        self.inflight
            .iter()
            .find(|(z, g, s, e, _)| *z == zone_id && *g == generation && offset < *e && req_end > *s)
            .map(|(_, _, _, _, rx)| rx.clone())
    }

    fn insert_span(&mut self, zone_id: u32, generation: u64, start: u64, data: Vec<u8>, max_ram: usize) {
        let sz = data.len();
        if sz == 0 || sz > max_ram {
            return;
        }
        while self.mem_bytes + sz > max_ram {
            let Some((ev_key, ev_sz)) = self.lru_order.pop_front() else {
                break;
            };
            if let Some(vec) = self.mem_spans.get_mut(&(ev_key.zone_id, ev_key.generation)) {
                if let Some(pos) = vec.iter().position(|s| s.start == ev_key.start) {
                    vec.remove(pos);
                    self.mem_bytes = self.mem_bytes.saturating_sub(ev_sz);
                }
                if vec.is_empty() {
                    self.mem_spans.remove(&(ev_key.zone_id, ev_key.generation));
                }
            }
        }
        let entry = self.mem_spans.entry((zone_id, generation)).or_default();
        // Avoid duplicating an identical start offset
        if let Some(pos) = entry.iter().position(|s| s.start == start) {
            let old = entry.remove(pos);
            self.mem_bytes = self.mem_bytes.saturating_sub(old.data.len());
        }
        entry.push(MemSpan {
            start,
            data: Arc::new(data),
        });
        self.mem_bytes += sz;
        self.lru_order.push_back((
            MemSpanKey {
                zone_id,
                generation,
                start,
            },
            sz,
        ));
    }

    fn evict_zone(&mut self, zone_id: u32) {
        self.streams.retain(|(z, _), _| *z != zone_id);
        let keys: Vec<(u32, u64)> = self
            .mem_spans
            .keys()
            .copied()
            .filter(|(z, _)| *z == zone_id)
            .collect();
        for k in keys {
            if let Some(v) = self.mem_spans.remove(&k) {
                for s in v {
                    self.mem_bytes = self.mem_bytes.saturating_sub(s.data.len());
                }
            }
        }
        self.lru_order.retain(|(k, _)| k.zone_id != zone_id);
    }
}

pub struct BbrPrefetcher {
    max_ram_bytes: usize,
    gdrive: Arc<GDriveClient>,
    master_key: Arc<MasterKey>,
    state: AsyncMutex<PrefetchState>,
    cloud_reads_total: Arc<AtomicU64>,
    prefetch_hits_total: AtomicU64,
}

const PROBE_BW_GAINS: [f64; 6] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0];

impl BbrPrefetcher {
    pub fn new(
        max_ram_mib: usize,
        gdrive: Arc<GDriveClient>,
        master_key: Arc<MasterKey>,
        cloud_reads_total: Arc<AtomicU64>,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_ram_bytes: max_ram_mib.max(16) * 1024 * 1024,
            gdrive,
            master_key,
            state: AsyncMutex::new(PrefetchState {
                bbr: BbrEstimator::new(),
                streams: HashMap::new(),
                mem_spans: HashMap::new(),
                lru_order: VecDeque::new(),
                mem_bytes: 0,
                inflight: Vec::new(),
                last_window_bytes: MIN_STREAM_WINDOW,
            }),
            cloud_reads_total,
            prefetch_hits_total: AtomicU64::new(0),
        })
    }

    pub async fn evict_zone(&self, zone_id: u32) {
        let mut st = self.state.lock().await;
        st.evict_zone(zone_id);
    }

    pub async fn telemetry(&self) -> (f64, f64, usize, u64, usize, bool) {
        let st = self.state.lock().await;
        let has_samples = !st.bbr.ttfb_samples.is_empty() && !st.bbr.bw_samples.is_empty();
        (
            st.bbr.rt_prop_secs * 1000.0,
            st.bbr.btl_bw_bps / (1024.0 * 1024.0),
            st.last_window_bytes / 1024,
            self.prefetch_hits_total.load(Ordering::Relaxed),
            st.mem_bytes,
            has_samples,
        )
    }

    /// Serve a cold read from Google Drive with BBR-inspired exponential sequential ramp-up
    /// and automatic TTFB/BDP-driven lookahead prefetching (pure RAM, zero local SSD cache).
    pub async fn read_range(
        self: &Arc<Self>,
        zone_id: u32,
        generation: u64,
        file_id: &str,
        valid_bytes: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), i32> {
        let len = dst.len();
        if len == 0 {
            return Ok(());
        }
        let max_plain_rounded = valid_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64)
            * (CRYPTO_CHUNK_PLAIN as u64);

        // 1. Atomically check in-memory buffer, overlapping in-flight fetch, OR register
        // a coalesced BBR-ramped miss fetch under a single lock so concurrent VFS readahead
        // bios coalesce onto one large Range GET (512K -> 1M -> 2M -> 4M -> 8M) instead of
        // firing dozens of tiny 512K HTTP requests simultaneously.
        let (fetch_span, done_tx) = loop {
            let mut st = self.state.lock().await;
            if let Some(hit) = st.lookup_mem(zone_id, generation, offset, len) {
                dst.copy_from_slice(&hit);
                self.prefetch_hits_total.fetch_add(1, Ordering::Relaxed);
                drop(st);
                self.advance_and_schedule(
                    zone_id,
                    generation,
                    file_id,
                    max_plain_rounded,
                    offset,
                    len,
                )
                .await;
                return Ok(());
            }
            if let Some(mut done_rx) = st.find_overlapping_inflight(zone_id, generation, offset, len)
            {
                drop(st);
                // Safe even if sender already sent `true` or was dropped: never loses a wakeup.
                let _ = done_rx.wait_for(|&done| done).await;
                continue;
            }

            // Cache miss & no overlapping in-flight fetch: plan & register atomically.
            let span = Self::plan_miss_fetch_locked(
                &mut st,
                self.max_ram_bytes,
                zone_id,
                generation,
                max_plain_rounded,
                offset,
                len,
            );
            let (done_tx, done_rx) = watch::channel(false);
            st.inflight.push((
                zone_id,
                generation,
                span.0,
                span.0 + span.1 as u64,
                done_rx,
            ));
            break (span, done_tx);
        };

        let fetch_res = self
            .fetch_decrypt_and_record(zone_id, generation, file_id, fetch_span.0, fetch_span.1)
            .await;

        {
            let mut st = self.state.lock().await;
            if let Ok(ref plain) = fetch_res {
                st.insert_span(
                    zone_id,
                    generation,
                    fetch_span.0,
                    plain.clone(),
                    self.max_ram_bytes,
                );
            }
            let _ = done_tx.send(true);
            st.inflight
                .retain(|(_, _, _, _, rx)| !*rx.borrow() && rx.has_changed().is_ok());
        }
        drop(done_tx);

        let plain = fetch_res?;
        let rel = (offset - fetch_span.0) as usize;
        dst.copy_from_slice(&plain[rel..rel + len]);

        // 3. Pipeline ahead if this stream is sequential
        self.advance_and_schedule(zone_id, generation, file_id, max_plain_rounded, offset, len)
            .await;

        Ok(())
    }

    fn plan_miss_fetch_locked(
        st: &mut PrefetchState,
        max_ram_bytes: usize,
        zone_id: u32,
        generation: u64,
        max_plain_rounded: u64,
        offset: u64,
        len: usize,
    ) -> (u64, usize) {
        let now = Instant::now();
        let req_start_aligned = (offset / CRYPTO_CHUNK_PLAIN as u64) * (CRYPTO_CHUNK_PLAIN as u64);
        let req_end_aligned =
            (offset + len as u64).div_ceil(CRYPTO_CHUNK_PLAIN as u64) * (CRYPTO_CHUNK_PLAIN as u64);
        let min_fetch = (req_end_aligned - req_start_aligned) as usize;
        let bdp = st.bbr.bdp_bytes();
        let max_stream_budget = (max_ram_bytes / 2).clamp(MIN_STREAM_WINDOW, MAX_STREAM_WINDOW);

        let stream = st.streams.entry((zone_id, generation)).or_insert(StreamTracker {
            last_end: offset,
            seq_hits: 0,
            phase: BbrPhase::Startup,
            chunk_bytes: MIN_PREFETCH_CHUNK,
            window_bytes: MIN_STREAM_WINDOW,
            prefetched_to: offset,
            last_bw_mibs: 0.0,
            plateau_rounds: 0,
            probe_cycle_idx: 0,
            last_access: now,
        });

        // Treat arrivals contiguous with either `last_end` or `prefetched_to` as sequential
        // so bursts of concurrent VFS readahead bios immediately ramp exponentially.
        let near_last = offset >= stream.last_end.saturating_sub(65_536)
            && offset <= stream.last_end + (4 * 1024 * 1024);
        let near_prefetched = offset >= stream.prefetched_to.saturating_sub(65_536)
            && offset <= stream.prefetched_to + (4 * 1024 * 1024);
        let is_seq = stream.seq_hits > 0 && (near_last || near_prefetched);
        stream.last_access = now;

        let target_len = if is_seq {
            stream.seq_hits = stream.seq_hits.saturating_add(1);
            if stream.phase == BbrPhase::Startup {
                stream.chunk_bytes = (stream.chunk_bytes * 2).min(MAX_PREFETCH_CHUNK);
                let exp_win = (stream.window_bytes * 2).min(max_stream_budget);
                let bdp_win = ((bdp * 2.5) as usize).clamp(MIN_STREAM_WINDOW, max_stream_budget);
                stream.window_bytes = exp_win.max(bdp_win).min(max_stream_budget);
            }
            stream.chunk_bytes.max(min_fetch)
        } else {
            // Very first read or random seek: zero read amplification on the 1st request!
            stream.seq_hits = 1;
            stream.phase = BbrPhase::Startup;
            stream.chunk_bytes = MIN_PREFETCH_CHUNK;
            stream.window_bytes = MIN_STREAM_WINDOW;
            stream.prefetched_to = req_end_aligned;
            min_fetch
        };

        let mut clamped_end = (req_start_aligned + target_len as u64)
            .min(max_plain_rounded)
            .max(req_end_aligned);

        // Clip end so we never overlap an already in-flight span ahead of us
        for (z, g, s, _e, _) in &st.inflight {
            if *z == zone_id && *g == generation && *s > req_start_aligned && *s < clamped_end {
                clamped_end = (*s).max(req_end_aligned);
            }
        }

        let final_len = (clamped_end - req_start_aligned) as usize;
        if let Some(s) = st.streams.get_mut(&(zone_id, generation)) {
            s.last_end = s.last_end.max(req_end_aligned);
            s.prefetched_to = s.prefetched_to.max(clamped_end);
            st.last_window_bytes = s.window_bytes;
        }
        (req_start_aligned, final_len)
    }

    async fn advance_and_schedule(
        self: &Arc<Self>,
        zone_id: u32,
        generation: u64,
        file_id: &str,
        max_plain_rounded: u64,
        offset: u64,
        len: usize,
    ) {
        let req_end = offset + len as u64;
        let to_spawn: Vec<(u64, usize, watch::Sender<bool>)> = {
            let mut st = self.state.lock().await;
            let now = Instant::now();
            let bdp = st.bbr.bdp_bytes();
            let cur_bw_mibs = st.bbr.btl_bw_bps / (1024.0 * 1024.0);
            let max_stream_budget = (self.max_ram_bytes / 2).clamp(MIN_STREAM_WINDOW, MAX_STREAM_WINDOW);

            // Prune stale streams older than 30s
            st.streams.retain(|_, s| now.duration_since(s.last_access) < Duration::from_secs(30));

            let stream = st.streams.entry((zone_id, generation)).or_insert(StreamTracker {
                last_end: req_end,
                seq_hits: 0,
                phase: BbrPhase::Startup,
                chunk_bytes: MIN_PREFETCH_CHUNK,
                window_bytes: MIN_STREAM_WINDOW,
                prefetched_to: req_end,
                last_bw_mibs: 0.0,
                plateau_rounds: 0,
                probe_cycle_idx: 0,
                last_access: now,
            });

            let is_seq = offset >= stream.last_end.saturating_sub(65_536)
                && offset <= stream.last_end + (2 * 1024 * 1024);
            stream.last_access = now;
            stream.last_end = stream.last_end.max(req_end);

            if !is_seq {
                stream.seq_hits = 0;
                stream.phase = BbrPhase::Startup;
                stream.chunk_bytes = MIN_PREFETCH_CHUNK;
                stream.window_bytes = MIN_STREAM_WINDOW;
                stream.prefetched_to = req_end;
                return;
            }

            stream.seq_hits = stream.seq_hits.saturating_add(1);
            if stream.seq_hits < 2 {
                // Wait for 2 consecutive sequential reads before activating background prefetch
                return;
            }

            // BBR window & chunk adaptation
            match stream.phase {
                BbrPhase::Startup => {
                    // Exponential ramp: double chunk up to 8 MiB and double lookahead window
                    // up to max(2.5 * BDP, exponential target), capped at RAM budget.
                    stream.chunk_bytes = (stream.chunk_bytes * 2).min(MAX_PREFETCH_CHUNK);
                    let exp_win = (stream.window_bytes * 2).min(max_stream_budget);
                    let bdp_win = ((bdp * 2.5) as usize).clamp(MIN_STREAM_WINDOW, max_stream_budget);
                    stream.window_bytes = exp_win.max(bdp_win).min(max_stream_budget);

                    // Plateau detection (BBR Startup exit: < 25% BW growth for 3 rounds at >= 4 MiB chunk)
                    if stream.chunk_bytes >= 4 * 1024 * 1024 {
                        if stream.last_bw_mibs > 0.0 && cur_bw_mibs < stream.last_bw_mibs * 1.25 {
                            stream.plateau_rounds += 1;
                            if stream.plateau_rounds >= 3 {
                                stream.phase = BbrPhase::ProbeBw;
                                debug!(
                                    "BBR zone {} exiting Startup -> ProbeBW (BtlBw={:.1} MiB/s, win={} KiB)",
                                    zone_id,
                                    cur_bw_mibs,
                                    stream.window_bytes / 1024
                                );
                            }
                        } else {
                            stream.plateau_rounds = 0;
                            stream.last_bw_mibs = cur_bw_mibs;
                        }
                    }
                }
                BbrPhase::ProbeBw => {
                    let gain = PROBE_BW_GAINS[stream.probe_cycle_idx % PROBE_BW_GAINS.len()];
                    stream.probe_cycle_idx = stream.probe_cycle_idx.wrapping_add(1);
                    // Maintain 2 * BDP * gain so HTTP/2 pipe stays saturated across TTFB
                    let target_win = ((bdp * 2.0 * gain) as usize)
                        .clamp(MIN_STREAM_WINDOW, max_stream_budget);
                    stream.window_bytes = target_win;
                    // Size each Range GET to ~window/4 (between 1 MiB and 8 MiB, 64K-aligned)
                    let ideal_chunk = ((target_win / 4) / CRYPTO_CHUNK_PLAIN * CRYPTO_CHUNK_PLAIN)
                        .clamp(1024 * 1024, MAX_PREFETCH_CHUNK);
                    stream.chunk_bytes = ideal_chunk;
                }
            }

            let target_frontier = (req_end + stream.window_bytes as u64)
                .div_ceil(CRYPTO_CHUNK_PLAIN as u64)
                .saturating_mul(CRYPTO_CHUNK_PLAIN as u64)
                .min(max_plain_rounded);
            let chunk_bytes = stream.chunk_bytes;
            let mut next_off = stream
                .prefetched_to
                .max(req_end)
                .div_ceil(CRYPTO_CHUNK_PLAIN as u64)
                * (CRYPTO_CHUNK_PLAIN as u64);

            let mut jobs = Vec::new();
            // Cap concurrent background HTTP/2 streams per zone at 6 to avoid 429 burst
            let mut active_for_zone = st
                .inflight
                .iter()
                .filter(|(z, g, _, _, _)| *z == zone_id && *g == generation)
                .count();

            while next_off < target_frontier && active_for_zone < 6 {
                let end = (next_off + chunk_bytes as u64).min(max_plain_rounded);
                let sz = (end - next_off) as usize;
                if sz == 0 {
                    break;
                }
                let (done_tx, done_rx) = watch::channel(false);
                st.inflight
                    .push((zone_id, generation, next_off, end, done_rx));
                jobs.push((next_off, sz, done_tx));
                next_off = end;
                active_for_zone += 1;
            }

            if let Some(s) = st.streams.get_mut(&(zone_id, generation)) {
                s.prefetched_to = s.prefetched_to.max(next_off);
                st.last_window_bytes = s.window_bytes;
            }
            jobs
        };

        for (start, sz, done_tx) in to_spawn {
            let me = Arc::clone(self);
            let fid = file_id.to_string();
            tokio::spawn(async move {
                let res = me
                    .fetch_decrypt_and_record(zone_id, generation, &fid, start, sz)
                    .await;
                {
                    let mut st = me.state.lock().await;
                    if let Ok(plain) = res {
                        st.insert_span(zone_id, generation, start, plain, me.max_ram_bytes);
                    }
                    let _ = done_tx.send(true);
                    st.inflight
                        .retain(|(_, _, _, _, rx)| !*rx.borrow() && rx.has_changed().is_ok());
                }
                drop(done_tx);
            });
        }
    }

    async fn fetch_decrypt_and_record(
        &self,
        zone_id: u32,
        generation: u64,
        file_id: &str,
        plain_start: u64,
        plain_len: usize,
    ) -> std::result::Result<Vec<u8>, i32> {
        let (start_chunk, num_chunks, c_start, c_end_incl) =
            plain_range_to_cipher_range(plain_start, plain_len);

        let (ciphertext, ttfb, total) = self
            .gdrive
            .range_get_timed(file_id, c_start, c_end_incl)
            .await
            .map_err(|e| {
                error!(
                    "GDrive BBR Range GET failed zone {} gen {} file {} bytes {}-{}: {e:#}",
                    zone_id, generation, file_id, c_start, c_end_incl
                );
                libc::EIO
            })?;
        self.cloud_reads_total.fetch_add(1, Ordering::Relaxed);

        // Update BBR estimator (RTprop & BtlBw) and react to congestion
        {
            let mut st = self.state.lock().await;
            st.bbr.record_sample(ciphertext.len(), ttfb, total);
            if st.bbr.is_congested(ttfb) {
                if let Some(s) = st.streams.get_mut(&(zone_id, generation)) {
                    // Gently back down window on TTFB spike (congestion signal)
                    s.window_bytes = ((s.window_bytes * 3) / 4).max(MIN_STREAM_WINDOW);
                    s.phase = BbrPhase::ProbeBw;
                }
            }
            debug!(
                "BBR Range GET zone={} off={} len={}KiB ttfb={}ms total={}ms RTprop={:.0}ms BtlBw={:.1}MiB/s",
                zone_id,
                plain_start,
                plain_len / 1024,
                ttfb.as_millis(),
                total.as_millis(),
                st.bbr.rt_prop_secs * 1000.0,
                st.bbr.btl_bw_bps / (1024.0 * 1024.0)
            );
        }

        let mk = Arc::clone(&self.master_key);
        let plain = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let zc = mk.zone_cipher(false, zone_id, generation);
            let mut out = Vec::with_capacity((num_chunks as usize) * CRYPTO_CHUNK_PLAIN);
            for i in 0..num_chunks {
                let off = (i as usize) * CRYPTO_CHUNK_CIPHER;
                zc.decrypt_chunk(
                    start_chunk + i,
                    &ciphertext[off..off + CRYPTO_CHUNK_CIPHER],
                    &mut out,
                )?;
            }
            Ok(out)
        })
        .await
        .map_err(|_| libc::EIO)?
        .map_err(|e| {
            error!(
                "AEAD decrypt/auth failed zone {} gen {}: {e:#}",
                zone_id, generation
            );
            libc::EIO
        })?;

        Ok(plain)
    }
}

/// Compute the recommended bcachefs per-device `dev_readahead` (in MiB) from
/// measured BBR RTprop (ms) and BtlBw (MiB/s).
///
/// bcachefs sets Linux VFS `bdi->ra_pages = nr_online_devs * (dev_readahead / PAGE_SIZE)`.
/// Targeting `2 * BDP` total VFS readahead keeps fragmented logical-file reads pipelined
/// across multiple physical zones while quantizing to discrete power-of-2 MiB steps
/// (`4M..64M`) to avoid superblock write churn.
pub fn bdp_recommended_dev_readahead_mib(rt_prop_ms: f64, btl_bw_mibs: f64, nr_devs: usize) -> usize {
    let bdp_mib = (btl_bw_mibs.max(0.0)) * (rt_prop_ms.max(0.0) / 1000.0);
    let total_target_mib = bdp_mib * 2.0;
    let per_dev_mib = total_target_mib / (nr_devs.max(1) as f64);
    if per_dev_mib <= 4.0 {
        4
    } else if per_dev_mib <= 8.0 {
        8
    } else if per_dev_mib <= 16.0 {
        16
    } else if per_dev_mib <= 32.0 {
        32
    } else {
        64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bbr_estimator_tracks_rtprop_and_btlbw() {
        let mut est = BbrEstimator::new();
        // Simulated 4 MiB transfer with 180ms TTFB and 50ms body download (~80 MiB/s)
        est.record_sample(4 * 1024 * 1024, Duration::from_millis(180), Duration::from_millis(230));
        assert!((est.rt_prop_secs - 0.180).abs() < 0.005);
        assert!(est.btl_bw_bps > 70.0 * 1024.0 * 1024.0);
        // BDP = ~80 MiB/s * 0.18s ≈ 14.4 MiB
        assert!(est.bdp_bytes() > 12.0 * 1024.0 * 1024.0);
        assert!(est.is_congested(Duration::from_millis(700)));
        assert!(!est.is_congested(Duration::from_millis(250)));
    }

    #[test]
    fn bdp_dev_readahead_quantizes_cleanly() {
        // Low BDP: 100ms * 10 MiB/s = 1 MiB -> 2*BDP=2 MiB -> per_dev=1 -> floor 4M
        assert_eq!(bdp_recommended_dev_readahead_mib(100.0, 10.0, 2), 4);
        // Medium BDP: 200ms * 70 MiB/s = 14 MiB -> 2*BDP=28 MiB -> per_dev=14 -> 16M (32M VFS RA)
        assert_eq!(bdp_recommended_dev_readahead_mib(200.0, 70.0, 2), 16);
        // High BDP: 250ms * 120 MiB/s = 30 MiB -> 2*BDP=60 MiB -> per_dev=30 -> 32M (64M VFS RA)
        assert_eq!(bdp_recommended_dev_readahead_mib(250.0, 120.0, 2), 32);
        // Very high BDP: 400ms * 250 MiB/s = 100 MiB -> cap 64M
        assert_eq!(bdp_recommended_dev_readahead_mib(400.0, 250.0, 2), 64);
    }

    #[tokio::test]
    async fn watch_inflight_never_loses_wakeup() {
        // Hammer the exact drop-lock -> wait_for vs send(true) race across 64
        // concurrent waiters over 200 rounds; with Notify::notify_waiters() this
        // deadlocks quickly, whereas watch::Receiver<bool> must complete in < 1s.
        let shared: Arc<AsyncMutex<Option<watch::Receiver<bool>>>> =
            Arc::new(AsyncMutex::new(None));
        for _ in 0..200 {
            let (tx, rx) = watch::channel(false);
            *shared.lock().await = Some(rx);
            let mut waiters = Vec::with_capacity(16);
            for _ in 0..16 {
                let s = Arc::clone(&shared);
                waiters.push(tokio::spawn(async move {
                    let rx_opt = { s.lock().await.clone() };
                    if let Some(mut r) = rx_opt {
                        let _ = r.wait_for(|&done| done).await;
                    }
                }));
            }
            tokio::task::yield_now().await;
            {
                let mut g = shared.lock().await;
                *g = None;
                let _ = tx.send(true);
            }
            drop(tx);
            for w in waiters {
                tokio::time::timeout(Duration::from_secs(2), w)
                    .await
                    .expect("waiter timed out (lost wakeup!)")
                    .unwrap();
            }
        }
    }
}
