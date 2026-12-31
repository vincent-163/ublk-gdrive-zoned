use crate::crypto::{MasterKey, CRYPTO_CHUNK_CIPHER, CRYPTO_CHUNK_PLAIN};
use crate::state::StateStore;
use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use md5::{Digest, Md5};
use reqwest::{header, Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const DRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
const DRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3/files";
const OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Resumable upload chunk size: 16 MiB (must be a multiple of 256 KiB per Google Drive API spec).
const UPLOAD_CHUNK_SIZE: usize = 16 * 1024 * 1024;

/// Per-16-MiB-chunk resumable upload HTTP PUT timeout.
/// 60s (~0.27 MiB/s floor) catches dead/blackholed TCP sockets (e.g. Linux os error 110)
/// 3x faster than the old 180s client timeout so stalled streams recover well inside ublk's
/// 270s I/O timeout window.
const UPLOAD_CHUNK_TIMEOUT: Duration = Duration::from_secs(60);

/// Timeout for Google Drive resumable upload status probe (`PUT Content-Range: bytes */<total>`).
const RESUMABLE_STATUS_TIMEOUT: Duration = Duration::from_secs(15);

/// Max retry attempts for a single 16 MiB resumable chunk PUT before failing the session cleanly.
const MAX_UPLOAD_CHUNK_ATTEMPTS: u32 = 5;

#[derive(Debug)]
enum ChunkPutOutcome {
    Committed(Option<DriveFileEntry>),
    Aborted,
}

#[derive(Debug)]
enum ResumableProbe {
    Done(DriveFileEntry),
    NextOffset(u64),
    RestartSession,
}

/// Parse Google Drive's `308 Resume Incomplete` `Range` header (`bytes=0-<inclusive_end>`).
fn parse_resumable_range_end(hdr: &str) -> Option<u64> {
    let s = hdr.trim();
    let rest = s.strip_prefix("bytes=")?;
    let (start_s, end_s) = rest.split_once('-')?;
    let start: u64 = start_s.trim().parse().ok()?;
    let end: u64 = end_s.trim().parse().ok()?;
    if start != 0 || end < start {
        return None;
    }
    Some(end)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RcloneTokenJson {
    access_token: String,
    #[serde(default)]
    token_type: String,
    refresh_token: String,
    expiry: String,
}

#[derive(Debug, Clone)]
struct OAuthCreds {
    client_id: String,
    client_secret: String,
    refresh_token: String,
    access_token: String,
    expiry: DateTime<Utc>,
    conf_mtime: Option<SystemTime>,
    auth_backoff_until: Option<Instant>,
}

#[derive(Debug, Deserialize)]
struct TokenRefreshResp {
    access_token: String,
    expires_in: i64,
}

#[derive(Debug, Deserialize)]
struct DriveFileList {
    files: Vec<DriveFileEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveFileEntry {
    pub id: String,
    #[allow(dead_code)]
    pub name: String,
    #[serde(default)]
    pub md5_checksum: Option<String>,
    #[serde(default)]
    pub size: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UploadedObject {
    pub file_id: String,
    pub md5_hex: String,
    pub encrypted_size: u64,
}

#[derive(Debug, Clone)]
pub enum UploadZoneOutcome {
    Uploaded(UploadedObject),
    Aborted,
}

struct TokenBucketInner {
    tokens: f64,
    last_refill: Instant,
}

/// Debt-based (GCRA) smooth token bucket for Google Drive Range GET pacing.
///
/// Assigns evenly-spaced departure slots under a brief `std::sync::Mutex` and
/// releases the lock before sleeping, preventing thundering-herd wakeups and
/// eliminating 403/429 backoff sawtooth read-throughput jitter.
pub struct ReadTokenBucket {
    rate_rps: f64,
    burst: f64,
    inner: StdMutex<TokenBucketInner>,
    waits_total: AtomicU64,
    wait_ms_total: AtomicU64,
}

impl ReadTokenBucket {
    pub fn new(rate_rps: f64, burst: f64) -> Self {
        let burst = burst.max(1.0);
        Self {
            rate_rps: rate_rps.max(0.0),
            burst,
            inner: StdMutex::new(TokenBucketInner {
                tokens: burst,
                last_refill: Instant::now(),
            }),
            waits_total: AtomicU64::new(0),
            wait_ms_total: AtomicU64::new(0),
        }
    }

    /// Reserve 1 read token and return the exact sleep duration (if any) before
    /// sending the HTTP request. Never holds the lock while waiting.
    fn reserve(&self) -> Duration {
        if self.rate_rps <= 0.0 {
            return Duration::ZERO;
        }
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(g.last_refill).as_secs_f64();
        g.last_refill = now;
        g.tokens = (g.tokens + elapsed * self.rate_rps).min(self.burst);
        g.tokens -= 1.0;
        if g.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64((-g.tokens) / self.rate_rps)
        }
    }

    pub async fn acquire(&self) {
        let wait = self.reserve();
        if !wait.is_zero() {
            self.waits_total.fetch_add(1, Ordering::Relaxed);
            self.wait_ms_total
                .fetch_add(wait.as_millis() as u64, Ordering::Relaxed);
            tokio::time::sleep(wait).await;
        }
    }

    /// Drain a small number of tokens when Google Drive returns 429/403 rate-limit
    /// so concurrent readers gently back off together instead of piling on.
    pub fn penalize(&self, tokens: f64) {
        if self.rate_rps <= 0.0 || tokens <= 0.0 {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(g.last_refill).as_secs_f64();
        g.last_refill = now;
        g.tokens = (g.tokens + elapsed * self.rate_rps).min(self.burst);
        // Clamp debt to 10s worth of tokens so a burst of 429s cannot stall indefinitely
        let min_tokens = -(self.rate_rps * 10.0);
        g.tokens = (g.tokens - tokens).max(min_tokens);
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.waits_total.load(Ordering::Relaxed),
            self.wait_ms_total.load(Ordering::Relaxed),
        )
    }
}

pub struct GDriveClient {
    http: Client,
    rclone_conf: PathBuf,
    remote_name: String,
    oauth: Mutex<OAuthCreds>,
    folder_ids: Mutex<HashMap<String, String>>,
    folder_create_lock: Mutex<()>,
    create_gate: Mutex<Instant>,
    min_create_interval: Duration,
    read_limiter: ReadTokenBucket,
    root_folder_name: String,
    state: Arc<StateStore>,
}

impl GDriveClient {
    pub fn from_rclone_conf(
        rclone_conf: &Path,
        remote_name: &str,
        root_folder_name: &str,
        min_create_interval_ms: u64,
        read_rate_limit_rps: f64,
        read_rate_burst: f64,
        state: Arc<StateStore>,
    ) -> Result<Self> {
        let mut creds = parse_rclone_section(rclone_conf, remote_name)?;
        creds.conf_mtime = fs::metadata(rclone_conf).and_then(|m| m.modified()).ok();
        // Use pooled HTTP/1.1 keep-alive connections: avoids HTTP/2 single-TCP
        // stream flow-control contention and cuts Google Drive Range-read TTFB
        // jitter dramatically (e.g. 151ms p50 vs 245ms HTTP/2 on US-East).
        let http = Client::builder()
            .http1_only()
            .pool_max_idle_per_host(32)
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_keepalive(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(90))
            .build()?;

        Ok(Self {
            http,
            rclone_conf: rclone_conf.to_path_buf(),
            remote_name: remote_name.to_string(),
            oauth: Mutex::new(creds),
            folder_ids: Mutex::new(HashMap::new()),
            folder_create_lock: Mutex::new(()),
            create_gate: Mutex::new(Instant::now() - Duration::from_secs(10)),
            min_create_interval: Duration::from_millis(min_create_interval_ms),
            read_limiter: ReadTokenBucket::new(read_rate_limit_rps, read_rate_burst),
            root_folder_name: root_folder_name.to_string(),
            state,
        })
    }

    pub fn read_limiter_stats(&self) -> (u64, u64) {
        self.read_limiter.stats()
    }

    fn maybe_reload_rclone_creds(&self, guard: &mut OAuthCreds) -> bool {
        let cur_mtime = fs::metadata(&self.rclone_conf)
            .and_then(|m| m.modified())
            .ok();
        if cur_mtime.is_none() || cur_mtime == guard.conf_mtime {
            return false;
        }
        match parse_rclone_section(&self.rclone_conf, &self.remote_name) {
            Ok(mut fresh) => {
                fresh.conf_mtime = cur_mtime;
                fresh.auth_backoff_until = None;
                info!(
                    "reloaded Google Drive OAuth2 credentials from {} (remote={})",
                    self.rclone_conf.display(),
                    self.remote_name
                );
                *guard = fresh;
                true
            }
            Err(e) => {
                warn!(
                    "rclone.conf {} changed but failed to parse remote {}: {e:#}",
                    self.rclone_conf.display(),
                    self.remote_name
                );
                false
            }
        }
    }

    async fn bearer_token(&self) -> Result<String> {
        let mut guard = self.oauth.lock().await;
        // Hot-reload rclone.conf if operator updated it on disk (e.g. after re-auth)
        let _ = self.maybe_reload_rclone_creds(&mut guard);

        let now = Utc::now();
        if guard.expiry > now + chrono::Duration::seconds(120) && !guard.access_token.is_empty() {
            return Ok(guard.access_token.clone());
        }

        if let Some(until) = guard.auth_backoff_until {
            if Instant::now() < until {
                bail!(
                    "OAuth2 refresh in backoff ({}s remaining; waiting for {} update)",
                    until.saturating_duration_since(Instant::now()).as_secs(),
                    self.rclone_conf.display()
                );
            }
            guard.auth_backoff_until = None;
        }

        debug!("refreshing Google Drive OAuth2 access token");
        let resp = self
            .http
            .post(OAUTH_TOKEN_URL)
            .form(&[
                ("client_id", guard.client_id.as_str()),
                ("client_secret", guard.client_secret.as_str()),
                ("refresh_token", guard.refresh_token.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .await
            .context("OAuth2 token refresh request failed")?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if body.contains("invalid_grant") {
                guard.auth_backoff_until = Some(Instant::now() + Duration::from_secs(60));
            }
            bail!("OAuth2 refresh failed ({st}): {body}");
        }
        let parsed: TokenRefreshResp = resp.json().await?;
        guard.access_token = parsed.access_token.clone();
        guard.expiry = Utc::now() + chrono::Duration::seconds(parsed.expires_in);
        guard.auth_backoff_until = None;
        Ok(guard.access_token.clone())
    }

    async fn invalidate_token(&self) {
        let mut guard = self.oauth.lock().await;
        guard.expiry = DateTime::<Utc>::from_timestamp(0, 0).unwrap();
    }

    async fn pace_create(&self) {
        let mut last = self.create_gate.lock().await;
        let elapsed = last.elapsed();
        if elapsed < self.min_create_interval {
            tokio::time::sleep(self.min_create_interval - elapsed).await;
        }
        *last = Instant::now();
    }

    /// Ensure root folder + `zones/` + `conv/` + `meta/` exist on Google Drive.
    pub async fn ensure_layout(&self) -> Result<String> {
        let root_id = self.ensure_folder(None, &self.root_folder_name).await?;
        let _ = self.ensure_folder(Some(&root_id), "zones").await?;
        let _ = self.ensure_folder(Some(&root_id), "conv").await?;
        let _ = self.ensure_folder(Some(&root_id), "meta").await?;
        Ok(root_id)
    }

    pub async fn ensure_zone_bucket_folder(&self, zone_id: u32) -> Result<String> {
        let root_id = self.ensure_folder(None, &self.root_folder_name).await?;
        let zones_id = self.ensure_folder(Some(&root_id), "zones").await?;
        let bucket = format!("{:02x}", (zone_id >> 8) & 0xff);
        self.ensure_folder(Some(&zones_id), &bucket).await
    }

    pub async fn ensure_conv_folder(&self) -> Result<String> {
        let root_id = self.ensure_folder(None, &self.root_folder_name).await?;
        self.ensure_folder(Some(&root_id), "conv").await
    }

    pub async fn ensure_meta_folder(&self) -> Result<String> {
        let root_id = self.ensure_folder(None, &self.root_folder_name).await?;
        self.ensure_folder(Some(&root_id), "meta").await
    }

    async fn ensure_folder(&self, parent_id: Option<&str>, name: &str) -> Result<String> {
        let cache_key = format!("folder:{}:{}", parent_id.unwrap_or("root"), name);
        {
            let map = self.folder_ids.lock().await;
            if let Some(id) = map.get(&cache_key) {
                return Ok(id.clone());
            }
        }
        // Serialize slow-path lookup/creation so concurrent uploaders targeting a new
        // zone bucket folder never race and create duplicate Google Drive folders.
        let _create_guard = self.folder_create_lock.lock().await;
        {
            let map = self.folder_ids.lock().await;
            if let Some(id) = map.get(&cache_key) {
                return Ok(id.clone());
            }
        }
        if let Some(cached) = self.state.kv_get(&cache_key)? {
            let mut map = self.folder_ids.lock().await;
            map.insert(cache_key, cached.clone());
            return Ok(cached);
        }

        // Query existing folder
        let parent_expr = match parent_id {
            Some(pid) => format!("'{pid}' in parents"),
            None => "'root' in parents".to_string(),
        };
        let q = format!(
            "mimeType='application/vnd.google-apps.folder' and name='{}' and {} and trashed=false",
            name.replace('\'', "\\'"),
            parent_expr
        );

        let found_id = self
            .with_retry("find_folder", || {
                let q = q.clone();
                async move {
                    let token = self.bearer_token().await?;
                    let resp = self
                        .http
                        .get(format!("{DRIVE_API_BASE}/files"))
                        .bearer_auth(&token)
                        .query(&[
                            ("q", q.as_str()),
                            ("fields", "files(id,name)"),
                            ("pageSize", "5"),
                        ])
                        .send()
                        .await?;
                    let resp = self.check_status(resp).await?;
                    let list: DriveFileList = resp.json().await?;
                    Ok(list.files.into_iter().next().map(|f| f.id))
                }
            })
            .await?;

        let folder_id = if let Some(id) = found_id {
            id
        } else {
            self.pace_create().await;
            let mut meta = serde_json::json!({
                "name": name,
                "mimeType": "application/vnd.google-apps.folder",
            });
            if let Some(pid) = parent_id {
                meta["parents"] = serde_json::json!([pid]);
            }
            self.with_retry("create_folder", || {
                let meta = meta.clone();
                async move {
                    let token = self.bearer_token().await?;
                    let resp = self
                        .http
                        .post(format!("{DRIVE_API_BASE}/files"))
                        .bearer_auth(&token)
                        .query(&[("fields", "id,name")])
                        .json(&meta)
                        .send()
                        .await?;
                    let resp = self.check_status(resp).await?;
                    let entry: DriveFileEntry = resp.json().await?;
                    Ok(entry.id)
                }
            })
            .await?
        };

        self.state.kv_set(&cache_key, &folder_id)?;
        let mut map = self.folder_ids.lock().await;
        map.insert(cache_key, folder_id.clone());
        Ok(folder_id)
    }

    /// Encrypt a local staging slice (`[base_offset, base_offset + valid_bytes)`) on-the-fly
    /// with mandatory AES-256-GCM chunked AEAD and upload it via Google Drive Resumable Upload,
    /// verifying returned MD5 & size.
    ///
    /// If `abort_check` returns `true` before any chunk read/PUT (e.g. concurrent `ZONE_RESET`
    /// transitioned the staging slot to `DrainingReset`), upload terminates promptly with
    /// `UploadZoneOutcome::Aborted` so the slot can be released without reading stale data.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_encrypted_zone<F>(
        &self,
        staging_path: &Path,
        base_offset: u64,
        zone_id: u32,
        generation: u64,
        is_conv: bool,
        valid_bytes: u64,
        master_key: &MasterKey,
        max_upload_mibs: f64,
        existing_file_id_for_update: Option<&str>,
        abort_check: F,
    ) -> Result<UploadZoneOutcome>
    where
        F: Fn() -> bool,
    {
        if abort_check() {
            return Ok(UploadZoneOutcome::Aborted);
        }
        let num_chunks = valid_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64);
        let encrypted_total = num_chunks * (CRYPTO_CHUNK_CIPHER as u64);
        if encrypted_total == 0 {
            bail!("refusing to upload 0-byte zone {zone_id}");
        }

        let parent_id = if is_conv {
            self.ensure_conv_folder().await?
        } else {
            self.ensure_zone_bucket_folder(zone_id).await?
        };
        let remote_name = if is_conv {
            format!("conv_{zone_id:06x}.enc")
        } else {
            format!("z_{zone_id:06x}_{generation:016x}.enc")
        };

        // Initiate resumable upload session
        if existing_file_id_for_update.is_none() {
            self.pace_create().await;
        }
        if abort_check() {
            return Ok(UploadZoneOutcome::Aborted);
        }
        let upload_uri = self
            .with_retry("init_resumable", || {
                let parent_id = parent_id.clone();
                let remote_name = remote_name.clone();
                let existing = existing_file_id_for_update.map(|s| s.to_string());
                async move {
                    let token = self.bearer_token().await?;
                    let req = if let Some(fid) = existing {
                        let meta = serde_json::json!({ "name": remote_name });
                        self.http
                            .patch(format!("{DRIVE_UPLOAD_BASE}/{fid}"))
                            .bearer_auth(&token)
                            .query(&[
                                ("uploadType", "resumable"),
                                ("fields", "id,name,md5Checksum,size"),
                            ])
                            .header("X-Upload-Content-Type", "application/octet-stream")
                            .header("X-Upload-Content-Length", encrypted_total.to_string())
                            .json(&meta)
                    } else {
                        let meta = serde_json::json!({
                            "name": remote_name,
                            "parents": [parent_id],
                        });
                        self.http
                            .post(DRIVE_UPLOAD_BASE)
                            .bearer_auth(&token)
                            .query(&[
                                ("uploadType", "resumable"),
                                ("fields", "id,name,md5Checksum,size"),
                            ])
                            .header("X-Upload-Content-Type", "application/octet-stream")
                            .header("X-Upload-Content-Length", encrypted_total.to_string())
                            .json(&meta)
                    };
                    let resp = req.send().await?;
                    let resp = self.check_status(resp).await?;
                    let loc = resp
                        .headers()
                        .get(header::LOCATION)
                        .ok_or_else(|| anyhow!("resumable upload missing Location header"))?
                        .to_str()?
                        .to_string();
                    Ok(loc)
                }
            })
            .await?;

        // Stream encrypted chunks in UPLOAD_CHUNK_SIZE (16 MiB) resumable HTTP PUT slices
        let zone_cipher = master_key.zone_cipher(is_conv, zone_id, generation);
        let mut md5 = Md5::new();
        let mut src = File::open(staging_path)
            .with_context(|| format!("failed to open staging file {}", staging_path.display()))?;
        let file_len = src.metadata()?.len();

        let mut plain_buf = vec![0u8; CRYPTO_CHUNK_PLAIN];
        let mut pending_ct = Vec::with_capacity(UPLOAD_CHUNK_SIZE + CRYPTO_CHUNK_CIPHER);
        let mut next_chunk_idx: u64 = 0;
        let mut sent_offset: u64 = 0;
        let mut final_entry: Option<DriveFileEntry> = None;

        while sent_offset < encrypted_total {
            if abort_check() {
                return Ok(UploadZoneOutcome::Aborted);
            }
            // Fill pending_ct up to UPLOAD_CHUNK_SIZE (or remaining bytes)
            while pending_ct.len() < UPLOAD_CHUNK_SIZE && next_chunk_idx < num_chunks {
                if abort_check() {
                    return Ok(UploadZoneOutcome::Aborted);
                }
                let plain_off = next_chunk_idx * (CRYPTO_CHUNK_PLAIN as u64);
                let file_off = base_offset.saturating_add(plain_off);
                plain_buf.fill(0);
                if plain_off < valid_bytes && file_off < file_len {
                    let avail = valid_bytes
                        .saturating_sub(plain_off)
                        .min(file_len.saturating_sub(file_off));
                    let to_read = (avail as usize).min(CRYPTO_CHUNK_PLAIN);
                    src.seek(SeekFrom::Start(file_off))?;
                    src.read_exact(&mut plain_buf[..to_read])?;
                }
                zone_cipher.encrypt_chunk(next_chunk_idx as u32, &plain_buf, &mut pending_ct)?;
                next_chunk_idx += 1;
            }

            let is_last = next_chunk_idx >= num_chunks && pending_ct.len() <= UPLOAD_CHUNK_SIZE;
            let send_len = if is_last {
                pending_ct.len()
            } else {
                // Must be multiple of 256 KiB for non-final chunks
                UPLOAD_CHUNK_SIZE
            };
            let slice: Vec<u8> = pending_ct.drain(..send_len).collect();
            md5.update(&slice);

            let range_start = sent_offset;

            let t0 = Instant::now();
            let entry = match self
                .put_resumable_chunk_with_timeout(
                    "put_resumable_chunk",
                    &upload_uri,
                    range_start,
                    encrypted_total,
                    &slice,
                    UPLOAD_CHUNK_TIMEOUT,
                    &abort_check,
                )
                .await?
            {
                ChunkPutOutcome::Aborted => return Ok(UploadZoneOutcome::Aborted),
                ChunkPutOutcome::Committed(e) => e,
            };

            sent_offset += slice.len() as u64;
            if let Some(e) = entry {
                final_entry = Some(e);
            }

            // Optional upload bandwidth throttling
            if max_upload_mibs > 0.0 {
                let target_secs = (slice.len() as f64) / (max_upload_mibs * 1024.0 * 1024.0);
                let elapsed = t0.elapsed().as_secs_f64();
                if target_secs > elapsed {
                    tokio::time::sleep(Duration::from_secs_f64(target_secs - elapsed)).await;
                }
            }
        }

        let entry = final_entry.ok_or_else(|| anyhow!("Google Drive resumable upload did not return final file metadata"))?;
        let local_md5 = hex::encode(md5.finalize());
        if let Some(ref remote_md5) = entry.md5_checksum {
            if !remote_md5.eq_ignore_ascii_case(&local_md5) {
                let _ = self.delete_file(&entry.id).await;
                bail!(
                    "MD5 verification mismatch on zone {zone_id}: local={local_md5} remote={remote_md5}"
                );
            }
        } else {
            warn!("Google Drive did not return md5Checksum for file {}", entry.id);
        }
        if let Some(ref sz_str) = entry.size {
            let remote_sz: u64 = sz_str.parse().unwrap_or(0);
            if remote_sz != encrypted_total {
                let _ = self.delete_file(&entry.id).await;
                bail!(
                    "size mismatch on zone {zone_id}: expected={encrypted_total} remote={remote_sz}"
                );
            }
        }

        info!(
            "uploaded encrypted {} zone {} gen {} -> file_id={} size={} bytes md5={}",
            if is_conv { "conv" } else { "swr" },
            zone_id,
            generation,
            entry.id,
            encrypted_total,
            local_md5
        );

        Ok(UploadZoneOutcome::Uploaded(UploadedObject {
            file_id: entry.id,
            md5_hex: local_md5,
            encrypted_size: encrypted_total,
        }))
    }

    /// Download an exact inclusive byte range `[start, end_incl]` from a Google Drive file,
    /// returning `(payload, ttfb, total_duration)` for BBR bandwidth/TTFB estimation.
    pub async fn range_get_timed(
        &self,
        file_id: &str,
        start: u64,
        end_incl: u64,
    ) -> Result<(Vec<u8>, Duration, Duration)> {
        let expected_len = (end_incl - start + 1) as usize;
        let range_hdr = format!("bytes={start}-{end_incl}");
        self.with_retry("range_get", || {
            let fid = file_id.to_string();
            let rh = range_hdr.clone();
            async move {
                // Pace BEFORE starting `t0` so local token-bucket wait never skews
                // BBR's network TTFB (RTprop) estimator.
                self.read_limiter.acquire().await;
                let token = self.bearer_token().await?;
                let t0 = Instant::now();
                let resp = self
                    .http
                    .get(format!("{DRIVE_API_BASE}/files/{fid}"))
                    .bearer_auth(&token)
                    .query(&[("alt", "media")])
                    .header(header::RANGE, &rh)
                    .send()
                    .await?;
                let ttfb = t0.elapsed();
                let resp = self.check_status(resp).await?;
                let bytes = resp.bytes().await?;
                let total = t0.elapsed();
                if bytes.len() != expected_len {
                    bail!(
                        "range_get short read on {fid} ({rh}): expected {expected_len}, got {}",
                        bytes.len()
                    );
                }
                Ok((bytes.to_vec(), ttfb, total))
            }
        })
        .await
    }

    /// Download an exact inclusive byte range `[start, end_incl]` from a Google Drive file.
    pub async fn range_get(&self, file_id: &str, start: u64, end_incl: u64) -> Result<Vec<u8>> {
        let (data, _, _) = self.range_get_timed(file_id, start, end_incl).await?;
        Ok(data)
    }

    /// Upload or overwrite a small encrypted metadata blob (e.g., migration manifest) in `meta/`.
    pub async fn upload_meta_blob(&self, name: &str, data: &[u8]) -> Result<String> {
        let meta_folder = self.ensure_meta_folder().await?;
        let key = format!("metafile:{name}");
        let existing = match self.state.kv_get(&key)? {
            Some(id) => Some(id),
            None => self.find_meta_file(name).await?.map(|e| e.id),
        };
        if existing.is_none() {
            self.pace_create().await;
        }
        let fid = self
            .with_retry("upload_meta_blob", || {
                let meta_folder = meta_folder.clone();
                let name = name.to_string();
                let existing = existing.clone();
                let payload = data.to_vec();
                async move {
                    let token = self.bearer_token().await?;
                    // Use resumable upload even for small blobs to cleanly pass metadata + binary
                    let init_req = if let Some(fid) = existing {
                        self.http
                            .patch(format!("{DRIVE_UPLOAD_BASE}/{fid}"))
                            .bearer_auth(&token)
                            .query(&[("uploadType", "resumable"), ("fields", "id,name")])
                            .header("X-Upload-Content-Type", "application/octet-stream")
                            .header("X-Upload-Content-Length", payload.len().to_string())
                            .json(&serde_json::json!({ "name": name }))
                    } else {
                        self.http
                            .post(DRIVE_UPLOAD_BASE)
                            .bearer_auth(&token)
                            .query(&[("uploadType", "resumable"), ("fields", "id,name")])
                            .header("X-Upload-Content-Type", "application/octet-stream")
                            .header("X-Upload-Content-Length", payload.len().to_string())
                            .json(&serde_json::json!({ "name": name, "parents": [meta_folder] }))
                    };
                    let init_resp = self.check_status(init_req.send().await?).await?;
                    let loc = init_resp
                        .headers()
                        .get(header::LOCATION)
                        .ok_or_else(|| anyhow!("missing Location header for meta upload"))?
                        .to_str()?
                        .to_string();
                    let put_resp = self
                        .http
                        .put(&loc)
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .header(header::CONTENT_LENGTH, payload.len())
                        .body(payload)
                        .send()
                        .await?;
                    let put_resp = self.check_status(put_resp).await?;
                    let entry: DriveFileEntry = put_resp.json().await?;
                    Ok(entry.id)
                }
            })
            .await?;
        self.state.kv_set(&key, &fid)?;
        Ok(fid)
    }

    /// Look up a named file inside `<remote_folder>/meta/`.
    pub async fn find_meta_file(&self, name: &str) -> Result<Option<DriveFileEntry>> {
        let meta_folder = self.ensure_meta_folder().await?;
        let q = format!(
            "name='{}' and '{}' in parents and trashed=false",
            name.replace('\'', "\\'"),
            meta_folder
        );
        self.with_retry("find_meta_file", || {
            let q = q.clone();
            async move {
                let token = self.bearer_token().await?;
                let resp = self
                    .http
                    .get(format!("{DRIVE_API_BASE}/files"))
                    .bearer_auth(&token)
                    .query(&[
                        ("q", q.as_str()),
                        ("fields", "files(id,name,md5Checksum,size)"),
                        ("pageSize", "5"),
                    ])
                    .send()
                    .await?;
                let resp = self.check_status(resp).await?;
                let list: DriveFileList = resp.json().await?;
                Ok(list.files.into_iter().next())
            }
        })
        .await
    }

    /// Download a small file from Google Drive completely into memory.
    pub async fn download_file_bytes(&self, file_id: &str) -> Result<Vec<u8>> {
        self.with_retry("download_file_bytes", || {
            let fid = file_id.to_string();
            async move {
                self.read_limiter.acquire().await;
                let token = self.bearer_token().await?;
                let resp = self
                    .http
                    .get(format!("{DRIVE_API_BASE}/files/{fid}"))
                    .bearer_auth(&token)
                    .query(&[("alt", "media")])
                    .send()
                    .await?;
                let resp = self.check_status(resp).await?;
                Ok(resp.bytes().await?.to_vec())
            }
        })
        .await
    }

    /// Stream-encrypt a local file slice (`[base_offset, base_offset + valid_bytes)`) in
    /// 64 KiB AES-256-GCM chunks directly into `<remote_folder>/meta/<remote_name>` via
    /// 16 MiB resumable upload (zero extra local temp disk space required).
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_encrypted_meta_stream(
        &self,
        local_path: &Path,
        base_offset: u64,
        remote_name: &str,
        zone_id_tag: u32,
        generation: u64,
        valid_bytes: u64,
        master_key: &MasterKey,
        max_upload_mibs: f64,
    ) -> Result<UploadedObject> {
        let num_chunks = valid_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64).max(1);
        let encrypted_total = num_chunks * (CRYPTO_CHUNK_CIPHER as u64);
        let meta_folder = self.ensure_meta_folder().await?;
        let existing_id = self.find_meta_file(remote_name).await?.map(|e| e.id);
        if existing_id.is_none() {
            self.pace_create().await;
        }
        let upload_uri = self
            .with_retry("init_meta_stream", || {
                let meta_folder = meta_folder.clone();
                let remote_name = remote_name.to_string();
                let existing = existing_id.clone();
                async move {
                    let token = self.bearer_token().await?;
                    let req = if let Some(fid) = existing {
                        self.http
                            .patch(format!("{DRIVE_UPLOAD_BASE}/{fid}"))
                            .bearer_auth(&token)
                            .query(&[
                                ("uploadType", "resumable"),
                                ("fields", "id,name,md5Checksum,size"),
                            ])
                            .header("X-Upload-Content-Type", "application/octet-stream")
                            .header("X-Upload-Content-Length", encrypted_total.to_string())
                            .json(&serde_json::json!({ "name": remote_name }))
                    } else {
                        self.http
                            .post(DRIVE_UPLOAD_BASE)
                            .bearer_auth(&token)
                            .query(&[
                                ("uploadType", "resumable"),
                                ("fields", "id,name,md5Checksum,size"),
                            ])
                            .header("X-Upload-Content-Type", "application/octet-stream")
                            .header("X-Upload-Content-Length", encrypted_total.to_string())
                            .json(&serde_json::json!({
                                "name": remote_name,
                                "parents": [meta_folder],
                            }))
                    };
                    let resp = self.check_status(req.send().await?).await?;
                    let loc = resp
                        .headers()
                        .get(header::LOCATION)
                        .ok_or_else(|| anyhow!("missing Location header for meta stream"))?
                        .to_str()?
                        .to_string();
                    Ok(loc)
                }
            })
            .await?;

        let zone_cipher = master_key.zone_cipher(true, zone_id_tag, generation);
        let mut md5 = Md5::new();
        let mut src = File::open(local_path)
            .with_context(|| format!("failed to open {}", local_path.display()))?;
        let file_len = src.metadata()?.len();

        let mut plain_buf = vec![0u8; CRYPTO_CHUNK_PLAIN];
        let mut pending_ct = Vec::with_capacity(UPLOAD_CHUNK_SIZE + CRYPTO_CHUNK_CIPHER);
        let mut next_chunk_idx: u64 = 0;
        let mut sent_offset: u64 = 0;
        let mut final_entry: Option<DriveFileEntry> = None;

        while sent_offset < encrypted_total {
            while pending_ct.len() < UPLOAD_CHUNK_SIZE && next_chunk_idx < num_chunks {
                let plain_off = next_chunk_idx * (CRYPTO_CHUNK_PLAIN as u64);
                let file_off = base_offset.saturating_add(plain_off);
                plain_buf.fill(0);
                if plain_off < valid_bytes && file_off < file_len {
                    let avail = valid_bytes
                        .saturating_sub(plain_off)
                        .min(file_len.saturating_sub(file_off));
                    let to_read = (avail as usize).min(CRYPTO_CHUNK_PLAIN);
                    src.seek(SeekFrom::Start(file_off))?;
                    src.read_exact(&mut plain_buf[..to_read])?;
                }
                zone_cipher.encrypt_chunk(next_chunk_idx as u32, &plain_buf, &mut pending_ct)?;
                next_chunk_idx += 1;
            }
            let is_last = next_chunk_idx >= num_chunks && pending_ct.len() <= UPLOAD_CHUNK_SIZE;
            let send_len = if is_last { pending_ct.len() } else { UPLOAD_CHUNK_SIZE };
            let slice: Vec<u8> = pending_ct.drain(..send_len).collect();
            md5.update(&slice);
            let range_start = sent_offset;

            let t0 = Instant::now();
            let entry = match self
                .put_resumable_chunk_with_timeout(
                    "put_meta_stream_chunk",
                    &upload_uri,
                    range_start,
                    encrypted_total,
                    &slice,
                    UPLOAD_CHUNK_TIMEOUT,
                    &|| false,
                )
                .await?
            {
                ChunkPutOutcome::Aborted => unreachable!(),
                ChunkPutOutcome::Committed(e) => e,
            };
            sent_offset += slice.len() as u64;
            if let Some(e) = entry {
                final_entry = Some(e);
            }
            if max_upload_mibs > 0.0 {
                let target_secs = (slice.len() as f64) / (max_upload_mibs * 1024.0 * 1024.0);
                let elapsed = t0.elapsed().as_secs_f64();
                if target_secs > elapsed {
                    tokio::time::sleep(Duration::from_secs_f64(target_secs - elapsed)).await;
                }
            }
        }

        let entry = final_entry.ok_or_else(|| anyhow!("meta stream upload missing final response"))?;
        let local_md5 = hex::encode(md5.finalize());
        if let Some(ref remote_md5) = entry.md5_checksum {
            if !remote_md5.eq_ignore_ascii_case(&local_md5) {
                let _ = self.delete_file(&entry.id).await;
                bail!("MD5 mismatch on migration part {remote_name}: local={local_md5} remote={remote_md5}");
            }
        }
        Ok(UploadedObject {
            file_id: entry.id,
            md5_hex: local_md5,
            encrypted_size: encrypted_total,
        })
    }

    /// Download and stream-decrypt a chunk-encrypted migration file from Google Drive
    /// directly to `dst_path`, truncating/extending to `final_file_len` and calling `sync_all()`.
    pub async fn download_encrypted_meta_stream(
        &self,
        file_id: &str,
        zone_id_tag: u32,
        generation: u64,
        valid_bytes: u64,
        final_file_len: u64,
        dst_path: &Path,
        master_key: &MasterKey,
    ) -> Result<()> {
        use std::io::Write;
        let num_chunks = valid_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64).max(1);
        let zc = master_key.zone_cipher(true, zone_id_tag, generation);
        let tmp_path = dst_path.with_extension("restore_tmp");
        if let Some(parent) = tmp_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;

        // Fetch in 8 MiB batches (128 chunks) for fast HTTP/2 throughput & bounded RAM
        const BATCH_CHUNKS: u64 = 128;
        let mut chunk_idx = 0u64;
        let mut written_plain = 0u64;
        while chunk_idx < num_chunks {
            let take = (num_chunks - chunk_idx).min(BATCH_CHUNKS);
            let c_start = chunk_idx * (CRYPTO_CHUNK_CIPHER as u64);
            let c_end_incl = (chunk_idx + take) * (CRYPTO_CHUNK_CIPHER as u64) - 1;
            let ciphertext = self.range_get(file_id, c_start, c_end_incl).await?;
            let mut plain_batch = Vec::with_capacity((take as usize) * CRYPTO_CHUNK_PLAIN);
            for i in 0..take {
                let off = (i as usize) * CRYPTO_CHUNK_CIPHER;
                zc.decrypt_chunk(
                    (chunk_idx + i) as u32,
                    &ciphertext[off..off + CRYPTO_CHUNK_CIPHER],
                    &mut plain_batch,
                )?;
            }
            let rem_valid = valid_bytes.saturating_sub(written_plain) as usize;
            let to_write = plain_batch.len().min(rem_valid);
            if to_write > 0 {
                out_file.write_all(&plain_batch[..to_write])?;
                written_plain += to_write as u64;
            }
            chunk_idx += take;
        }
        if final_file_len > written_plain {
            out_file.set_len(final_file_len)?;
        }
        out_file.sync_all()?;
        drop(out_file);
        fs::rename(&tmp_path, dst_path)?;
        Ok(())
    }

    /// Download and stream-decrypt a chunk-encrypted migration file from Google Drive
    /// directly into an existing preallocated file (`dst_path`) starting at `base_offset`,
    /// writing `valid_bytes` and calling `sync_data()`.
    #[allow(clippy::too_many_arguments)]
    pub async fn download_encrypted_meta_stream_at(
        &self,
        file_id: &str,
        zone_id_tag: u32,
        generation: u64,
        valid_bytes: u64,
        dst_path: &Path,
        base_offset: u64,
        master_key: &MasterKey,
    ) -> Result<()> {
        use std::os::unix::fs::FileExt;
        let num_chunks = valid_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64).max(1);
        let zc = master_key.zone_cipher(true, zone_id_tag, generation);
        let out_file = fs::OpenOptions::new().write(true).open(dst_path).with_context(|| {
            format!(
                "failed to open preallocated staging file {} for restore",
                dst_path.display()
            )
        })?;

        const BATCH_CHUNKS: u64 = 128;
        let mut chunk_idx = 0u64;
        let mut written_plain = 0u64;
        while chunk_idx < num_chunks {
            let take = (num_chunks - chunk_idx).min(BATCH_CHUNKS);
            let c_start = chunk_idx * (CRYPTO_CHUNK_CIPHER as u64);
            let c_end_incl = (chunk_idx + take) * (CRYPTO_CHUNK_CIPHER as u64) - 1;
            let ciphertext = self.range_get(file_id, c_start, c_end_incl).await?;
            let mut plain_batch = Vec::with_capacity((take as usize) * CRYPTO_CHUNK_PLAIN);
            for i in 0..take {
                let off = (i as usize) * CRYPTO_CHUNK_CIPHER;
                zc.decrypt_chunk(
                    (chunk_idx + i) as u32,
                    &ciphertext[off..off + CRYPTO_CHUNK_CIPHER],
                    &mut plain_batch,
                )?;
            }
            let rem_valid = valid_bytes.saturating_sub(written_plain) as usize;
            let to_write = plain_batch.len().min(rem_valid);
            if to_write > 0 {
                out_file.write_all_at(&plain_batch[..to_write], base_offset + written_plain)?;
                written_plain += to_write as u64;
            }
            chunk_idx += take;
        }
        out_file.sync_data()?;
        Ok(())
    }

    /// Permanently delete a Google Drive file (bypassing Trash). 404 is treated as success.
    pub async fn delete_file(&self, file_id: &str) -> Result<()> {
        self.with_retry("delete_file", || {
            let fid = file_id.to_string();
            async move {
                let token = self.bearer_token().await?;
                let resp = self
                    .http
                    .delete(format!("{DRIVE_API_BASE}/files/{fid}"))
                    .bearer_auth(&token)
                    .send()
                    .await?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(());
                }
                let _ = self.check_status(resp).await?;
                Ok(())
            }
        })
        .await
    }

    /// Query Google Drive's resumable upload session to learn the exact next expected byte
    /// offset after a chunk PUT timeout or transient connection drop.
    async fn query_resumable_offset(
        &self,
        upload_uri: &str,
        encrypted_total: u64,
    ) -> Result<ResumableProbe> {
        let resp = self
            .http
            .put(upload_uri)
            .timeout(RESUMABLE_STATUS_TIMEOUT)
            .header(header::CONTENT_LENGTH, 0)
            .header(header::CONTENT_RANGE, format!("bytes */{encrypted_total}"))
            .send()
            .await?;
        let st = resp.status();
        if st.is_success() {
            let entry: DriveFileEntry = resp.json().await?;
            return Ok(ResumableProbe::Done(entry));
        }
        if st == StatusCode::PERMANENT_REDIRECT || st.as_u16() == 308 {
            let next_off = resp
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_resumable_range_end)
                .map(|end| end.saturating_add(1))
                .unwrap_or(0);
            return Ok(ResumableProbe::NextOffset(next_off));
        }
        if st == StatusCode::NOT_FOUND || st == StatusCode::GONE {
            return Ok(ResumableProbe::RestartSession);
        }
        let body = resp.text().await.unwrap_or_default();
        bail!("resumable offset probe failed ({st}): {body}");
    }

    /// Upload a single resumable chunk `[range_start, range_start + slice.len())` with an
    /// explicit per-chunk timeout, abort awareness, `308` partial-Range resumption, and
    /// `bytes */total` server-offset probing after timeouts/resets.
    #[allow(clippy::too_many_arguments)]
    async fn put_resumable_chunk_with_timeout<A>(
        &self,
        op: &str,
        upload_uri: &str,
        range_start: u64,
        encrypted_total: u64,
        slice: &[u8],
        chunk_timeout: Duration,
        abort_check: &A,
    ) -> Result<ChunkPutOutcome>
    where
        A: Fn() -> bool,
    {
        if slice.is_empty() {
            return Ok(ChunkPutOutcome::Committed(None));
        }
        let range_end = range_start + (slice.len() as u64) - 1;
        let mut cur_offset = range_start;
        let mut backoff_ms = 500u64;
        let mut attempt = 0u32;
        let mut partial_steps = 0u32;

        loop {
            if abort_check() {
                return Ok(ChunkPutOutcome::Aborted);
            }
            let rel = (cur_offset - range_start) as usize;
            let body = slice[rel..].to_vec();
            let content_range = format!("bytes {cur_offset}-{range_end}/{encrypted_total}");

            let req_res = self
                .http
                .put(upload_uri)
                .timeout(chunk_timeout)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_RANGE, &content_range)
                .header(header::CONTENT_LENGTH, body.len())
                .body(body)
                .send()
                .await;

            let err: anyhow::Error = match req_res {
                Ok(resp) => {
                    let st = resp.status();
                    if st == StatusCode::PERMANENT_REDIRECT || st.as_u16() == 308 {
                        if let Some(ack_end) = resp
                            .headers()
                            .get(header::RANGE)
                            .and_then(|v| v.to_str().ok())
                            .and_then(parse_resumable_range_end)
                        {
                            if ack_end >= range_end {
                                return Ok(ChunkPutOutcome::Committed(None));
                            }
                            let next_off = ack_end.saturating_add(1);
                            if next_off > cur_offset && next_off <= range_end && partial_steps < 16 {
                                debug!(
                                    "{op}: partial 308 commit ({} -> {} / {}); continuing remaining chunk tail",
                                    cur_offset, next_off, range_end
                                );
                                cur_offset = next_off;
                                partial_steps += 1;
                                continue;
                            }
                            anyhow!(
                                "RETRYABLE:308:stalled resumable Range ack_end={ack_end} expected_end={range_end}"
                            )
                        } else {
                            return Ok(ChunkPutOutcome::Committed(None));
                        }
                    } else if st == StatusCode::NOT_FOUND || st == StatusCode::GONE {
                        let body = resp.text().await.unwrap_or_default();
                        bail!("PERMANENT:{st}:resumable upload session expired: {body}");
                    } else {
                        match self.check_status(resp).await {
                            Ok(ok_resp) => match ok_resp.json::<DriveFileEntry>().await {
                                Ok(entry) => return Ok(ChunkPutOutcome::Committed(Some(entry))),
                                Err(e) => e.into(),
                            },
                            Err(e) => e,
                        }
                    }
                }
                Err(e) => e.into(),
            };

            if abort_check() {
                return Ok(ChunkPutOutcome::Aborted);
            }

            let msg = format!("{err:#}");
            if msg.contains("QUOTA_EXCEEDED:") {
                warn!("{op}: Google Drive daily quota exceeded; sleeping 30m before retry: {msg}");
                for _ in 0..1800 {
                    if abort_check() {
                        return Ok(ChunkPutOutcome::Aborted);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }

            attempt += 1;
            if !is_retryable_error(&err, &msg) || attempt >= MAX_UPLOAD_CHUNK_ATTEMPTS {
                return Err(err);
            }

            // Probe server-side committed offset before re-sending so timeouts that occurred
            // after partial or full receipt resume cleanly on a fresh TCP connection.
            match self.query_resumable_offset(upload_uri, encrypted_total).await {
                Ok(ResumableProbe::Done(entry)) => {
                    info!(
                        "{op}: resumable status probe confirmed final chunk already committed (file_id={})",
                        entry.id
                    );
                    return Ok(ChunkPutOutcome::Committed(Some(entry)));
                }
                Ok(ResumableProbe::NextOffset(next_off)) => {
                    if next_off > range_end {
                        debug!(
                            "{op}: resumable status probe confirmed chunk {range_start}-{range_end} already committed (next={next_off})"
                        );
                        return Ok(ChunkPutOutcome::Committed(None));
                    }
                    if next_off > cur_offset && next_off <= range_end {
                        info!(
                            "{op}: resumable status probe advanced chunk offset {cur_offset} -> {next_off} (of {range_end})"
                        );
                        cur_offset = next_off;
                    } else if next_off < range_start {
                        bail!(
                            "PERMANENT:resumable session offset regressed ({next_off} < {range_start}); restarting upload"
                        );
                    }
                }
                Ok(ResumableProbe::RestartSession) => {
                    bail!(
                        "PERMANENT:resumable upload session expired (404/410) during recovery probe"
                    );
                }
                Err(probe_err) => {
                    debug!("{op}: resumable offset probe failed ({probe_err:#}); retrying from {cur_offset}");
                }
            }

            let jitter = (rand::random::<u64>() % 300) + 50;
            warn!(
                "{op}: transient error (attempt {attempt}/{MAX_UPLOAD_CHUNK_ATTEMPTS}), retrying from byte {cur_offset} in {}ms: {msg}",
                backoff_ms + jitter
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms + jitter)).await;
            backoff_ms = (backoff_ms * 2).min(8_000);
        }
    }

    async fn check_status(&self, resp: reqwest::Response) -> Result<reqwest::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        if status == StatusCode::UNAUTHORIZED {
            self.invalidate_token().await;
            bail!("RETRYABLE:401:unauthorized");
        }
        let body = resp.text().await.unwrap_or_default();
        if status == StatusCode::TOO_MANY_REQUESTS
            || status.is_server_error()
            || (status == StatusCode::FORBIDDEN
                && (body.contains("RateLimitExceeded")
                    || body.contains("rateLimitExceeded")
                    || body.contains("quotaExceeded")
                    || body.contains("QuotaExceeded")))
        {
            if body.contains("uploadQuotaExceeded") || body.contains("dailyLimitExceeded") {
                bail!("QUOTA_EXCEEDED:{status}:{body}");
            }
            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::FORBIDDEN {
                self.read_limiter.penalize(4.0);
            }
            bail!("RETRYABLE:{status}:{body}");
        }
        bail!("PERMANENT:{status}:{body}");
    }

    async fn with_retry<T, F, Fut>(&self, op: &str, mut f: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let mut backoff_ms = 500u64;
        for attempt in 1..=10 {
            match f().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let msg = format!("{e:#}");
                    if msg.contains("QUOTA_EXCEEDED:") {
                        warn!("{op}: Google Drive daily quota exceeded; sleeping 30m before retry: {msg}");
                        tokio::time::sleep(Duration::from_secs(1800)).await;
                        continue;
                    }
                    if !is_retryable_error(&e, &msg) || attempt == 10 {
                        return Err(e);
                    }
                    let jitter = (rand::random::<u64>() % 300) + 50;
                    warn!(
                        "{op}: transient error (attempt {attempt}/10), retrying in {}ms: {msg}",
                        backoff_ms + jitter
                    );
                    tokio::time::sleep(Duration::from_millis(backoff_ms + jitter)).await;
                    backoff_ms = (backoff_ms * 2).min(30_000);
                }
            }
        }
        unreachable!()
    }
}

fn is_retryable_error(err: &anyhow::Error, formatted_msg: &str) -> bool {
    if formatted_msg.contains("PERMANENT:") {
        return false;
    }
    if formatted_msg.contains("RETRYABLE:") {
        return true;
    }
    for cause in err.chain() {
        if let Some(re) = cause.downcast_ref::<reqwest::Error>() {
            if re.is_timeout() || re.is_connect() || re.is_body() || re.is_decode() || re.is_request() {
                return true;
            }
        }
        if let Some(ioe) = cause.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            if matches!(
                ioe.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::TimedOut
                    | ErrorKind::Interrupted
            ) {
                return true;
            }
        }
    }
    let lower = formatted_msg.to_ascii_lowercase();
    lower.contains("error sending request")
        || lower.contains("error reading a body")
        || lower.contains("error decoding response body")
        || lower.contains("timed out")
        || lower.contains("connection reset")
        || lower.contains("connection closed")
        || lower.contains("connection aborted")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("early eof")
        || lower.contains("http2 error")
        || lower.contains("short read")
}

fn parse_rclone_section(path: &Path, section: &str) -> Result<OAuthCreds> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read rclone config at {}", path.display()))?;
    let target = format!("[{section}]");
    let mut in_section = false;
    let mut client_id = None;
    let mut client_secret = None;
    let mut token_json = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == target;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "client_id" => client_id = Some(v.to_string()),
                "client_secret" => client_secret = Some(v.to_string()),
                "token" => token_json = Some(v.to_string()),
                _ => {}
            }
        }
    }

    let client_id = client_id.ok_or_else(|| anyhow!("missing client_id in [{section}]"))?;
    let client_secret = client_secret.ok_or_else(|| anyhow!("missing client_secret in [{section}]"))?;
    let token_str = token_json.ok_or_else(|| anyhow!("missing token in [{section}]"))?;
    let tok: RcloneTokenJson = serde_json::from_str(&token_str)
        .context("failed to parse rclone OAuth token JSON")?;
    let expiry = DateTime::parse_from_rfc3339(&tok.expiry)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::<Utc>::from_timestamp(0, 0).unwrap());

    Ok(OAuthCreds {
        client_id,
        client_secret,
        refresh_token: tok.refresh_token,
        access_token: tok.access_token,
        expiry,
        conf_mtime: None,
        auth_backoff_until: None,
    })
}

#[cfg(test)]
mod tests {
    use super::ReadTokenBucket;
    use std::time::{Duration, Instant};

    #[test]
    fn token_bucket_disabled_when_zero() {
        let tb = ReadTokenBucket::new(0.0, 4.0);
        for _ in 0..100 {
            assert_eq!(tb.reserve(), Duration::ZERO);
        }
    }

    #[test]
    fn token_bucket_burst_then_smooth_spacing() {
        let tb = ReadTokenBucket::new(20.0, 3.0);
        // First 3 tokens pass immediately (burst = 3)
        assert_eq!(tb.reserve(), Duration::ZERO);
        assert_eq!(tb.reserve(), Duration::ZERO);
        assert_eq!(tb.reserve(), Duration::ZERO);

        // Next 3 tokens get strictly spaced GCRA departure delays (~50ms, ~100ms, ~150ms)
        let w1 = tb.reserve();
        let w2 = tb.reserve();
        let w3 = tb.reserve();
        assert!(w1 >= Duration::from_millis(35) && w1 <= Duration::from_millis(60), "w1={w1:?}");
        assert!(w2 >= Duration::from_millis(85) && w2 <= Duration::from_millis(110), "w2={w2:?}");
        assert!(w3 >= Duration::from_millis(135) && w3 <= Duration::from_millis(160), "w3={w3:?}");
    }

    #[tokio::test]
    async fn token_bucket_paces_sustained_rate() {
        let tb = ReadTokenBucket::new(50.0, 2.0); // 1 req / 20ms, burst 2
        let t0 = Instant::now();
        for _ in 0..6 {
            tb.acquire().await;
        }
        // 2 immediate + 4 paced at 20ms each => >= ~70ms
        let elapsed = t0.elapsed();
        assert!(elapsed >= Duration::from_millis(65), "elapsed={elapsed:?}");
        let (waits, wait_ms) = tb.stats();
        assert!(waits >= 3, "waits={waits}");
        assert!(wait_ms >= 50, "wait_ms={wait_ms}");
    }

    #[test]
    fn token_bucket_penalize_adds_bounded_delay() {
        let tb = ReadTokenBucket::new(20.0, 4.0);
        tb.penalize(6.0); // drops from 4.0 -> -2.0 => next reserve is -3.0 => 150ms
        let w = tb.reserve();
        assert!(w >= Duration::from_millis(135) && w <= Duration::from_millis(165), "w={w:?}");
    }

    #[test]
    fn retry_classifier_handles_case_and_io_body_errors() {
        use super::is_retryable_error;

        let e_reset_str = anyhow::anyhow!(
            "error decoding response body: Connection reset by peer (os error 104)"
        );
        assert!(is_retryable_error(&e_reset_str, &format!("{e_reset_str:#}")));

        let e_reset_io: anyhow::Error =
            std::io::Error::from_raw_os_error(libc::ECONNRESET).into();
        assert!(is_retryable_error(&e_reset_io, &format!("{e_reset_io:#}")));

        let e_pipe = anyhow::anyhow!("Broken pipe (os error 32)");
        assert!(is_retryable_error(&e_pipe, &format!("{e_pipe:#}")));

        let e_short = anyhow::anyhow!("range_get short read on abc: expected 65536, got 1234");
        assert!(is_retryable_error(&e_short, &format!("{e_short:#}")));

        let e_503 = anyhow::anyhow!("RETRYABLE:503 Service Unavailable: backendError");
        assert!(is_retryable_error(&e_503, &format!("{e_503:#}")));

        let e_404 = anyhow::anyhow!("PERMANENT:404 Not Found: File not found");
        assert!(!is_retryable_error(&e_404, &format!("{e_404:#}")));

        let e_400 = anyhow::anyhow!("PERMANENT:400 Bad Request: invalid");
        assert!(!is_retryable_error(&e_400, &format!("{e_400:#}")));
    }

    #[test]
    fn parses_resumable_range_end_headers() {
        use super::{parse_resumable_range_end, UPLOAD_CHUNK_TIMEOUT};
        assert_eq!(UPLOAD_CHUNK_TIMEOUT, Duration::from_secs(60));
        assert_eq!(parse_resumable_range_end("bytes=0-16777215"), Some(16_777_215));
        assert_eq!(parse_resumable_range_end("bytes=0-0"), Some(0));
        assert_eq!(parse_resumable_range_end(" bytes=0-262143 "), Some(262_143));
        assert_eq!(parse_resumable_range_end("bytes=10-20"), None);
        assert_eq!(parse_resumable_range_end("invalid"), None);
    }

    #[tokio::test]
    async fn put_resumable_chunk_recovers_after_timeout_via_offset_probe() {
        use super::{ChunkPutOutcome, GDriveClient};
        use crate::state::StateStore;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "ugz_gdrive_probe_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let rc = dir.join("rclone.conf");
        std::fs::write(
            &rc,
            "[gdrive]\ntype = drive\nclient_id = cid\nclient_secret = csec\ntoken = {\"access_token\":\"tok\",\"token_type\":\"Bearer\",\"refresh_token\":\"rtok\",\"expiry\":\"2099-01-01T00:00:00Z\"}\n",
        )
        .unwrap();
        let state = Arc::new(StateStore::open(&dir).unwrap());
        let client = GDriveClient::from_rclone_conf(&rc, "gdrive", "test", 10, 0.0, 4.0, state)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let step = Arc::new(AtomicUsize::new(0));
        let step_srv = Arc::clone(&step);

        // Simulated Google Drive resumable endpoint:
        // Req 1 (PUT bytes 0-1023/1024): stalls silently to trigger chunk_timeout (150ms)
        // Req 2 (PUT Content-Range: bytes */1024): replies 308 Range: bytes=0-511 (half received!)
        // Req 3 (PUT bytes 512-1023/1024): verifies exact resumed Content-Range & replies 200 JSON
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let n = step_srv.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = vec![0u8; 4096];
                let r = sock.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..r]).to_string();
                match n {
                    0 => {
                        assert!(req_str.contains("content-range: bytes 0-1023/1024")
                            || req_str.contains("Content-Range: bytes 0-1023/1024"));
                        // Stall longer than the 150ms test chunk_timeout
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                    1 => {
                        assert!(req_str.to_ascii_lowercase().contains("content-range: bytes */1024"));
                        let resp = "HTTP/1.1 308 Resume Incomplete\r\nRange: bytes=0-511\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    2 => {
                        assert!(
                            req_str
                                .to_ascii_lowercase()
                                .contains("content-range: bytes 512-1023/1024"),
                            "expected resumed range 512-1023, got: {req_str}"
                        );
                        let body = r#"{"id":"fid_resumed","name":"z_test.enc","md5Checksum":"abc","size":"1024"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    _ => unreachable!(),
                }
            }
        });

        let payload = vec![0x42u8; 1024];
        let uri = format!("http://{addr}/upload");
        let outcome = client
            .put_resumable_chunk_with_timeout(
                "test_chunk",
                &uri,
                0,
                1024,
                &payload,
                Duration::from_millis(150),
                &|| false,
            )
            .await
            .unwrap();
        match outcome {
            ChunkPutOutcome::Committed(Some(entry)) => assert_eq!(entry.id, "fid_resumed"),
            other => panic!("expected Committed(Some), got {other:?}"),
        }
        server.await.unwrap();
        assert_eq!(step.load(Ordering::SeqCst), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rclone_conf_hot_reloads_on_mtime_change() {
        use super::GDriveClient;
        use crate::state::StateStore;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "ublk-gdrive-hotreload-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rc = dir.join("rclone.conf");
        std::fs::write(
            &rc,
            "[gdrive]\ntype = drive\nclient_id = cid\nclient_secret = csec\ntoken = {\"access_token\":\"old_tok\",\"token_type\":\"Bearer\",\"refresh_token\":\"old_rtok\",\"expiry\":\"2099-01-01T00:00:00Z\"}\n",
        )
        .unwrap();
        let state = Arc::new(StateStore::open(&dir).unwrap());
        let client = GDriveClient::from_rclone_conf(&rc, "gdrive", "test", 10, 0.0, 4.0, state)
            .unwrap();
        assert_eq!(client.bearer_token().await.unwrap(), "old_tok");

        // Simulate auth backoff + operator updating rclone.conf on disk
        {
            let mut g = client.oauth.lock().await;
            g.auth_backoff_until = Some(Instant::now() + Duration::from_secs(60));
            g.conf_mtime = Some(std::time::UNIX_EPOCH);
        }
        std::fs::write(
            &rc,
            "[gdrive]\ntype = drive\nclient_id = cid\nclient_secret = csec\ntoken = {\"access_token\":\"new_tok\",\"token_type\":\"Bearer\",\"refresh_token\":\"new_rtok\",\"expiry\":\"2099-01-01T00:00:00Z\"}\n",
        )
        .unwrap();

        assert_eq!(client.bearer_token().await.unwrap(), "new_tok");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
