use crate::config::{DaemonConfig, LOGICAL_BLOCK_SIZE, SECTOR_SIZE};
use crate::crypto::{
    plain_range_to_cipher_range, MasterKey, CRYPTO_CHUNK_CIPHER, CRYPTO_CHUNK_PLAIN,
};
use crate::gdrive::GDriveClient;
use crate::prefetch::{bdp_recommended_dev_readahead_mib, BbrPrefetcher};
use crate::state::{
    StateStore, StatusSnapshot, StorageState, ZoneRecord, ZONE_COND_CLOSED, ZONE_COND_EMPTY,
    ZONE_COND_EXP_OPEN, ZONE_COND_FULL, ZONE_COND_IMP_OPEN,
};
use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock};
use tracing::{debug, error, info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey {
    zone_id: u32,
    generation: u64,
    block_idx: u32,
}

struct ReadCache {
    dir: PathBuf,
    max_bytes: u64,
    cur_bytes: u64,
    entries: HashMap<CacheKey, u64>,
    order: VecDeque<CacheKey>,
}

impl ReadCache {
    fn new(dir: PathBuf, max_bytes: u64) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut cache = Self {
            dir,
            max_bytes,
            cur_bytes: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        };
        // Clear any leftover orphaned cache files on startup for clean accounting
        cache.clear_all()?;
        Ok(cache)
    }

    fn key_path(&self, key: CacheKey) -> PathBuf {
        self.dir.join(format!(
            "c_{:06x}_{:016x}_{:06x}.bin",
            key.zone_id, key.generation, key.block_idx
        ))
    }

    fn get(&mut self, key: CacheKey) -> Option<Vec<u8>> {
        if !self.entries.contains_key(&key) {
            return None;
        }
        let path = self.key_path(key);
        match fs::read(&path) {
            Ok(data) => {
                // Move to back (MRU)
                if let Some(pos) = self.order.iter().position(|k| *k == key) {
                    self.order.remove(pos);
                    self.order.push_back(key);
                }
                Some(data)
            }
            Err(_) => {
                if let Some(sz) = self.entries.remove(&key) {
                    self.cur_bytes = self.cur_bytes.saturating_sub(sz);
                }
                None
            }
        }
    }

    fn put(&mut self, key: CacheKey, data: &[u8]) {
        if self.max_bytes == 0 || (data.len() as u64) > self.max_bytes {
            return;
        }
        if let Some(old_sz) = self.entries.remove(&key) {
            self.cur_bytes = self.cur_bytes.saturating_sub(old_sz);
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
        }
        while self.cur_bytes + (data.len() as u64) > self.max_bytes {
            let Some(evict) = self.order.pop_front() else {
                break;
            };
            if let Some(sz) = self.entries.remove(&evict) {
                self.cur_bytes = self.cur_bytes.saturating_sub(sz);
                let _ = fs::remove_file(self.key_path(evict));
            }
        }
        let path = self.key_path(key);
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, data).is_ok() && fs::rename(&tmp, &path).is_ok() {
            let sz = data.len() as u64;
            self.entries.insert(key, sz);
            self.order.push_back(key);
            self.cur_bytes += sz;
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn evict_zone(&mut self, zone_id: u32) {
        let to_remove: Vec<CacheKey> = self
            .entries
            .keys()
            .copied()
            .filter(|k| k.zone_id == zone_id)
            .collect();
        for key in to_remove {
            if let Some(sz) = self.entries.remove(&key) {
                self.cur_bytes = self.cur_bytes.saturating_sub(sz);
            }
            let _ = fs::remove_file(self.key_path(key));
        }
        self.order.retain(|k| k.zone_id != zone_id);
    }

    fn clear_all(&mut self) -> Result<()> {
        if self.dir.exists() {
            for entry in fs::read_dir(&self.dir)? {
                if let Ok(e) = entry {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        self.entries.clear();
        self.order.clear();
        self.cur_bytes = 0;
        Ok(())
    }
}

pub struct ZonedBackend {
    pub cfg: DaemonConfig,
    pub state: Arc<StateStore>,
    pub gdrive: Arc<GDriveClient>,
    pub master_key: Arc<MasterKey>,
    zones: RwLock<Vec<ZoneRecord>>,
    zone_locks: Vec<AsyncMutex<()>>,
    conv_dirty: Vec<AtomicBool>,
    read_cache: AsyncMutex<ReadCache>,
    prefetcher: Arc<BbrPrefetcher>,
    inflight_reads: AsyncMutex<HashMap<CacheKey, Arc<Notify>>>,
    upload_notify: Arc<Notify>,
    delete_notify: Arc<Notify>,
    staging_freed_notify: Arc<Notify>,
    quota_throttled: AtomicBool,
    cloud_reads_total: Arc<AtomicU64>,
    cache_hits_total: AtomicU64,
    uploads_completed_total: AtomicU64,
    deletes_completed_total: AtomicU64,
    bbr_dev_readahead_mib: AtomicU64,
    shutdown: AtomicBool,
}

impl ZonedBackend {
    pub async fn new(
        cfg: DaemonConfig,
        state: Arc<StateStore>,
        gdrive: Arc<GDriveClient>,
        master_key: Arc<MasterKey>,
    ) -> Result<Arc<Self>> {
        cfg.validate()?;
        fs::create_dir_all(state.data_dir().join("conv"))?;
        fs::create_dir_all(state.data_dir().join("staging"))?;
        fs::create_dir_all(state.read_cache_dir())?;

        // Ensure all conventional zone backing files exist on local SSD (sparse or pre-sized)
        let zone_bytes = cfg.zone_size_bytes();
        for z in 0..cfg.conv_zones {
            let p = state.conv_zone_path(z);
            if !p.exists() {
                let f = OpenOptions::new().create(true).write(true).open(&p)?;
                f.set_len(zone_bytes)?;
            }
        }

        let mut zones = state.load_all_zones()?;
        if zones.len() != cfg.nr_zones as usize {
            anyhow::bail!(
                "state.db has {} zones, config expects {}",
                zones.len(),
                cfg.nr_zones
            );
        }

        // Crash recovery for open SWR zones: reconcile wp_sector from O_DIRECT staging
        // file size so we don't need a synchronous SQLite commit on every 4K/512K append.
        let zone_sectors = cfg.zone_sectors();
        let zone_bytes = cfg.zone_size_bytes();
        for z in &mut zones {
            if !z.is_conv
                && (z.cond == ZONE_COND_IMP_OPEN || z.cond == ZONE_COND_EXP_OPEN)
                && z.storage == StorageState::LocalOnly
            {
                let sp = state.staging_zone_path(z.zone_id);
                if let Ok(md) = fs::metadata(&sp) {
                    let flen = (md.len().min(zone_bytes) / LOGICAL_BLOCK_SIZE) * LOGICAL_BLOCK_SIZE;
                    let zone_start = (z.zone_id as u64) * zone_sectors;
                    let file_wp = zone_start + (flen / SECTOR_SIZE);
                    if file_wp > z.wp_sector {
                        z.wp_sector = file_wp;
                        z.valid_bytes = flen;
                        if flen == zone_bytes {
                            z.cond = ZONE_COND_FULL;
                            z.storage = StorageState::StagingPendingUpload;
                        }
                        let _ = state.update_zone(z);
                        info!(
                            "reconciled open SWR zone {} from staging file: valid={} KiB cond={}",
                            z.zone_id,
                            z.valid_bytes / 1024,
                            z.cond
                        );
                    }
                }
            }
        }

        let mut zone_locks = Vec::with_capacity(cfg.nr_zones as usize);
        for _ in 0..cfg.nr_zones {
            zone_locks.push(AsyncMutex::new(()));
        }
        let mut conv_dirty = Vec::with_capacity(cfg.conv_zones as usize);
        for _ in 0..cfg.conv_zones {
            conv_dirty.push(AtomicBool::new(false));
        }

        let read_cache = ReadCache::new(state.read_cache_dir(), cfg.read_cache_bytes())?;

        // Verify Google Drive connectivity & create folder layout upfront
        gdrive
            .ensure_layout()
            .await
            .context("failed to initialize Google Drive remote folder layout")?;

        let cloud_reads_total = Arc::new(AtomicU64::new(0));
        let prefetcher = BbrPrefetcher::new(
            cfg.prefetch_ram_mib,
            Arc::clone(&gdrive),
            Arc::clone(&master_key),
            Arc::clone(&cloud_reads_total),
        );

        let backend = Arc::new(Self {
            cfg,
            state,
            gdrive,
            master_key,
            zones: RwLock::new(zones),
            zone_locks,
            conv_dirty,
            read_cache: AsyncMutex::new(read_cache),
            prefetcher,
            inflight_reads: AsyncMutex::new(HashMap::new()),
            upload_notify: Arc::new(Notify::new()),
            delete_notify: Arc::new(Notify::new()),
            staging_freed_notify: Arc::new(Notify::new()),
            quota_throttled: AtomicBool::new(false),
            cloud_reads_total,
            cache_hits_total: AtomicU64::new(0),
            uploads_completed_total: AtomicU64::new(0),
            deletes_completed_total: AtomicU64::new(0),
            bbr_dev_readahead_mib: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
        });

        Ok(backend)
    }

    pub fn spawn_background_workers(self: &Arc<Self>, status_file: PathBuf, dev_id: u32) {
        let b1 = Arc::clone(self);
        tokio::spawn(async move {
            b1.uploader_loop().await;
        });
        let b2 = Arc::clone(self);
        tokio::spawn(async move {
            b2.deleter_loop().await;
        });
        let b3 = Arc::clone(self);
        tokio::spawn(async move {
            b3.conv_backup_and_status_loop(status_file, dev_id).await;
        });
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.upload_notify.notify_waiters();
        self.delete_notify.notify_waiters();
        self.staging_freed_notify.notify_waiters();
    }

    pub async fn report_zones(&self, start_sector: u64, max_zones: u32) -> Vec<ZoneRecord> {
        let zone_sectors = self.cfg.zone_sectors();
        let first_zone = (start_sector / zone_sectors) as usize;
        let zones = self.zones.read().await;
        if first_zone >= zones.len() {
            return Vec::new();
        }
        let end = (first_zone + max_zones as usize).min(zones.len());
        zones[first_zone..end].to_vec()
    }

    pub async fn handle_read(&self, start_sector: u64, nr_sectors: u32) -> std::result::Result<Vec<u8>, i32> {
        let total_bytes = (nr_sectors as usize) * (SECTOR_SIZE as usize);
        if total_bytes == 0 {
            return Ok(Vec::new());
        }
        let zone_sectors = self.cfg.zone_sectors();
        let mut out = vec![0u8; total_bytes];
        let mut cur_sector = start_sector;
        let mut out_off = 0usize;
        let mut rem_sectors = nr_sectors as u64;

        while rem_sectors > 0 {
            let zone_id = (cur_sector / zone_sectors) as u32;
            if zone_id >= self.cfg.nr_zones {
                return Err(libc::EIO);
            }
            let zone_start = (zone_id as u64) * zone_sectors;
            let in_zone_sectors = cur_sector - zone_start;
            let take_sectors = rem_sectors.min(zone_sectors - in_zone_sectors);
            let take_bytes = (take_sectors * SECTOR_SIZE) as usize;
            let in_zone_off = in_zone_sectors * SECTOR_SIZE;

            self.read_within_zone(
                zone_id,
                in_zone_off,
                &mut out[out_off..out_off + take_bytes],
            )
            .await?;

            cur_sector += take_sectors;
            out_off += take_bytes;
            rem_sectors -= take_sectors;
        }
        Ok(out)
    }

    async fn read_within_zone(
        &self,
        zone_id: u32,
        offset: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), i32> {
        let rec = {
            let zones = self.zones.read().await;
            zones[zone_id as usize].clone()
        };

        // 1. Conventional zone -> local SSD file
        if rec.is_conv {
            let path = self.state.conv_zone_path(zone_id);
            let dst_len = dst.len();
            let buf = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                let f = File::open(&path)?;
                let mut b = vec![0u8; dst_len];
                f.read_exact_at(&mut b, offset)?;
                Ok(b)
            })
            .await
            .map_err(|_| libc::EIO)?
            .map_err(|e| {
                error!("conv read error zone {zone_id} off {offset}: {e:#}");
                libc::EIO
            })?;
            dst.copy_from_slice(&buf);
            return Ok(());
        }

        // 2. Empty zone or read entirely beyond valid written data -> zeros
        let valid_bytes = if rec.cond == ZONE_COND_FULL {
            rec.valid_bytes
        } else {
            StateStore::valid_bytes_from_wp(&self.cfg, zone_id, rec.wp_sector)
        };
        if valid_bytes == 0 || offset >= valid_bytes {
            dst.fill(0);
            return Ok(());
        }

        // Split into valid prefix + zero-filled tail (if reading across valid_bytes)
        let valid_take = ((valid_bytes - offset) as usize).min(dst.len());
        if valid_take < dst.len() {
            dst[valid_take..].fill(0);
        }
        let valid_slice = &mut dst[..valid_take];

        // 3. Local staging file present (Open / Closed / PendingUpload)
        if rec.storage != StorageState::CloudCommitted {
            let staging_path = self.state.staging_zone_path(zone_id);
            if staging_path.exists() {
                let len = valid_slice.len();
                let res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                    let f = File::open(&staging_path)?;
                    let flen = f.metadata()?.len();
                    let mut b = vec![0u8; len];
                    if offset < flen {
                        let readable = ((flen - offset) as usize).min(len);
                        f.read_exact_at(&mut b[..readable], offset)?;
                    }
                    Ok(b)
                })
                .await
                .map_err(|_| libc::EIO)?;
                if let Ok(b) = res {
                    valid_slice.copy_from_slice(&b);
                    return Ok(());
                }
            }
            // Re-check record in case uploader just finished committing & unlinked staging
            let rec2 = {
                let zones = self.zones.read().await;
                zones[zone_id as usize].clone()
            };
            if rec2.storage != StorageState::CloudCommitted {
                error!(
                    "staging file missing for non-committed zone {} (storage={:?})",
                    zone_id, rec2.storage
                );
                return Err(libc::EIO);
            }
            return self.read_cloud_committed(&rec2, offset, valid_slice).await;
        }

        // 4. Cloud-committed SWR zone -> chunked Range GET + LRU read cache + AEAD decrypt
        self.read_cloud_committed(&rec, offset, valid_slice).await
    }

    async fn read_cloud_committed(
        &self,
        rec: &ZoneRecord,
        offset: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), i32> {
        let Some(ref file_id) = rec.gdrive_file_id else {
            error!("cloud-committed zone {} missing gdrive_file_id", rec.zone_id);
            return Err(libc::EIO);
        };
        // BBR adaptive cold-read prefetch path when ublk disk read cache is disabled
        // (zero local SSD cache; bcachefs promote_target=local handles persistent hot caching)
        if self.cfg.read_cache_bytes() == 0 {
            return self
                .prefetcher
                .read_range(
                    rec.zone_id,
                    rec.generation,
                    file_id,
                    rec.valid_bytes,
                    offset,
                    dst,
                )
                .await;
        }

        let chunk_bytes = self.cfg.read_chunk_bytes() as u64;
        let max_valid_rounded = rec.valid_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64)
            * (CRYPTO_CHUNK_PLAIN as u64);

        let mut cur_off = offset;
        let mut dst_off = 0usize;
        let mut rem = dst.len();

        while rem > 0 {
            let block_idx = (cur_off / chunk_bytes) as u32;
            let block_start = (block_idx as u64) * chunk_bytes;
            let block_len = chunk_bytes.min(max_valid_rounded.saturating_sub(block_start)) as usize;
            if block_len == 0 {
                dst[dst_off..dst_off + rem].fill(0);
                break;
            }
            let in_block_off = (cur_off - block_start) as usize;
            let take = rem.min(block_len - in_block_off);

            let key = CacheKey {
                zone_id: rec.zone_id,
                generation: rec.generation,
                block_idx,
            };
            let block_data = self
                .fetch_or_cached_block(key, file_id, block_start, block_len)
                .await?;
            dst[dst_off..dst_off + take]
                .copy_from_slice(&block_data[in_block_off..in_block_off + take]);

            cur_off += take as u64;
            dst_off += take;
            rem -= take;
        }

        Ok(())
    }

    async fn fetch_or_cached_block(
        &self,
        key: CacheKey,
        file_id: &str,
        block_start: u64,
        block_len: usize,
    ) -> std::result::Result<Vec<u8>, i32> {
        loop {
            // Fast path: local LRU cache hit
            {
                let mut cache = self.read_cache.lock().await;
                if let Some(hit) = cache.get(key) {
                    self.cache_hits_total.fetch_add(1, Ordering::Relaxed);
                    return Ok(hit);
                }
            }

            // Singleflight deduplication for concurrent reads hitting the same 1 MiB block
            let existing_notify = {
                let mut inflight = self.inflight_reads.lock().await;
                if let Some(n) = inflight.get(&key) {
                    Some(Arc::clone(n))
                } else {
                    inflight.insert(key, Arc::new(Notify::new()));
                    None
                }
            };

            if let Some(notify) = existing_notify {
                notify.notified().await;
                continue;
            }

            // We own the singleflight fetch for `key`
            let fetch_res = self
                .fetch_and_decrypt_cloud_block(key, file_id, block_start, block_len)
                .await;

            // Populate cache before waking waiters
            if let Ok(ref plain) = fetch_res {
                let mut cache = self.read_cache.lock().await;
                cache.put(key, plain);
            }

            let notify = {
                let mut inflight = self.inflight_reads.lock().await;
                inflight.remove(&key)
            };
            if let Some(n) = notify {
                n.notify_waiters();
            }

            return fetch_res;
        }
    }

    async fn fetch_and_decrypt_cloud_block(
        &self,
        key: CacheKey,
        file_id: &str,
        block_start: u64,
        block_len: usize,
    ) -> std::result::Result<Vec<u8>, i32> {
        let (start_chunk, num_chunks, c_start, c_end_incl) =
            plain_range_to_cipher_range(block_start, block_len);
        let t0 = Instant::now();
        let ciphertext = self
            .gdrive
            .range_get(file_id, c_start, c_end_incl)
            .await
            .map_err(|e| {
                error!(
                    "GDrive Range GET failed zone {} gen {} file {} bytes {}-{}: {e:#}",
                    key.zone_id, key.generation, file_id, c_start, c_end_incl
                );
                libc::EIO
            })?;
        self.cloud_reads_total.fetch_add(1, Ordering::Relaxed);
        debug!(
            "GDrive Range GET zone={} block={} len={}B in {}ms",
            key.zone_id,
            key.block_idx,
            ciphertext.len(),
            t0.elapsed().as_millis()
        );

        let mk = Arc::clone(&self.master_key);
        let plain = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let zc = mk.zone_cipher(false, key.zone_id, key.generation);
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
                key.zone_id, key.generation
            );
            libc::EIO
        })?;

        Ok(plain)
    }

    /// Handle regular `WRITE` (conventional random write OR SWR write at exact WP).
    pub async fn handle_write(
        &self,
        start_sector: u64,
        data: &[u8],
        fua: bool,
    ) -> std::result::Result<(), i32> {
        if data.is_empty() {
            return Ok(());
        }
        if (data.len() as u64) % LOGICAL_BLOCK_SIZE != 0 {
            return Err(libc::EINVAL);
        }
        let nr_sectors = (data.len() as u64) / SECTOR_SIZE;
        let zone_sectors = self.cfg.zone_sectors();
        let zone_id = (start_sector / zone_sectors) as u32;
        if zone_id >= self.cfg.nr_zones {
            return Err(libc::EIO);
        }
        let zone_start = (zone_id as u64) * zone_sectors;
        let zone_end = zone_start + zone_sectors;
        if start_sector + nr_sectors > zone_end {
            // Cross-zone write is illegal on SWR; handle multi-zone only on conventional zones
            if zone_id < self.cfg.conv_zones {
                let mut cur_sec = start_sector;
                let mut off = 0usize;
                let mut rem = nr_sectors;
                while rem > 0 {
                    let zid = (cur_sec / zone_sectors) as u32;
                    if zid >= self.cfg.conv_zones {
                        return Err(libc::EINVAL);
                    }
                    let zend = ((zid as u64) + 1) * zone_sectors;
                    let take = rem.min(zend - cur_sec);
                    let take_b = (take * SECTOR_SIZE) as usize;
                    Box::pin(self.handle_write(cur_sec, &data[off..off + take_b], fua)).await?;
                    cur_sec += take;
                    off += take_b;
                    rem -= take;
                }
                return Ok(());
            }
            return Err(libc::EINVAL);
        }

        let _zlock = self.zone_locks[zone_id as usize].lock().await;
        let mut rec = {
            let zones = self.zones.read().await;
            zones[zone_id as usize].clone()
        };

        if rec.is_conv {
            let path = self.state.conv_zone_path(zone_id);
            let offset = (start_sector - zone_start) * SECTOR_SIZE;
            let bytes = data.to_vec();
            tokio::task::spawn_blocking(move || -> Result<()> {
                write_at_odirect(&path, offset, &bytes, fua, false)
            })
            .await
            .map_err(|_| libc::EIO)?
            .map_err(|e| {
                error!("conv write error zone {zone_id}: {e:#}");
                libc::EIO
            })?;
            self.conv_dirty[zone_id as usize].store(true, Ordering::Release);
            return Ok(());
        }

        // SWR zone: enforce exact sequential write pointer
        if rec.cond == ZONE_COND_FULL || start_sector != rec.wp_sector {
            warn!(
                "unaligned SWR write on zone {}: req_sector={} wp={} cond={}",
                zone_id, start_sector, rec.wp_sector, rec.cond
            );
            return Err(libc::EIO);
        }

        self.write_swr_locked(&mut rec, data, fua).await?;
        Ok(())
    }

    /// Handle `REQ_OP_ZONE_APPEND`: allocate at zone's current WP and return written start sector.
    pub async fn handle_zone_append(
        &self,
        zone_start_sector: u64,
        data: &[u8],
        fua: bool,
    ) -> std::result::Result<u64, i32> {
        if data.is_empty() || (data.len() as u64) % LOGICAL_BLOCK_SIZE != 0 {
            return Err(libc::EINVAL);
        }
        let zone_sectors = self.cfg.zone_sectors();
        let zone_id = (zone_start_sector / zone_sectors) as u32;
        if zone_id >= self.cfg.nr_zones || zone_id < self.cfg.conv_zones {
            return Err(libc::EINVAL);
        }
        let _zlock = self.zone_locks[zone_id as usize].lock().await;
        let mut rec = {
            let zones = self.zones.read().await;
            zones[zone_id as usize].clone()
        };
        if rec.cond == ZONE_COND_FULL {
            return Err(libc::EIO);
        }
        let alloc_sector = rec.wp_sector;
        let nr_sectors = (data.len() as u64) / SECTOR_SIZE;
        let zone_end = ((zone_id as u64) + 1) * zone_sectors;
        if alloc_sector + nr_sectors > zone_end {
            return Err(libc::EIO);
        }
        self.write_swr_locked(&mut rec, data, fua).await?;
        Ok(alloc_sector)
    }

    /// Handle `REQ_OP_WRITE_ZEROES` (used by bcachefs `PadSub` zero-padding).
    pub async fn handle_write_zeroes(
        &self,
        start_sector: u64,
        nr_sectors: u32,
        fua: bool,
    ) -> std::result::Result<(), i32> {
        let len = (nr_sectors as usize) * (SECTOR_SIZE as usize);
        if len == 0 {
            return Ok(());
        }
        let zeros = vec![0u8; len];
        self.handle_write(start_sector, &zeros, fua).await
    }

    async fn write_swr_locked(
        &self,
        rec: &mut ZoneRecord,
        data: &[u8],
        fua: bool,
    ) -> std::result::Result<(), i32> {
        let zone_id = rec.zone_id;
        let zone_sectors = self.cfg.zone_sectors();
        let zone_start = (zone_id as u64) * zone_sectors;
        let zone_end = zone_start + zone_sectors;
        let nr_sectors = (data.len() as u64) / SECTOR_SIZE;

        // If transitioning from Empty, enforce staging capacity backpressure so local disk cannot fill up
        if rec.cond == ZONE_COND_EMPTY {
            self.wait_for_staging_budget().await?;
        }

        // Enforce open/active zone limits (check before opening)
        if rec.cond == ZONE_COND_EMPTY || rec.cond == ZONE_COND_CLOSED {
            let (open_cnt, active_cnt) = {
                let zones = self.zones.read().await;
                let mut o = 0u32;
                let mut a = 0u32;
                for z in zones.iter().skip(self.cfg.conv_zones as usize) {
                    if z.cond == ZONE_COND_IMP_OPEN || z.cond == ZONE_COND_EXP_OPEN {
                        o += 1;
                        a += 1;
                    } else if z.cond == ZONE_COND_CLOSED {
                        a += 1;
                    }
                }
                (o, a)
            };
            if open_cnt >= self.cfg.max_open_zones {
                warn!("max_open_zones ({}) reached on zone {}", self.cfg.max_open_zones, zone_id);
                return Err(libc::ETOOMANYREFS);
            }
            if rec.cond == ZONE_COND_EMPTY && active_cnt >= self.cfg.max_active_zones {
                warn!("max_active_zones ({}) reached on zone {}", self.cfg.max_active_zones, zone_id);
                return Err(libc::ETOOMANYREFS);
            }
        }

        let staging_path = self.state.staging_zone_path(zone_id);
        let in_zone_off = (rec.wp_sector - zone_start) * SECTOR_SIZE;
        let new_wp = rec.wp_sector + nr_sectors;
        let becomes_full = new_wp == zone_end;
        let was_empty_or_closed = rec.cond == ZONE_COND_EMPTY || rec.cond == ZONE_COND_CLOSED;
        let bytes = data.to_vec();

        tokio::task::spawn_blocking(move || -> Result<()> {
            // Use O_DIRECT to bypass host ext4 page cache and eliminate
            // balance_dirty_pages() deadlock when bcachefs writes back heavily.
            write_at_odirect(&staging_path, in_zone_off, &bytes, fua || becomes_full, true)
        })
        .await
        .map_err(|_| libc::EIO)?
        .map_err(|e| {
            error!("staging write error zone {zone_id}: {e:#}");
            libc::EIO
        })?;

        rec.wp_sector = new_wp;
        rec.valid_bytes = (new_wp - zone_start) * SECTOR_SIZE;
        if becomes_full {
            rec.cond = ZONE_COND_FULL;
            rec.storage = StorageState::StagingPendingUpload;
        } else if was_empty_or_closed {
            rec.cond = ZONE_COND_IMP_OPEN;
        }

        // Persist SQLite on zone lifecycle transitions (Empty/Closed->Open, Full);
        // intermediate appends are crash-recovered from the O_DIRECT staging file length.
        if was_empty_or_closed || becomes_full {
            self.state.update_zone(rec).map_err(|e| {
                error!("SQLite update failed zone {zone_id}: {e:#}");
                libc::EIO
            })?;
        }
        {
            let mut zones = self.zones.write().await;
            zones[zone_id as usize] = rec.clone();
        }
        if becomes_full {
            info!(
                "SWR zone {} reached FULL ({} MiB), queued for encrypted Google Drive upload",
                zone_id,
                rec.valid_bytes / (1024 * 1024)
            );
            self.upload_notify.notify_one();
        }
        Ok(())
    }

    pub async fn handle_flush(&self) -> std::result::Result<(), i32> {
        let conv_dir = self.state.data_dir().join("conv");
        let staging_dir = self.state.data_dir().join("staging");
        tokio::task::spawn_blocking(move || -> Result<()> {
            for dir in [&conv_dir, &staging_dir] {
                if let Ok(rd) = fs::read_dir(dir) {
                    for entry in rd.flatten() {
                        if let Ok(f) = OpenOptions::new().write(true).open(entry.path()) {
                            let _ = f.sync_data();
                        }
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| libc::EIO)?
        .map_err(|_| libc::EIO)?;
        Ok(())
    }

    pub async fn handle_zone_open(&self, start_sector: u64) -> std::result::Result<(), i32> {
        let zone_id = (start_sector / self.cfg.zone_sectors()) as u32;
        if zone_id >= self.cfg.nr_zones || zone_id < self.cfg.conv_zones {
            return Err(libc::EINVAL);
        }
        let _zlock = self.zone_locks[zone_id as usize].lock().await;
        let mut rec = {
            let zones = self.zones.read().await;
            zones[zone_id as usize].clone()
        };
        if rec.cond == ZONE_COND_FULL {
            return Ok(());
        }
        if rec.cond == ZONE_COND_EMPTY || rec.cond == ZONE_COND_CLOSED {
            rec.cond = ZONE_COND_EXP_OPEN;
            self.state.update_zone(&rec).map_err(|_| libc::EIO)?;
            let mut zones = self.zones.write().await;
            zones[zone_id as usize] = rec;
        }
        Ok(())
    }

    pub async fn handle_zone_close(&self, start_sector: u64) -> std::result::Result<(), i32> {
        let zone_id = (start_sector / self.cfg.zone_sectors()) as u32;
        if zone_id >= self.cfg.nr_zones || zone_id < self.cfg.conv_zones {
            return Err(libc::EINVAL);
        }
        let _zlock = self.zone_locks[zone_id as usize].lock().await;
        let mut rec = {
            let zones = self.zones.read().await;
            zones[zone_id as usize].clone()
        };
        if rec.cond == ZONE_COND_IMP_OPEN || rec.cond == ZONE_COND_EXP_OPEN {
            let zone_start = (zone_id as u64) * self.cfg.zone_sectors();
            rec.cond = if rec.wp_sector == zone_start {
                ZONE_COND_EMPTY
            } else {
                ZONE_COND_CLOSED
            };
            self.state.update_zone(&rec).map_err(|_| libc::EIO)?;
            let mut zones = self.zones.write().await;
            zones[zone_id as usize] = rec;
        }
        Ok(())
    }

    pub async fn handle_zone_finish(&self, start_sector: u64) -> std::result::Result<(), i32> {
        let zone_sectors = self.cfg.zone_sectors();
        let zone_id = (start_sector / zone_sectors) as u32;
        if zone_id >= self.cfg.nr_zones || zone_id < self.cfg.conv_zones {
            return Err(libc::EINVAL);
        }
        let _zlock = self.zone_locks[zone_id as usize].lock().await;
        let mut rec = {
            let zones = self.zones.read().await;
            zones[zone_id as usize].clone()
        };
        if rec.cond == ZONE_COND_FULL {
            return Ok(());
        }
        let zone_start = (zone_id as u64) * zone_sectors;
        let zone_end = zone_start + zone_sectors;
        let valid_bytes = (rec.wp_sector.saturating_sub(zone_start)) * SECTOR_SIZE;

        rec.wp_sector = zone_end;
        rec.cond = ZONE_COND_FULL;
        rec.valid_bytes = valid_bytes;

        if valid_bytes > 0 {
            let staging_path = self.state.staging_zone_path(zone_id);
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(f) = OpenOptions::new().write(true).open(&staging_path) {
                    let _ = f.sync_data();
                }
            })
            .await;
            rec.storage = StorageState::StagingPendingUpload;
        } else {
            // Empty zone finished directly: no bytes to upload to GDrive!
            rec.storage = StorageState::LocalOnly;
        }

        self.state.update_zone(&rec).map_err(|_| libc::EIO)?;
        {
            let mut zones = self.zones.write().await;
            zones[zone_id as usize] = rec;
        }
        if valid_bytes > 0 {
            info!(
                "SWR zone {} FINISHED early (valid={} MiB), queued for encrypted Google Drive upload",
                zone_id,
                valid_bytes / (1024 * 1024)
            );
            self.upload_notify.notify_one();
        }
        Ok(())
    }

    pub async fn handle_zone_reset(&self, start_sector: u64) -> std::result::Result<(), i32> {
        let zone_sectors = self.cfg.zone_sectors();
        let zone_id = (start_sector / zone_sectors) as u32;
        if zone_id >= self.cfg.nr_zones || zone_id < self.cfg.conv_zones {
            return Err(libc::EINVAL);
        }
        let zone_start = (zone_id as u64) * zone_sectors;
        let _zlock = self.zone_locks[zone_id as usize].lock().await;

        let (new_gen, old_file) = self
            .state
            .reset_zone_and_enqueue_delete(zone_id, zone_start)
            .map_err(|e| {
                error!("zone reset DB error zone {zone_id}: {e:#}");
                libc::EIO
            })?;

        // Remove local staging file if any
        let staging_path = self.state.staging_zone_path(zone_id);
        let _ = fs::remove_file(&staging_path);
        self.staging_freed_notify.notify_waiters();

        // Evict cached read chunks & BBR prefetch buffers for this zone
        {
            let mut cache = self.read_cache.lock().await;
            cache.evict_zone(zone_id);
        }
        self.prefetcher.evict_zone(zone_id).await;

        // Update in-memory zone table
        {
            let mut zones = self.zones.write().await;
            let z = &mut zones[zone_id as usize];
            z.cond = ZONE_COND_EMPTY;
            z.wp_sector = zone_start;
            z.generation = new_gen;
            z.storage = StorageState::LocalOnly;
            z.valid_bytes = 0;
            z.encrypted_size = 0;
            z.gdrive_file_id = None;
            z.gdrive_md5 = None;
        }

        if let Some(fid) = old_file {
            info!(
                "SWR zone {} RESET (new gen={}), enqueued Google Drive delete for file_id={}",
                zone_id, new_gen, fid
            );
            self.delete_notify.notify_one();
        } else {
            debug!("SWR zone {} RESET (new gen={}, local only)", zone_id, new_gen);
        }
        Ok(())
    }

    pub async fn handle_zone_reset_all(&self) -> std::result::Result<(), i32> {
        let zone_sectors = self.cfg.zone_sectors();
        for z in self.cfg.conv_zones..self.cfg.nr_zones {
            self.handle_zone_reset((z as u64) * zone_sectors).await?;
        }
        Ok(())
    }

    fn current_staging_bytes(&self) -> u64 {
        let mut total = 0u64;
        if let Ok(rd) = fs::read_dir(self.state.data_dir().join("staging")) {
            for e in rd.flatten() {
                if let Ok(md) = e.metadata() {
                    total += md.len();
                }
            }
        }
        total
    }

    async fn wait_for_staging_budget(&self) -> std::result::Result<(), i32> {
        let limit = self.cfg.max_staging_bytes();
        let mut waited_secs = 0u64;
        while self.current_staging_bytes() >= limit {
            if self.shutdown.load(Ordering::Relaxed) {
                return Err(libc::EIO);
            }
            if waited_secs == 0 || waited_secs % 15 == 0 {
                warn!(
                    "local staging budget ({:.2} GiB) full; applying backpressure while Google Drive uploads drain (waited {}s)",
                    self.cfg.max_staging_gib,
                    waited_secs
                );
            }
            self.upload_notify.notify_one();
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                self.staging_freed_notify.notified(),
            )
            .await;
            waited_secs += 3;
            if waited_secs >= 240 {
                // Avoid hitting kernel block timeout if quota is completely exhausted
                return Err(libc::ENOSPC);
            }
        }
        Ok(())
    }

    async fn uploader_loop(self: Arc<Self>) {
        info!("background encrypted uploader started (daily limit: {:.1} GiB, max speed: {:.1} MiB/s)",
              self.cfg.daily_upload_limit_gib, self.cfg.max_upload_mibs);
        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let pending = match self.state.list_pending_uploads() {
                Ok(v) => v,
                Err(e) => {
                    error!("failed to query pending uploads: {e:#}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            if pending.is_empty() {
                self.quota_throttled.store(false, Ordering::Relaxed);
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    self.upload_notify.notified(),
                )
                .await;
                continue;
            }

            let limit_bytes = self.cfg.daily_upload_limit_bytes();
            let mut uploaded_any = false;

            for rec in pending {
                if self.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let staging_path = self.state.staging_zone_path(rec.zone_id);
                if !staging_path.exists() {
                    warn!(
                        "pending upload zone {} gen {} staging file missing (likely reset concurrently)",
                        rec.zone_id, rec.generation
                    );
                    continue;
                }

                let est_enc_bytes = crate::crypto::encrypted_size_for_plain(rec.valid_bytes);
                match self.state.quota_wait_duration(est_enc_bytes, limit_bytes) {
                    Ok(Some(wait_dur)) => {
                        self.quota_throttled.store(true, Ordering::Relaxed);
                        warn!(
                            "24h upload quota throttle active (limit={:.1} GiB); pausing upload of zone {} for {}s",
                            self.cfg.daily_upload_limit_gib,
                            rec.zone_id,
                            wait_dur.as_secs()
                        );
                        tokio::time::sleep(wait_dur.min(Duration::from_secs(60))).await;
                        break;
                    }
                    Ok(None) => {
                        self.quota_throttled.store(false, Ordering::Relaxed);
                    }
                    Err(e) => {
                        error!("quota ledger check error: {e:#}");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        break;
                    }
                }

                match self
                    .gdrive
                    .upload_encrypted_zone(
                        &staging_path,
                        rec.zone_id,
                        rec.generation,
                        false,
                        rec.valid_bytes,
                        &self.master_key,
                        self.cfg.max_upload_mibs,
                        None,
                    )
                    .await
                {
                    Ok(obj) => {
                        let _ = self.state.record_upload_bytes(obj.encrypted_size);
                        // Commit under zone lock so we never race with ZONE_RESET
                        let _zlock = self.zone_locks[rec.zone_id as usize].lock().await;
                        match self.state.mark_zone_cloud_committed(
                            rec.zone_id,
                            rec.generation,
                            &obj.file_id,
                            &obj.md5_hex,
                            obj.encrypted_size,
                        ) {
                            Ok(true) => {
                                {
                                    let mut zones = self.zones.write().await;
                                    let z = &mut zones[rec.zone_id as usize];
                                    if z.generation == rec.generation {
                                        z.storage = StorageState::CloudCommitted;
                                        z.gdrive_file_id = Some(obj.file_id.clone());
                                        z.gdrive_md5 = Some(obj.md5_hex.clone());
                                        z.encrypted_size = obj.encrypted_size;
                                    }
                                }
                                let _ = fs::remove_file(&staging_path);
                                self.uploads_completed_total.fetch_add(1, Ordering::Relaxed);
                                self.staging_freed_notify.notify_waiters();
                                uploaded_any = true;
                            }
                            Ok(false) => {
                                // Zone was reset while upload was in flight -> delete stale cloud file
                                warn!(
                                    "zone {} gen {} was reset during upload; deleting stale file_id={}",
                                    rec.zone_id, rec.generation, obj.file_id
                                );
                                let _ = self.state.enqueue_delete(
                                    &obj.file_id,
                                    rec.zone_id,
                                    rec.generation,
                                );
                                self.delete_notify.notify_one();
                            }
                            Err(e) => {
                                error!("failed to commit zone {} in state.db: {e:#}", rec.zone_id);
                            }
                        }
                    }
                    Err(e) => {
                        error!(
                            "failed to upload zone {} gen {}: {e:#}; will retry",
                            rec.zone_id, rec.generation
                        );
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        break;
                    }
                }
            }

            if !uploaded_any && !self.shutdown.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }

    async fn deleter_loop(self: Arc<Self>) {
        info!("background Google Drive permanent deleter started");
        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let items = match self.state.list_pending_deletes(32) {
                Ok(v) => v,
                Err(e) => {
                    error!("failed to query pending_deletes: {e:#}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            if items.is_empty() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    self.delete_notify.notified(),
                )
                .await;
                continue;
            }
            for item in items {
                if self.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                match self.gdrive.delete_file(&item.file_id).await {
                    Ok(()) => {
                        info!(
                            "permanently deleted Google Drive file_id={} (zone {} gen {})",
                            item.file_id, item.zone_id, item.generation
                        );
                        let _ = self.state.remove_pending_delete(item.id);
                        self.deletes_completed_total.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        error!("failed to delete file_id={}: {e:#}", item.file_id);
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        break;
                    }
                }
            }
        }
    }

    /// Periodically backup encrypted metadata, dynamically tune bcachefs `dev_readahead`
    /// from live BBR BDP measurements, and write JSON telemetry.
    async fn conv_backup_and_status_loop(self: Arc<Self>, status_file: PathBuf, dev_id: u32) {
        let mut last_backup = Instant::now();
        let mut last_ra_update: Option<Instant> = None;
        let mut last_applied_ra_mib: Option<usize> = None;
        let ublk_dev_name = format!("ublkb{dev_id}");

        loop {
            self.maybe_tune_bcachefs_readahead(
                &ublk_dev_name,
                &mut last_ra_update,
                &mut last_applied_ra_mib,
            )
            .await;

            let _ = self.write_status_file(&status_file).await;
            if self.shutdown.load(Ordering::Relaxed) {
                let _ = self.backup_dirty_conv_and_meta().await;
                let _ = self.write_status_file(&status_file).await;
                break;
            }
            if last_backup.elapsed() >= Duration::from_secs(300) {
                let _ = self.backup_dirty_conv_and_meta().await;
                last_backup = Instant::now();
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn maybe_tune_bcachefs_readahead(
        &self,
        ublk_dev_name: &str,
        last_update: &mut Option<Instant>,
        last_applied_mib: &mut Option<usize>,
    ) {
        // Ensure bcachefs BDI has strict_limit=1 & max_ratio=40 so heavy writes to
        // /mnt/gdrive can never push global dirty pages over vm.dirty_ratio and stall
        // the backing ext4 filesystem serving this ublk daemon.
        enforce_bcachefs_bdi_strict_limit();

        let (rt_prop_ms, btl_bw_mibs, _win_kib, _pf_hits, _pf_ram, has_samples) =
            self.prefetcher.telemetry().await;

        let Some((fs_dir, nr_devs)) = discover_bcachefs_sysfs(ublk_dev_name) else {
            return;
        };

        let opt_path = fs_dir.join("options/dev_readahead");
        let recalc_path = fs_dir.join("internal/trigger_recalc_capacity");

        // Record current sysfs value before any real samples arrive
        if last_applied_mib.is_none() {
            if let Ok(cur_str) = fs::read_to_string(&opt_path) {
                if let Some(cur_mib) = parse_size_to_mib(&cur_str) {
                    self.bbr_dev_readahead_mib
                        .store(cur_mib as u64, Ordering::Relaxed);
                    *last_applied_mib = Some(cur_mib);
                }
            }
        }

        if !has_samples {
            return;
        }
        // Cooldown of 30s between superblock option updates to avoid churn
        if let Some(prev) = *last_update {
            if prev.elapsed() < Duration::from_secs(30) {
                return;
            }
        }

        let target_mib = bdp_recommended_dev_readahead_mib(rt_prop_ms, btl_bw_mibs, nr_devs);
        if *last_applied_mib == Some(target_mib) {
            return;
        }

        let val_str = format!("{target_mib}M\n");
        match fs::write(&opt_path, &val_str) {
            Ok(()) => {
                // Upstream bcachefs opt_change() does not call recalc_capacity() for
                // dev_readahead, so trigger it explicitly to update VFS bdi->ra_pages live.
                if let Err(e) = fs::write(&recalc_path, "1\n") {
                    warn!(
                        "updated {}={}M but failed to trigger {}: {e}",
                        opt_path.display(),
                        target_mib,
                        recalc_path.display()
                    );
                } else {
                    info!(
                        "BBR auto-tuned bcachefs dev_readahead={}M (nr_devs={}, effective_vfs_ra={}M, RTprop={:.0}ms, BtlBw={:.1}MiB/s)",
                        target_mib,
                        nr_devs,
                        target_mib * nr_devs,
                        rt_prop_ms,
                        btl_bw_mibs
                    );
                }
                self.bbr_dev_readahead_mib
                    .store(target_mib as u64, Ordering::Relaxed);
                *last_applied_mib = Some(target_mib);
                *last_update = Some(Instant::now());
            }
            Err(e) => {
                debug!(
                    "skipping bcachefs dev_readahead update ({}): {e}",
                    opt_path.display()
                );
            }
        }
    }

    pub async fn backup_dirty_conv_and_meta(&self) -> Result<()> {
        let mut any_dirty = false;
        let zone_bytes = self.cfg.zone_size_bytes();
        let limit_bytes = self.cfg.daily_upload_limit_bytes();

        for z in 0..self.cfg.conv_zones {
            if !self.conv_dirty[z as usize].swap(false, Ordering::AcqRel) {
                continue;
            }
            any_dirty = true;
            let conv_path = self.state.conv_zone_path(z);
            let snapshot_path = self.state.data_dir().join("staging").join(format!("conv_snap_{z:06x}.tmp"));
            // Snapshot local conv zone quickly so live IO isn't blocked during cloud backup
            let _zlock = self.zone_locks[z as usize].lock().await;
            fs::copy(&conv_path, &snapshot_path)?;
            drop(_zlock);

            // Only upload up to last non-zero 64 KiB chunk (saves huge quota when conv zone is mostly empty!)
            let active_len = find_nonzero_tail(&snapshot_path, zone_bytes).unwrap_or(65_536).max(65_536);
            let est = crate::crypto::encrypted_size_for_plain(active_len);
            if self.state.quota_wait_duration(est, limit_bytes)?.is_some() {
                self.conv_dirty[z as usize].store(true, Ordering::Release);
                let _ = fs::remove_file(&snapshot_path);
                continue;
            }
            let key = format!("convfile:{z}");
            let existing = self.state.kv_get(&key)?;
            match self
                .gdrive
                .upload_encrypted_zone(
                    &snapshot_path,
                    z,
                    1,
                    true,
                    active_len,
                    &self.master_key,
                    self.cfg.max_upload_mibs,
                    existing.as_deref(),
                )
                .await
            {
                Ok(obj) => {
                    let _ = self.state.record_upload_bytes(obj.encrypted_size);
                    let _ = self.state.kv_set(&key, &obj.file_id);
                }
                Err(e) => {
                    warn!("conv zone {z} cloud backup failed (will retry): {e:#}");
                    self.conv_dirty[z as usize].store(true, Ordering::Release);
                }
            }
            let _ = fs::remove_file(&snapshot_path);
        }

        if any_dirty {
            // Backup encrypted JSON manifest of zone table to `meta/zone_manifest.enc`
            let zones = self.state.load_all_zones()?;
            let manifest = serde_json::to_vec(&zones)?;
            let enc = self.master_key.encrypt_blob(b"zone-manifest-v1", &manifest)?;
            if let Err(e) = self.gdrive.upload_meta_blob("zone_manifest.enc", &enc).await {
                warn!("zone_manifest.enc upload failed: {e:#}");
            }
        }
        Ok(())
    }

    pub async fn status_snapshot(&self) -> Result<StatusSnapshot> {
        let cache_bytes = {
            let cache = self.read_cache.lock().await;
            cache.cur_bytes
        };
        let (rt_prop_ms, btl_bw_mibs, win_kib, pf_hits, pf_ram, _has_samples) =
            self.prefetcher.telemetry().await;
        let mut snap = self.state.summary(
            &self.cfg,
            self.current_staging_bytes(),
            cache_bytes,
            self.quota_throttled.load(Ordering::Relaxed),
            self.cloud_reads_total.load(Ordering::Relaxed),
            self.cache_hits_total.load(Ordering::Relaxed),
            self.uploads_completed_total.load(Ordering::Relaxed),
            self.deletes_completed_total.load(Ordering::Relaxed),
        )?;
        snap.bbr_rt_prop_ms = rt_prop_ms;
        snap.bbr_btl_bw_mibs = btl_bw_mibs;
        snap.bbr_window_kib = win_kib;
        snap.bbr_dev_readahead_mib = self.bbr_dev_readahead_mib.load(Ordering::Relaxed);
        snap.prefetch_hits_total = pf_hits;
        snap.prefetch_ram_bytes = pf_ram;
        let (rl_waits, rl_wait_ms) = self.gdrive.read_limiter_stats();
        snap.read_rate_waits_total = rl_waits;
        snap.read_rate_wait_ms_total = rl_wait_ms;
        Ok(snap)
    }

    async fn write_status_file(&self, path: &PathBuf) -> Result<()> {
        let snap = self.status_snapshot().await?;
        let json = serde_json::to_string_pretty(&snap)?;
        let tmp = path.with_extension("tmp");
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(&tmp)?;
        f.write_all(json.as_bytes())?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

struct AlignedBuf {
    ptr: *mut u8,
    layout: std::alloc::Layout,
}

impl AlignedBuf {
    fn from_slice(data: &[u8], align: usize) -> Result<Self> {
        let layout = std::alloc::Layout::from_size_align(data.len(), align)
            .map_err(|e| anyhow::anyhow!("invalid aligned layout: {e}"))?;
        let ptr = unsafe { std::alloc::alloc(layout) };
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        }
        Ok(Self { ptr, layout })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.layout.size()) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        unsafe { std::alloc::dealloc(self.ptr, self.layout) };
    }
}

/// Write `data` at `offset` using `O_DIRECT` when 4 KiB-aligned (bypassing host ext4
/// page cache to avoid `balance_dirty_pages()` recursion deadlocks), falling back to
/// buffered write if the filesystem/offset does not support `O_DIRECT`.
fn write_at_odirect(
    path: &std::path::Path,
    offset: u64,
    data: &[u8],
    sync: bool,
    create: bool,
) -> Result<()> {
    let aligned = !data.is_empty()
        && offset % LOGICAL_BLOCK_SIZE == 0
        && (data.len() as u64) % LOGICAL_BLOCK_SIZE == 0;
    if aligned {
        let mut opts = OpenOptions::new();
        opts.write(true).custom_flags(libc::O_DIRECT);
        if create {
            opts.create(true).read(true);
        }
        if let Ok(f) = opts.open(path) {
            let abuf = AlignedBuf::from_slice(data, LOGICAL_BLOCK_SIZE as usize)?;
            if f.write_all_at(abuf.as_slice(), offset).is_ok() {
                if sync {
                    f.sync_data()?;
                }
                return Ok(());
            }
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    if create {
        opts.create(true).read(true);
    }
    let f = opts.open(path)?;
    f.write_all_at(data, offset)?;
    if sync {
        f.sync_data()?;
    }
    Ok(())
}

/// Set `strict_limit=1` and `max_ratio=40` on all mounted `bcachefs-*` BDIs so heavy
/// buffered writes on the ublk-backed filesystem cannot exhaust global `vm.dirty_ratio`.
fn enforce_bcachefs_bdi_strict_limit() {
    let Ok(rd) = fs::read_dir("/sys/class/bdi") else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("bcachefs-") {
            continue;
        }
        let dir = entry.path();
        let strict_p = dir.join("strict_limit");
        let max_p = dir.join("max_ratio");
        if fs::read_to_string(&strict_p).map(|s| s.trim() == "1").unwrap_or(false) {
            continue;
        }
        let _ = fs::write(&strict_p, "1\n");
        let _ = fs::write(&max_p, "40\n");
        info!(
            "enabled BDI dirty-page isolation on {} (strict_limit=1, max_ratio=40)",
            dir.display()
        );
    }
}

fn find_nonzero_tail(path: &std::path::Path, max_len: u64) -> Result<u64> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len().min(max_len);
    let mut buf = vec![0u8; CRYPTO_CHUNK_PLAIN];
    let mut pos = (len / CRYPTO_CHUNK_PLAIN as u64) * CRYPTO_CHUNK_PLAIN as u64;
    while pos > 0 {
        pos -= CRYPTO_CHUNK_PLAIN as u64;
        f.seek(SeekFrom::Start(pos))?;
        f.read_exact(&mut buf)?;
        if buf.iter().any(|&b| b != 0) {
            return Ok(pos + CRYPTO_CHUNK_PLAIN as u64);
        }
    }
    Ok(CRYPTO_CHUNK_PLAIN as u64)
}

/// Locate the mounted bcachefs sysfs directory (`/sys/fs/bcachefs/<uuid>`) that
/// owns `ublk_dev_name` (e.g. `ublkb0`), and return `(fs_dir, nr_online_devs)`.
fn discover_bcachefs_sysfs(ublk_dev_name: &str) -> Option<(PathBuf, usize)> {
    let base = std::path::Path::new("/sys/fs/bcachefs");
    let entries = fs::read_dir(base).ok()?;
    for entry in entries.flatten() {
        let fs_dir = entry.path();
        if !fs_dir.is_dir() {
            continue;
        }
        let mut matched = false;
        let mut online_devs = 0usize;
        if let Ok(sub) = fs::read_dir(&fs_dir) {
            for e in sub.flatten() {
                let name = e.file_name();
                let name_s = name.to_string_lossy();
                if !name_s.starts_with("dev-") {
                    continue;
                }
                let block_link = e.path().join("block");
                if let Ok(target) = fs::read_link(&block_link) {
                    online_devs += 1;
                    if target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n == ublk_dev_name)
                    {
                        matched = true;
                    }
                }
            }
        }
        if matched {
            return Some((fs_dir, online_devs.max(1)));
        }
    }
    None
}

/// Parse bcachefs sysfs size strings like `"16.0M\n"`, `"16.0MiB"`, `"2.00M"`, `"16777216"`, `"512K"`.
fn parse_size_to_mib(s: &str) -> Option<usize> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_str, mult_mib) = if let Some(n) = lower.strip_suffix("gib").or_else(|| lower.strip_suffix('g')) {
        (n, 1024.0f64)
    } else if let Some(n) = lower.strip_suffix("mib").or_else(|| lower.strip_suffix('m')) {
        (n, 1.0f64)
    } else if let Some(n) = lower.strip_suffix("kib").or_else(|| lower.strip_suffix('k')) {
        (n, 1.0f64 / 1024.0)
    } else if let Some(n) = lower.strip_suffix('b') {
        (n, 1.0f64 / (1024.0 * 1024.0))
    } else {
        (lower.as_str(), 1.0f64 / (1024.0 * 1024.0))
    };
    let val: f64 = num_str.trim().parse().ok()?;
    Some((val * mult_mib).round().max(1.0) as usize)
}

#[cfg(test)]
mod tests {
    use super::parse_size_to_mib;

    #[test]
    fn parses_bcachefs_sysfs_sizes() {
        assert_eq!(parse_size_to_mib("16.0M\n"), Some(16));
        assert_eq!(parse_size_to_mib("16.0MiB\n"), Some(16));
        assert_eq!(parse_size_to_mib("2.00M"), Some(2));
        assert_eq!(parse_size_to_mib("16777216"), Some(16));
        assert_eq!(parse_size_to_mib("1.0G"), Some(1024));
        assert_eq!(parse_size_to_mib("4096K"), Some(4));
    }
}
