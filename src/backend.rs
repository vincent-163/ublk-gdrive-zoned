use crate::config::{DaemonConfig, LOGICAL_BLOCK_SIZE, SECTOR_SIZE};
use crate::crypto::{
    plain_range_to_cipher_range, MasterKey, CRYPTO_CHUNK_CIPHER, CRYPTO_CHUNK_PLAIN,
};
use crate::gdrive::{GDriveClient, UploadZoneOutcome};
use crate::prefetch::{bdp_recommended_dev_readahead_mib, BbrPrefetcher};
use crate::state::{
    StateStore, StatusSnapshot, StorageState, ZoneRecord, ZONE_COND_CLOSED, ZONE_COND_EMPTY,
    ZONE_COND_EXP_OPEN, ZONE_COND_FULL, ZONE_COND_IMP_OPEN,
};
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex as AsyncMutex, Notify, RwLock};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotState {
    Free,
    Active { zone_id: u32, uploading: bool },
    /// Zone was `ZONE_RESET` while `uploader_loop` was actively reading this slot.
    /// Slot stays reserved until the uploader observes `DrainingReset` and releases it.
    DrainingReset,
}

/// Preallocate a byte range `[offset, offset + len)` via Linux `fallocate(2)` (mode 0),
/// falling back to `set_len` only when the underlying filesystem does not support `fallocate`.
fn preallocate_range(file: &File, offset: u64, len: u64) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::fallocate(fd, 0, offset as libc::off_t, len as libc::off_t) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    let raw = err.raw_os_error().unwrap_or(0);
    if raw == libc::EOPNOTSUPP || raw == libc::ENOSYS || raw == libc::EINVAL {
        file.set_len(offset.saturating_add(len))?;
        return Ok(());
    }
    Err(err).with_context(|| {
        format!(
            "fallocate(offset={}, len={}) failed on staging file",
            offset, len
        )
    })
}

/// Open/create the fixed-size single staging pool file `<data_dir>/staging.bin` and ensure
/// its size matches `capacity_bytes = new_slots * zone_size_bytes`.
///
/// - When creating or growing, preallocates all physical blocks via `fallocate` so runtime
///   SWR writes never fragment or hit host ENOSPC.
/// - When shrinking (e.g. reducing `max_active_zones` from 64 to 32 after drain), verifies
///   that every currently occupied slot index is `< new_slots`; otherwise returns an error
///   instructing the operator to drain/finish active zones first.
pub fn ensure_staging_file(
    path: &Path,
    capacity_bytes: u64,
    max_occupied_slot: Option<u32>,
    new_slots: u32,
) -> Result<()> {
    if let Some(max_slot) = max_occupied_slot {
        if max_slot >= new_slots {
            bail!(
                "cannot resize staging.bin to {} slots ({:.2} GiB): slot {} is still occupied; \
                 run `drain` / finish active zones before shrinking max_active_zones",
                new_slots,
                capacity_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                max_slot
            );
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("failed to open staging pool file {}", path.display()))?;
    let cur_len = f.metadata()?.len();
    if cur_len < capacity_bytes {
        preallocate_range(&f, cur_len, capacity_bytes - cur_len)?;
        f.sync_all()?;
        info!(
            "preallocated fixed staging pool {} ({:.2} GiB, {} slots)",
            path.display(),
            capacity_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            new_slots
        );
    } else if cur_len > capacity_bytes {
        f.set_len(capacity_bytes)?;
        f.sync_all()?;
        info!(
            "shrunk fixed staging pool {} from {:.2} GiB to {:.2} GiB ({} slots)",
            path.display(),
            cur_len as f64 / (1024.0 * 1024.0 * 1024.0),
            capacity_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            new_slots
        );
    }
    Ok(())
}

/// Find any legacy per-zone staging file (`staging/zone_<hex>.raw`, or `staging/zone-<id>.bin` /
/// `staging/zone_<hex>.bin`) for `zone_id`.
pub(crate) fn find_legacy_staging_file(state: &StateStore, zone_id: u32) -> Option<PathBuf> {
    let raw = state.staging_zone_path(zone_id);
    if raw.exists() {
        return Some(raw);
    }
    let staging_dir = state.data_dir().join("staging");
    let bin_hex = staging_dir.join(format!("zone_{zone_id:06x}.bin"));
    if bin_hex.exists() {
        return Some(bin_hex);
    }
    let bin_dec = staging_dir.join(format!("zone-{zone_id}.bin"));
    if bin_dec.exists() {
        return Some(bin_dec);
    }
    None
}

/// Initialize fixed `staging.bin`, validate/load existing `staging_slot` assignments, and
/// crash-safely migrate any leftover legacy per-zone `staging/zone-*` files into `staging.bin`.
fn init_staging_pool_and_migrate(
    cfg: &DaemonConfig,
    state: &StateStore,
    zones: &mut [ZoneRecord],
) -> Result<Vec<SlotState>> {
    let slot_count = cfg.staging_slot_count();
    let zone_bytes = cfg.zone_size_bytes();
    let zone_sectors = cfg.zone_sectors();
    let mut slots = vec![SlotState::Free; slot_count as usize];
    let mut max_occupied_slot: Option<u32> = None;
    let mut occupied_count: usize = 0;

    // 1. Validate and register already-persisted staging_slot assignments
    let mut db_cleanup_recs: Vec<ZoneRecord> = Vec::new();
    for z in zones.iter_mut() {
        if z.is_conv {
            continue;
        }
        if z.storage == StorageState::CloudCommitted {
            if z.staging_slot.is_some() {
                z.staging_slot = None;
                db_cleanup_recs.push(z.clone());
            }
            if let Some(legacy) = find_legacy_staging_file(state, z.zone_id) {
                let _ = fs::remove_file(legacy);
            }
            continue;
        }
        if let Some(s) = z.staging_slot {
            if s >= slot_count {
                bail!(
                    "zone {} occupies staging_slot {} >= max_active_zones ({}); \
                     drain/finish active zones before shrinking max_active_zones",
                    z.zone_id,
                    s,
                    slot_count
                );
            }
            if slots[s as usize] != SlotState::Free {
                bail!(
                    "duplicate staging_slot {} detected in state.db (zone {} conflicts with {:?})",
                    s,
                    z.zone_id,
                    slots[s as usize]
                );
            }
            slots[s as usize] = SlotState::Active {
                zone_id: z.zone_id,
                uploading: false,
            };
            max_occupied_slot = Some(max_occupied_slot.map_or(s, |m| m.max(s)));
            occupied_count += 1;
            // Clean up any leftover legacy file from an interrupted prior migration
            if let Some(legacy) = find_legacy_staging_file(state, z.zone_id) {
                let _ = fs::remove_file(legacy);
            }
        }
    }
    if !db_cleanup_recs.is_empty() {
        state.update_zones_batch(&db_cleanup_recs)?;
    }

    // 2. Discover legacy staging files that need migration into staging.bin
    struct LegacyEntry {
        zone_idx: usize,
        path: PathBuf,
        valid_bytes: u64,
        new_wp: u64,
        new_cond: u8,
        new_storage: StorageState,
    }
    let mut legacy_entries: Vec<LegacyEntry> = Vec::new();
    let mut empty_legacy_paths: Vec<PathBuf> = Vec::new();

    for (idx, z) in zones.iter().enumerate() {
        if z.is_conv || z.storage == StorageState::CloudCommitted || z.staging_slot.is_some() {
            continue;
        }
        let Some(sp) = find_legacy_staging_file(state, z.zone_id) else {
            continue;
        };
        let md = match fs::metadata(&sp) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let flen = (md.len().min(zone_bytes) / LOGICAL_BLOCK_SIZE) * LOGICAL_BLOCK_SIZE;
        let zone_start = (z.zone_id as u64) * zone_sectors;
        let mut wp = z.wp_sector;
        let mut valid_bytes = z.valid_bytes;
        let mut cond = z.cond;
        let mut storage = z.storage;

        if cond == ZONE_COND_IMP_OPEN || cond == ZONE_COND_EXP_OPEN {
            let file_wp = zone_start + (flen / SECTOR_SIZE);
            if file_wp > wp {
                wp = file_wp;
                valid_bytes = flen;
                if flen == zone_bytes {
                    cond = ZONE_COND_FULL;
                    storage = StorageState::StagingPendingUpload;
                }
            }
        }
        valid_bytes = valid_bytes.max(flen).min(zone_bytes);
        if cond == ZONE_COND_EMPTY && valid_bytes == 0 {
            empty_legacy_paths.push(sp);
            continue;
        }
        legacy_entries.push(LegacyEntry {
            zone_idx: idx,
            path: sp,
            valid_bytes,
            new_wp: wp,
            new_cond: cond,
            new_storage: storage,
        });
    }

    if occupied_count + legacy_entries.len() > slot_count as usize {
        bail!(
            "cannot migrate {} legacy staging files: {} slots already occupied and max_active_zones={} \
             (total needed={}); drain/finish active zones before reducing max_active_zones",
            legacy_entries.len(),
            occupied_count,
            slot_count,
            occupied_count + legacy_entries.len()
        );
    }

    // 3. Preallocate / validate fixed-size staging.bin
    let staging_path = state.staging_file_path();
    ensure_staging_file(
        &staging_path,
        cfg.staging_capacity_bytes(),
        max_occupied_slot,
        slot_count,
    )?;

    // 4. Crash-safely migrate legacy staging files: copy -> fdatasync -> SQLite tx -> unlink legacy
    for p in empty_legacy_paths {
        let _ = fs::remove_file(p);
    }
    if !legacy_entries.is_empty() {
        info!(
            "migrating {} legacy per-zone staging file(s) into fixed staging pool {}",
            legacy_entries.len(),
            staging_path.display()
        );
        let staging_file = OpenOptions::new().write(true).open(&staging_path)?;
        let mut copy_buf = vec![0u8; 1024 * 1024];
        let mut migrated_recs: Vec<ZoneRecord> = Vec::with_capacity(legacy_entries.len());

        for entry in &legacy_entries {
            let slot = slots
                .iter()
                .position(|s| *s == SlotState::Free)
                .ok_or_else(|| anyhow::anyhow!("no free staging slot available during migration"))?
                as u32;
            let z = &mut zones[entry.zone_idx];
            let slot_base = (slot as u64) * zone_bytes;

            // Copy up to entry.valid_bytes from legacy file into staging.bin slot
            let mut src = File::open(&entry.path).with_context(|| {
                format!("failed opening legacy staging file {}", entry.path.display())
            })?;
            let src_len = src.metadata()?.len().min(entry.valid_bytes);
            let mut copied = 0u64;
            while copied < src_len {
                let to_read = ((src_len - copied) as usize).min(copy_buf.len());
                src.read_exact(&mut copy_buf[..to_read])?;
                staging_file.write_all_at(&copy_buf[..to_read], slot_base + copied)?;
                copied += to_read as u64;
            }

            z.wp_sector = entry.new_wp;
            z.valid_bytes = entry.valid_bytes;
            z.cond = entry.new_cond;
            z.storage = entry.new_storage;
            z.staging_slot = Some(slot);
            slots[slot as usize] = SlotState::Active {
                zone_id: z.zone_id,
                uploading: false,
            };
            migrated_recs.push(z.clone());
            info!(
                "migrated legacy staging file {} -> staging.bin slot {} (zone {}, valid={} KiB, cond=0x{:x})",
                entry.path.display(),
                slot,
                z.zone_id,
                z.valid_bytes / 1024,
                z.cond
            );
        }

        staging_file.sync_data()?;
        state.update_zones_batch(&migrated_recs)?;
        for entry in &legacy_entries {
            let _ = fs::remove_file(&entry.path);
        }
        let _ = fs::remove_dir(state.data_dir().join("staging"));
    }

    Ok(slots)
}

pub struct ZonedBackend {
    pub cfg: DaemonConfig,
    pub state: Arc<StateStore>,
    pub gdrive: Arc<GDriveClient>,
    pub master_key: Arc<MasterKey>,
    zones: RwLock<Vec<ZoneRecord>>,
    zone_locks: Vec<AsyncMutex<()>>,
    staging_slots: StdMutex<Vec<SlotState>>,
    staging_freed_tx: watch::Sender<u64>,
    read_cache: AsyncMutex<ReadCache>,
    prefetcher: Arc<BbrPrefetcher>,
    inflight_reads: AsyncMutex<HashMap<CacheKey, watch::Receiver<bool>>>,
    upload_notify: Arc<Notify>,
    delete_notify: Arc<Notify>,
    inflight_upload_bytes: Arc<StdMutex<u64>>,
    quota_throttled: AtomicBool,
    cloud_reads_total: Arc<AtomicU64>,
    cache_hits_total: AtomicU64,
    uploads_completed_total: AtomicU64,
    deletes_completed_total: AtomicU64,
    bbr_dev_readahead_mib: AtomicU64,
    shutdown: AtomicBool,
}

/// RAII guard tracking estimated encrypted bytes of in-flight concurrent uploads so
/// multiple upload workers share the 24h rolling quota ledger atomically without overshoot.
struct QuotaReservationGuard {
    inflight: Arc<StdMutex<u64>>,
    bytes: u64,
    released: bool,
}

impl QuotaReservationGuard {
    fn release_now(&mut self) {
        if !self.released {
            let mut g = self.inflight.lock().unwrap();
            *g = g.saturating_sub(self.bytes);
            self.released = true;
        }
    }
}

impl Drop for QuotaReservationGuard {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// RAII guard ensuring an in-progress slot upload always clears `uploading` or releases
/// `DrainingReset` even on early return or panic.
struct UploadingSlotGuard<'a> {
    backend: &'a ZonedBackend,
    slot: u32,
    zone_id: u32,
    armed: bool,
}

impl<'a> UploadingSlotGuard<'a> {
    fn new(backend: &'a ZonedBackend, slot: u32, zone_id: u32) -> Self {
        Self {
            backend,
            slot,
            zone_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UploadingSlotGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.backend
                .finish_slot_upload_retry_or_abort(self.slot, self.zone_id);
        }
    }
}

impl ZonedBackend {
    pub async fn new(
        cfg: DaemonConfig,
        state: Arc<StateStore>,
        gdrive: Arc<GDriveClient>,
        master_key: Arc<MasterKey>,
    ) -> Result<Arc<Self>> {
        Self::new_inner(cfg, state, gdrive, master_key, true).await
    }

    #[cfg(test)]
    pub(crate) async fn new_for_test(
        cfg: DaemonConfig,
        state: Arc<StateStore>,
        gdrive: Arc<GDriveClient>,
        master_key: Arc<MasterKey>,
    ) -> Result<Arc<Self>> {
        Self::new_inner(cfg, state, gdrive, master_key, false).await
    }

    async fn new_inner(
        cfg: DaemonConfig,
        state: Arc<StateStore>,
        gdrive: Arc<GDriveClient>,
        master_key: Arc<MasterKey>,
        verify_remote_layout: bool,
    ) -> Result<Arc<Self>> {
        cfg.validate()?;
        fs::create_dir_all(state.data_dir().join("conv"))?;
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

        // Preallocate/verify fixed staging.bin and crash-safely migrate any legacy staging files
        let slots = init_staging_pool_and_migrate(&cfg, &state, &mut zones)?;

        let mut zone_locks = Vec::with_capacity(cfg.nr_zones as usize);
        for _ in 0..cfg.nr_zones {
            zone_locks.push(AsyncMutex::new(()));
        }

        let read_cache = ReadCache::new(state.read_cache_dir(), cfg.read_cache_bytes())?;

        // Verify Google Drive connectivity & create folder layout upfront
        if verify_remote_layout {
            gdrive
                .ensure_layout()
                .await
                .context("failed to initialize Google Drive remote folder layout")?;
        }

        let cloud_reads_total = Arc::new(AtomicU64::new(0));
        let prefetcher = BbrPrefetcher::new(
            cfg.prefetch_ram_mib,
            Arc::clone(&gdrive),
            Arc::clone(&master_key),
            Arc::clone(&cloud_reads_total),
        );
        let (staging_freed_tx, _staging_freed_rx) = watch::channel(0u64);

        let backend = Arc::new(Self {
            cfg,
            state,
            gdrive,
            master_key,
            zones: RwLock::new(zones),
            zone_locks,
            staging_slots: StdMutex::new(slots),
            staging_freed_tx,
            read_cache: AsyncMutex::new(read_cache),
            prefetcher,
            inflight_reads: AsyncMutex::new(HashMap::new()),
            upload_notify: Arc::new(Notify::new()),
            delete_notify: Arc::new(Notify::new()),
            inflight_upload_bytes: Arc::new(StdMutex::new(0)),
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

    fn notify_staging_freed(&self) {
        self.staging_freed_tx
            .send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    fn try_alloc_staging_slot(&self, zone_id: u32) -> Option<u32> {
        let mut slots = self.staging_slots.lock().unwrap();
        for (idx, st) in slots.iter_mut().enumerate() {
            if *st == SlotState::Free {
                *st = SlotState::Active {
                    zone_id,
                    uploading: false,
                };
                return Some(idx as u32);
            }
        }
        None
    }

    async fn alloc_staging_slot(&self, zone_id: u32) -> std::result::Result<u32, i32> {
        if let Some(slot) = self.try_alloc_staging_slot(zone_id) {
            return Ok(slot);
        }
        let mut rx = self.staging_freed_tx.subscribe();
        let start = Instant::now();
        let deadline = start + Duration::from_secs(240);
        let mut last_warn: Option<Instant> = None;
        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                return Err(libc::EIO);
            }
            let seen = *rx.borrow_and_update();
            if let Some(slot) = self.try_alloc_staging_slot(zone_id) {
                return Ok(slot);
            }
            let now = Instant::now();
            if now >= deadline {
                // Avoid hitting kernel block timeout if upload quota is completely exhausted
                return Err(libc::ENOSPC);
            }
            if last_warn.map_or(true, |t| now.duration_since(t) >= Duration::from_secs(15)) {
                warn!(
                    "all {} fixed staging slots ({:.2} GiB) occupied; applying backpressure while Google Drive uploads drain (waited {}s)",
                    self.cfg.staging_slot_count(),
                    self.cfg.staging_capacity_bytes() as f64 / (1024.0 * 1024.0 * 1024.0),
                    start.elapsed().as_secs()
                );
                last_warn = Some(now);
            }
            self.upload_notify.notify_one();
            let sleep_dur = deadline.saturating_duration_since(now).min(Duration::from_secs(3));
            let _ = tokio::time::timeout(
                sleep_dur,
                rx.wait_for(|&v| v != seen || self.shutdown.load(Ordering::Relaxed)),
            )
            .await;
        }
    }

    fn release_staging_slot_on_error(&self, slot: u32, zone_id: u32) {
        let mut freed = false;
        {
            let mut slots = self.staging_slots.lock().unwrap();
            if let Some(st) = slots.get_mut(slot as usize) {
                if *st
                    == (SlotState::Active {
                        zone_id,
                        uploading: false,
                    })
                {
                    *st = SlotState::Free;
                    freed = true;
                }
            }
        }
        if freed {
            self.notify_staging_freed();
        }
    }

    pub(crate) fn is_zone_uploading(&self, zone_id: u32) -> bool {
        let slots = self.staging_slots.lock().unwrap();
        slots.iter().any(|s| {
            matches!(
                *s,
                SlotState::Active {
                    zone_id: zid,
                    uploading: true
                } if zid == zone_id
            )
        })
    }

    fn try_reserve_upload_quota(
        &self,
        needed_bytes: u64,
        limit_bytes: u64,
    ) -> Result<std::result::Result<QuotaReservationGuard, Duration>> {
        let mut inflight = self.inflight_upload_bytes.lock().unwrap();
        let total_needed = inflight.saturating_add(needed_bytes);
        match self.state.quota_wait_duration(total_needed, limit_bytes)? {
            Some(wait_dur) => Ok(Err(wait_dur)),
            None => {
                *inflight = total_needed;
                Ok(Ok(QuotaReservationGuard {
                    inflight: Arc::clone(&self.inflight_upload_bytes),
                    bytes: needed_bytes,
                    released: false,
                }))
            }
        }
    }

    pub(crate) fn begin_slot_upload(&self, slot: u32, zone_id: u32) -> bool {
        let mut slots = self.staging_slots.lock().unwrap();
        match slots.get_mut(slot as usize) {
            Some(SlotState::Active {
                zone_id: zid,
                uploading,
            }) if *zid == zone_id && !*uploading => {
                *uploading = true;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn is_slot_upload_aborted(&self, slot: u32, zone_id: u32) -> bool {
        if self.shutdown.load(Ordering::Relaxed) {
            return true;
        }
        let slots = self.staging_slots.lock().unwrap();
        !matches!(
            slots.get(slot as usize),
            Some(SlotState::Active {
                zone_id: zid,
                uploading: true
            }) if *zid == zone_id
        )
    }

    pub(crate) fn finish_slot_upload_commit(&self, slot: u32, zone_id: u32) {
        let mut freed = false;
        {
            let mut slots = self.staging_slots.lock().unwrap();
            if let Some(st) = slots.get_mut(slot as usize) {
                match *st {
                    SlotState::Active { zone_id: zid, .. } if zid == zone_id => {
                        *st = SlotState::Free;
                        freed = true;
                    }
                    SlotState::DrainingReset => {
                        *st = SlotState::Free;
                        freed = true;
                    }
                    _ => {}
                }
            }
        }
        if freed {
            self.notify_staging_freed();
        }
    }

    pub(crate) fn finish_slot_upload_retry_or_abort(&self, slot: u32, zone_id: u32) {
        let mut freed = false;
        {
            let mut slots = self.staging_slots.lock().unwrap();
            if let Some(st) = slots.get_mut(slot as usize) {
                match *st {
                    SlotState::DrainingReset => {
                        *st = SlotState::Free;
                        freed = true;
                    }
                    SlotState::Active {
                        zone_id: zid,
                        uploading: true,
                    } if zid == zone_id => {
                        *st = SlotState::Active {
                            zone_id: zid,
                            uploading: false,
                        };
                    }
                    _ => {}
                }
            }
        }
        if freed {
            self.notify_staging_freed();
        }
    }

    fn on_zone_reset_slot(&self, slot: u32, zone_id: u32) {
        let mut freed = false;
        {
            let mut slots = self.staging_slots.lock().unwrap();
            if let Some(st) = slots.get_mut(slot as usize) {
                match *st {
                    SlotState::Active {
                        zone_id: zid,
                        uploading: true,
                    } if zid == zone_id => {
                        // Uploader is reading this slot: hold slot in DrainingReset until
                        // uploader observes abort/completion and frees it.
                        *st = SlotState::DrainingReset;
                    }
                    SlotState::Active {
                        zone_id: zid,
                        uploading: false,
                    } if zid == zone_id => {
                        *st = SlotState::Free;
                        freed = true;
                    }
                    _ => {}
                }
            }
        }
        if freed {
            self.notify_staging_freed();
        }
    }

    #[cfg(test)]
    pub(crate) fn slot_state(&self, slot: u32) -> SlotState {
        self.staging_slots.lock().unwrap()[slot as usize]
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
            b3.status_and_autotune_loop(status_file, dev_id).await;
        });
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.upload_notify.notify_waiters();
        self.delete_notify.notify_waiters();
        self.notify_staging_freed();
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

        // 3. Local staging slot present (Open / Closed / PendingUpload)
        // Acquire per-zone lock so the slot cannot be freed & reused by another zone
        // while we read from staging.bin, and strictly clamp reads to `valid_bytes`.
        if rec.storage != StorageState::CloudCommitted {
            let cloud_rec = {
                let _zlock = self.zone_locks[zone_id as usize].lock().await;
                let cur = {
                    let zones = self.zones.read().await;
                    zones[zone_id as usize].clone()
                };
                if cur.storage == StorageState::CloudCommitted {
                    Some(cur)
                } else {
                    let cur_valid = if cur.cond == ZONE_COND_FULL {
                        cur.valid_bytes
                    } else {
                        StateStore::valid_bytes_from_wp(&self.cfg, zone_id, cur.wp_sector)
                    };
                    if cur_valid == 0 || offset >= cur_valid {
                        dst.fill(0);
                        return Ok(());
                    }
                    let take = ((cur_valid - offset) as usize).min(dst.len());
                    if take < dst.len() {
                        dst[take..].fill(0);
                    }
                    let Some(slot) = cur.staging_slot else {
                        error!(
                            "staging slot missing for non-committed zone {} (storage={:?}, valid={})",
                            zone_id, cur.storage, cur_valid
                        );
                        return Err(libc::EIO);
                    };
                    let staging_path = self.state.staging_file_path();
                    let file_off = (slot as u64) * self.cfg.zone_size_bytes() + offset;
                    let b = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                        let f = File::open(&staging_path)?;
                        let mut buf = vec![0u8; take];
                        f.read_exact_at(&mut buf, file_off)?;
                        Ok(buf)
                    })
                    .await
                    .map_err(|_| libc::EIO)?
                    .map_err(|e| {
                        error!(
                            "staging.bin read error zone {} slot {} off {}: {e:#}",
                            zone_id, slot, offset
                        );
                        libc::EIO
                    })?;
                    dst[..take].copy_from_slice(&b);
                    return Ok(());
                }
            };
            if let Some(rec2) = cloud_rec {
                return self.read_cloud_committed(&rec2, offset, valid_slice).await;
            }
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

            // Singleflight deduplication for concurrent reads hitting the same 1 MiB block.
            // Uses watch::channel(false) so waiters dropping the mutex can never miss a wakeup.
            let existing_or_tx = {
                let mut inflight = self.inflight_reads.lock().await;
                inflight.retain(|_, rx| !*rx.borrow() && rx.has_changed().is_ok());
                if let Some(rx) = inflight.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(false);
                    inflight.insert(key, rx);
                    Ok(tx)
                }
            };

            let done_tx = match existing_or_tx {
                Err(mut rx) => {
                    let _ = rx.wait_for(|&done| done).await;
                    continue;
                }
                Ok(tx) => tx,
            };

            // We own the singleflight fetch for `key`
            let fetch_res = self
                .fetch_and_decrypt_cloud_block(key, file_id, block_start, block_len)
                .await;

            // Populate cache before waking waiters
            if let Ok(ref plain) = fetch_res {
                let mut cache = self.read_cache.lock().await;
                cache.put(key, plain);
            }

            {
                let mut inflight = self.inflight_reads.lock().await;
                inflight.remove(&key);
                let _ = done_tx.send(true);
            }
            drop(done_tx);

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

        // 1. Enforce open/active zone limits first before allocating any staging slot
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

        // 2. Allocate a fixed slot in staging.bin if this zone does not hold one yet
        let (slot, newly_allocated_slot) = match rec.staging_slot {
            Some(s) => (s, false),
            None => {
                let s = self.alloc_staging_slot(zone_id).await?;
                rec.staging_slot = Some(s);
                (s, true)
            }
        };

        let staging_path = self.state.staging_file_path();
        let in_zone_off = (rec.wp_sector - zone_start) * SECTOR_SIZE;
        let file_off = (slot as u64) * self.cfg.zone_size_bytes() + in_zone_off;
        let new_wp = rec.wp_sector + nr_sectors;
        let becomes_full = new_wp == zone_end;
        let was_empty_or_closed = rec.cond == ZONE_COND_EMPTY || rec.cond == ZONE_COND_CLOSED;
        let bytes = data.to_vec();

        let write_res = tokio::task::spawn_blocking(move || -> Result<()> {
            // Use O_DIRECT into the preallocated staging.bin slot to bypass host page
            // cache and eliminate balance_dirty_pages() deadlock under heavy writeback.
            write_at_odirect(&staging_path, file_off, &bytes, fua || becomes_full, false)
        })
        .await;

        let write_ok = match write_res {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                error!("staging.bin write error zone {zone_id} slot {slot}: {e:#}");
                false
            }
            Err(_) => false,
        };
        if !write_ok {
            if newly_allocated_slot {
                self.release_staging_slot_on_error(slot, zone_id);
                rec.staging_slot = None;
            }
            return Err(libc::EIO);
        }

        rec.wp_sector = new_wp;
        rec.valid_bytes = (new_wp - zone_start) * SECTOR_SIZE;
        if becomes_full {
            rec.cond = ZONE_COND_FULL;
            rec.storage = StorageState::StagingPendingUpload;
        } else if was_empty_or_closed {
            rec.cond = ZONE_COND_IMP_OPEN;
        }

        // Persist SQLite on lifecycle transitions (Empty/Closed->Open, slot allocation,
        // Full) and on every FUA write; buffered intermediate appends are persisted on
        // `handle_flush()` (and graceful shutdown) since a single preallocated file cannot
        // infer `wp_sector` from file length.
        if was_empty_or_closed || newly_allocated_slot || becomes_full || fua {
            if let Err(e) = self.state.update_zone(rec) {
                error!("SQLite update failed zone {zone_id}: {e:#}");
                if newly_allocated_slot {
                    self.release_staging_slot_on_error(slot, zone_id);
                    rec.staging_slot = None;
                }
                return Err(libc::EIO);
            }
        }
        {
            let mut zones = self.zones.write().await;
            zones[zone_id as usize] = rec.clone();
        }
        if becomes_full {
            info!(
                "SWR zone {} (slot {}) reached FULL ({} MiB), queued for encrypted Google Drive upload",
                zone_id,
                slot,
                rec.valid_bytes / (1024 * 1024)
            );
            self.upload_notify.notify_one();
        }
        Ok(())
    }

    pub async fn handle_flush(&self) -> std::result::Result<(), i32> {
        let conv_dir = self.state.data_dir().join("conv");
        let staging_path = self.state.staging_file_path();
        tokio::task::spawn_blocking(move || -> Result<()> {
            if let Ok(rd) = fs::read_dir(&conv_dir) {
                for entry in rd.flatten() {
                    if let Ok(f) = OpenOptions::new().write(true).open(entry.path()) {
                        f.sync_data()?;
                    }
                }
            }
            if staging_path.exists() {
                let f = OpenOptions::new().write(true).open(&staging_path)?;
                f.sync_data()?;
            }
            Ok(())
        })
        .await
        .map_err(|_| libc::EIO)?
        .map_err(|e| {
            error!("handle_flush sync_data error: {e:#}");
            libc::EIO
        })?;

        // Persist wp_sector / valid_bytes of all active open/closed SWR zones in one
        // atomic SQLite transaction (monotonic conditional update prevents clobbering
        // concurrent ZONE_RESET / FULL / CloudCommitted transitions).
        let active_zones: Vec<ZoneRecord> = {
            let zones = self.zones.read().await;
            zones
                .iter()
                .filter(|z| {
                    !z.is_conv
                        && z.storage == StorageState::LocalOnly
                        && z.staging_slot.is_some()
                })
                .cloned()
                .collect()
        };
        self.state
            .flush_active_zones_batch(&active_zones)
            .map_err(|e| {
                error!("handle_flush SQLite batch update failed: {e:#}");
                libc::EIO
            })?;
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
                if let Some(slot) = rec.staging_slot.take() {
                    self.on_zone_reset_slot(slot, zone_id);
                }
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
            let staging_path = self.state.staging_file_path();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(f) = OpenOptions::new().write(true).open(&staging_path) {
                    let _ = f.sync_data();
                }
            })
            .await;
            rec.storage = StorageState::StagingPendingUpload;
        } else {
            // Empty zone finished directly: no bytes to upload to GDrive!
            if let Some(slot) = rec.staging_slot.take() {
                self.on_zone_reset_slot(slot, zone_id);
            }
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

        let old_slot = {
            let zones = self.zones.read().await;
            zones[zone_id as usize].staging_slot
        };

        let (new_gen, old_file) = self
            .state
            .reset_zone_and_enqueue_delete(zone_id, zone_start)
            .map_err(|e| {
                error!("zone reset DB error zone {zone_id}: {e:#}");
                libc::EIO
            })?;

        // Transition staging slot: Free immediately if idle, or DrainingReset if uploader
        // is currently reading it so uploader can abort cleanly without slot reuse races.
        if let Some(slot) = old_slot {
            self.on_zone_reset_slot(slot, zone_id);
        }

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
            z.staging_slot = None;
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

    async fn current_staging_stats(&self) -> (u64, u32) {
        let staging_bytes: u64 = {
            let zones = self.zones.read().await;
            zones
                .iter()
                .filter(|z| !z.is_conv && z.staging_slot.is_some())
                .map(|z| z.valid_bytes)
                .sum()
        };
        let slots_used: u32 = {
            let slots = self.staging_slots.lock().unwrap();
            slots.iter().filter(|s| **s != SlotState::Free).count() as u32
        };
        (staging_bytes, slots_used)
    }

    async fn upload_single_zone_task(
        self: Arc<Self>,
        rec: ZoneRecord,
        slot: u32,
        mut quota_guard: QuotaReservationGuard,
    ) -> (u32, bool) {
        let staging_path = self.state.staging_file_path();
        let base_offset = (slot as u64) * self.cfg.zone_size_bytes();
        let per_worker_mibs = if self.cfg.max_upload_mibs > 0.0 {
            self.cfg.max_upload_mibs / (self.cfg.upload_concurrency.max(1) as f64)
        } else {
            0.0
        };
        let mut slot_guard = UploadingSlotGuard::new(self.as_ref(), slot, rec.zone_id);

        match self
            .gdrive
            .upload_encrypted_zone(
                &staging_path,
                base_offset,
                rec.zone_id,
                rec.generation,
                false,
                rec.valid_bytes,
                &self.master_key,
                per_worker_mibs,
                None,
                || self.is_slot_upload_aborted(slot, rec.zone_id),
            )
            .await
        {
            Ok(UploadZoneOutcome::Aborted) => {
                info!(
                    "aborted in-flight upload for zone {} gen {} slot {} (reset or shutdown)",
                    rec.zone_id, rec.generation, slot
                );
                slot_guard.disarm();
                self.finish_slot_upload_retry_or_abort(slot, rec.zone_id);
                (rec.zone_id, false)
            }
            Ok(UploadZoneOutcome::Uploaded(obj)) => {
                // Record actual uploaded bytes BEFORE releasing inflight reservation so the
                // shared 24h ledger never dips below true consumption for sibling workers.
                let _ = self.state.record_upload_bytes(obj.encrypted_size);
                quota_guard.release_now();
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
                                z.staging_slot = None;
                            }
                        }
                        slot_guard.disarm();
                        self.finish_slot_upload_commit(slot, rec.zone_id);
                        self.uploads_completed_total.fetch_add(1, Ordering::Relaxed);
                        (rec.zone_id, false)
                    }
                    Ok(false) => {
                        // Zone was reset while upload was in flight -> delete stale cloud file
                        // and release the DrainingReset slot.
                        warn!(
                            "zone {} gen {} was reset during upload; deleting stale file_id={}",
                            rec.zone_id, rec.generation, obj.file_id
                        );
                        slot_guard.disarm();
                        self.finish_slot_upload_commit(slot, rec.zone_id);
                        let _ = self.state.enqueue_delete(
                            &obj.file_id,
                            rec.zone_id,
                            rec.generation,
                        );
                        self.delete_notify.notify_one();
                        (rec.zone_id, false)
                    }
                    Err(e) => {
                        error!("failed to commit zone {} in state.db: {e:#}", rec.zone_id);
                        slot_guard.disarm();
                        self.finish_slot_upload_retry_or_abort(slot, rec.zone_id);
                        (rec.zone_id, true)
                    }
                }
            }
            Err(e) => {
                error!(
                    "failed to upload zone {} gen {} slot {}: {e:#}; will retry",
                    rec.zone_id, rec.generation, slot
                );
                slot_guard.disarm();
                self.finish_slot_upload_retry_or_abort(slot, rec.zone_id);
                (rec.zone_id, true)
            }
        }
    }

    async fn uploader_loop(self: Arc<Self>) {
        let max_conc = self.cfg.upload_concurrency.max(1);
        info!(
            "background encrypted uploader started (concurrency: {}, daily limit: {:.1} GiB, max speed: {:.1} MiB/s)",
            max_conc, self.cfg.daily_upload_limit_gib, self.cfg.max_upload_mibs
        );

        let mut join_set: tokio::task::JoinSet<(u32, bool)> = tokio::task::JoinSet::new();
        let mut retry_after: HashMap<u32, Instant> = HashMap::new();
        let mut quota_pause_until: Option<Instant> = None;

        loop {
            // Reap any already-completed upload workers without blocking
            while let Some(res) = join_set.try_join_next() {
                if let Ok((zone_id, failed)) = res {
                    if failed {
                        retry_after.insert(zone_id, Instant::now() + Duration::from_secs(10));
                    } else {
                        retry_after.remove(&zone_id);
                    }
                }
            }

            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }

            let now = Instant::now();
            retry_after.retain(|_, &mut until| until > now);
            if quota_pause_until.is_some_and(|until| until <= now) {
                quota_pause_until = None;
            }

            // Dispatch up to `max_conc` concurrent zone uploads while respecting shared 24h
            // quota ledger, per-zone failure cooldowns, and GDrive file-creation pacing.
            if join_set.len() < max_conc && quota_pause_until.is_none() {
                let pending = match self.state.list_pending_uploads() {
                    Ok(v) => v,
                    Err(e) => {
                        error!("failed to query pending uploads: {e:#}");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                };

                if pending.is_empty() && join_set.is_empty() {
                    self.quota_throttled.store(false, Ordering::Relaxed);
                }

                let limit_bytes = self.cfg.daily_upload_limit_bytes();
                for rec in pending {
                    if join_set.len() >= max_conc || self.shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    if retry_after.contains_key(&rec.zone_id) || self.is_zone_uploading(rec.zone_id)
                    {
                        continue;
                    }

                    // Check & reserve 24h rolling quota BEFORE marking slot `uploading = true`
                    // so a concurrent ZONE_RESET during quota throttle frees the slot immediately.
                    let est_enc_bytes = crate::crypto::encrypted_size_for_plain(rec.valid_bytes);
                    let quota_guard = match self.try_reserve_upload_quota(est_enc_bytes, limit_bytes)
                    {
                        Ok(Ok(g)) => {
                            self.quota_throttled.store(false, Ordering::Relaxed);
                            g
                        }
                        Ok(Err(wait_dur)) => {
                            self.quota_throttled.store(true, Ordering::Relaxed);
                            let capped = wait_dur.min(Duration::from_secs(60));
                            warn!(
                                "24h upload quota throttle active (limit={:.1} GiB, in_flight={}); pausing upload of zone {} for {}s",
                                self.cfg.daily_upload_limit_gib,
                                join_set.len(),
                                rec.zone_id,
                                capped.as_secs()
                            );
                            quota_pause_until = Some(Instant::now() + capped);
                            break;
                        }
                        Err(e) => {
                            error!("quota ledger check error: {e:#}");
                            quota_pause_until = Some(Instant::now() + Duration::from_secs(5));
                            break;
                        }
                    };

                    // Atomically verify zone state and mark staging slot `uploading = true`
                    let slot_opt = {
                        let _zlock = self.zone_locks[rec.zone_id as usize].lock().await;
                        let cur = {
                            let zones = self.zones.read().await;
                            zones[rec.zone_id as usize].clone()
                        };
                        if cur.generation != rec.generation
                            || cur.storage != StorageState::StagingPendingUpload
                        {
                            None
                        } else if let Some(slot) = cur.staging_slot {
                            if self.begin_slot_upload(slot, rec.zone_id) {
                                Some(slot)
                            } else {
                                None
                            }
                        } else {
                            warn!(
                                "pending upload zone {} gen {} missing staging_slot (likely reset concurrently)",
                                rec.zone_id, rec.generation
                            );
                            None
                        }
                    };

                    let Some(slot) = slot_opt else {
                        drop(quota_guard);
                        continue;
                    };

                    let worker = Arc::clone(&self);
                    join_set.spawn(async move {
                        worker
                            .upload_single_zone_task(rec, slot, quota_guard)
                            .await
                    });
                }
            }

            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }

            let now = Instant::now();
            let mut wait_dur = Duration::from_secs(5);
            if let Some(until) = quota_pause_until {
                wait_dur = until.saturating_duration_since(now).max(Duration::from_millis(50));
            } else if join_set.len() < max_conc {
                if let Some(earliest) = retry_after.values().min().copied() {
                    let rem = earliest.saturating_duration_since(now).max(Duration::from_millis(50));
                    wait_dur = wait_dur.min(rem);
                }
            }

            if join_set.is_empty() {
                let _ = tokio::time::timeout(wait_dur, self.upload_notify.notified()).await;
            } else {
                let has_spare_slot = join_set.len() < max_conc && quota_pause_until.is_none();
                tokio::select! {
                    Some(res) = join_set.join_next() => {
                        if let Ok((zone_id, failed)) = res {
                            if failed {
                                retry_after.insert(zone_id, Instant::now() + Duration::from_secs(10));
                            } else {
                                retry_after.remove(&zone_id);
                            }
                        }
                    }
                    _ = self.upload_notify.notified(), if has_spare_slot => {}
                    _ = tokio::time::sleep(wait_dur) => {}
                }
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

    /// Dynamically tune bcachefs `dev_readahead` from live BBR BDP measurements
    /// and write JSON telemetry. Dirty `conv` zones and incomplete SWR zones stay
    /// strictly local on SSD until sealed (`FULL`/`FINISH`) or explicitly packed
    /// via `ublk-gdrive-zoned migrate-pack`.
    async fn status_and_autotune_loop(self: Arc<Self>, status_file: PathBuf, dev_id: u32) {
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
                break;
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
        // Cooldown of 120s between superblock option updates to avoid churn
        if let Some(prev) = *last_update {
            if prev.elapsed() < Duration::from_secs(120) {
                return;
            }
        }

        let target_mib = bdp_recommended_dev_readahead_mib(rt_prop_ms, btl_bw_mibs, nr_devs);
        if *last_applied_mib == Some(target_mib) {
            return;
        }

        let val_str = format!("{target_mib}M\n");
        let opt_clone = opt_path.clone();
        let recalc_clone = recalc_path.clone();
        let write_res = tokio::task::spawn_blocking(move || {
            fs::write(&opt_clone, &val_str).map(|()| fs::write(&recalc_clone, "1\n"))
        })
        .await;
        match write_res {
            Ok(Ok(recalc_res)) => {
                // Upstream bcachefs opt_change() does not call recalc_capacity() for
                // dev_readahead, so trigger it explicitly to update VFS bdi->ra_pages live.
                if let Err(e) = recalc_res {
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
            Ok(Err(e)) => {
                debug!(
                    "skipping bcachefs dev_readahead update ({}): {e}",
                    opt_path.display()
                );
            }
            Err(e) => {
                debug!("bcachefs dev_readahead spawn_blocking error: {e}");
            }
        }
    }

    pub async fn status_snapshot(&self) -> Result<StatusSnapshot> {
        let cache_bytes = {
            let cache = self.read_cache.lock().await;
            cache.cur_bytes
        };
        let (staging_bytes, staging_slots_used) = self.current_staging_stats().await;
        let (rt_prop_ms, btl_bw_mibs, win_kib, pf_hits, pf_ram, _has_samples) =
            self.prefetcher.telemetry().await;
        let mut snap = self.state.summary(
            &self.cfg,
            Some(staging_bytes),
            Some(staging_slots_used),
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
        let path = path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let tmp = path.with_extension("tmp");
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(json.as_bytes())?;
            fs::rename(&tmp, &path)?;
            Ok(())
        })
        .await??;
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

pub(crate) fn find_nonzero_tail(path: &std::path::Path, max_len: u64) -> Result<u64> {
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
    use super::*;

    fn test_env(tag: &str, max_open: u32, max_active: u32) -> (PathBuf, DaemonConfig, Arc<MasterKey>) {
        let dir = std::env::temp_dir().join(format!(
            "ugz_be_{}_{}_{}",
            tag,
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let kf = dir.join("master.key");
        MasterKey::create_if_missing(&kf).unwrap();
        let mk = Arc::new(MasterKey::load(&kf).unwrap());
        let rc = dir.join("rclone.conf");
        fs::write(
            &rc,
            "[gdrive]\ntype = drive\nclient_id = cid\nclient_secret = csec\ntoken = {\"access_token\":\"tok\",\"token_type\":\"Bearer\",\"refresh_token\":\"rtok\",\"expiry\":\"2099-01-01T00:00:00Z\"}\n",
        )
        .unwrap();
        let cfg = DaemonConfig {
            zone_size_mib: 1,
            nr_zones: 10,
            conv_zones: 2,
            max_open_zones: max_open,
            max_active_zones: max_active,
            key_file: kf,
            rclone_conf: rc,
            rclone_remote: "gdrive".into(),
            remote_folder: "unit-test".into(),
            daily_upload_limit_gib: 10.0,
            max_upload_mibs: 0.0,
            min_create_interval_ms: 10,
            upload_concurrency: 2,
            read_cache_gib: 0.0,
            read_chunk_kib: 64,
            prefetch_ram_mib: 16,
            read_rate_limit_rps: 0.0,
            read_rate_burst: 4.0,
        };
        (dir, cfg, mk)
    }

    async fn make_backend(
        dir: &Path,
        cfg: &DaemonConfig,
        mk: Arc<MasterKey>,
        init_zones: bool,
    ) -> Arc<ZonedBackend> {
        let state = Arc::new(StateStore::open(dir).unwrap());
        if init_zones {
            state.init_zones(cfg).unwrap();
        }
        let gdrive = Arc::new(
            GDriveClient::from_rclone_conf(
                &cfg.rclone_conf,
                &cfg.rclone_remote,
                &cfg.remote_folder,
                cfg.min_create_interval_ms,
                cfg.read_rate_limit_rps,
                cfg.read_rate_burst,
                Arc::clone(&state),
            )
            .unwrap(),
        );
        ZonedBackend::new_for_test(cfg.clone(), state, gdrive, mk)
            .await
            .unwrap()
    }

    #[test]
    fn parses_bcachefs_sysfs_sizes() {
        assert_eq!(parse_size_to_mib("16.0M\n"), Some(16));
        assert_eq!(parse_size_to_mib("16.0MiB\n"), Some(16));
        assert_eq!(parse_size_to_mib("2.00M"), Some(2));
        assert_eq!(parse_size_to_mib("16777216"), Some(16));
        assert_eq!(parse_size_to_mib("1.0G"), Some(1024));
        assert_eq!(parse_size_to_mib("4096K"), Some(4));
    }

    #[test]
    fn fixed_staging_file_preallocate_and_resize_guard() {
        let dir = std::env::temp_dir().join(format!(
            "ugz_prealloc_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("staging.bin");

        // Preallocate 4 MiB (4 x 1 MiB)
        ensure_staging_file(&path, 4 * 1024 * 1024, None, 4).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 4 * 1024 * 1024);

        // Shrinking to 2 slots when slot 2 is occupied must fail without truncating
        assert!(ensure_staging_file(&path, 2 * 1024 * 1024, Some(2), 2).is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), 4 * 1024 * 1024);

        // Shrinking to 2 slots when max occupied slot is 1 succeeds
        ensure_staging_file(&path, 2 * 1024 * 1024, Some(1), 2).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 2 * 1024 * 1024);

        // Growing back to 3 slots succeeds
        ensure_staging_file(&path, 3 * 1024 * 1024, Some(1), 3).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 3 * 1024 * 1024);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn staging_slot_alloc_read_block_and_wakeup() {
        let (dir, cfg, mk) = test_env("slot_pool", 2, 2);
        let backend = make_backend(&dir, &cfg, mk, true).await;
        let zone_sectors = cfg.zone_sectors();

        // staging.bin is preallocated to exactly 2 * 1 MiB = 2 MiB
        assert_eq!(
            fs::metadata(backend.state.staging_file_path()).unwrap().len(),
            2 * 1024 * 1024
        );

        let d2 = vec![0xAAu8; 128 * 1024];
        let d3 = vec![0xBBu8; 64 * 1024];
        backend.handle_write(2 * zone_sectors, &d2, false).await.unwrap();
        backend.handle_write(3 * zone_sectors, &d3, false).await.unwrap();

        // Reading beyond valid_bytes returns zeros (no stale slot leakage)
        let r2 = backend
            .handle_read(2 * zone_sectors, ((128 + 64) * 1024 / 512) as u32)
            .await
            .unwrap();
        assert_eq!(&r2[..128 * 1024], &d2[..]);
        assert!(r2[128 * 1024..].iter().all(|&b| b == 0));

        // Third open zone rejected immediately with ETOOMANYREFS before waiting for slot
        let d4 = vec![0xCCu8; 64 * 1024];
        assert_eq!(
            backend.handle_write(4 * zone_sectors, &d4, false).await,
            Err(libc::ETOOMANYREFS)
        );

        // Finish zones 2 and 3 so open_zones == 0, but both staging slots remain occupied pending upload
        backend.handle_zone_finish(2 * zone_sectors).await.unwrap();
        backend.handle_zone_finish(3 * zone_sectors).await.unwrap();

        // Spawn write to zone 4: must block waiting for a free staging slot
        let b_clone = Arc::clone(&backend);
        let d4_clone = d4.clone();
        let writer = tokio::spawn(async move {
            b_clone
                .handle_write(4 * zone_sectors, &d4_clone, true)
                .await
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !writer.is_finished(),
            "writer should block while all staging slots are occupied"
        );

        // Simulate uploader committing zone 2 and releasing slot 0
        let z2_slot = backend.state.get_zone(2).unwrap().staging_slot.unwrap();
        assert!(backend.begin_slot_upload(z2_slot, 2));
        backend
            .state
            .mark_zone_cloud_committed(2, 1, "fid_z2", "md5", 12345)
            .unwrap();
        {
            let mut zones = backend.zones.write().await;
            zones[2].storage = StorageState::CloudCommitted;
            zones[2].staging_slot = None;
        }
        backend.finish_slot_upload_commit(z2_slot, 2);

        // Writer wakes promptly, reuses slot 0, and reads back cleanly (tail beyond 64 KiB is zeroed,
        // never exposing old 0xAA bytes written by zone 2 at [64K..128K))
        tokio::time::timeout(Duration::from_secs(2), writer)
            .await
            .expect("writer did not wake up after slot release")
            .unwrap()
            .unwrap();

        assert_eq!(backend.state.get_zone(4).unwrap().staging_slot, Some(z2_slot));
        let r4 = backend
            .handle_read(4 * zone_sectors, (128 * 1024 / 512) as u32)
            .await
            .unwrap();
        assert_eq!(&r4[..64 * 1024], &d4[..]);
        assert!(r4[64 * 1024..].iter().all(|&b| b == 0));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upload_concurrent_zone_reset_draining_reset_guard() {
        let (dir, cfg, mk) = test_env("draining_reset", 1, 1);
        let backend = make_backend(&dir, &cfg, mk, true).await;
        let zone_sectors = cfg.zone_sectors();

        // Fill partial zone 2 and finish it -> slot 0 occupied, StagingPendingUpload
        let d2 = vec![0x55u8; 64 * 1024];
        backend.handle_write(2 * zone_sectors, &d2, false).await.unwrap();
        backend.handle_zone_finish(2 * zone_sectors).await.unwrap();
        assert_eq!(backend.state.get_zone(2).unwrap().staging_slot, Some(0));

        // Uploader starts reading slot 0
        assert!(backend.begin_slot_upload(0, 2));
        assert_eq!(
            backend.slot_state(0),
            SlotState::Active {
                zone_id: 2,
                uploading: true
            }
        );
        assert!(!backend.is_slot_upload_aborted(0, 2));

        // Concurrent ZONE_RESET on zone 2 completes immediately without blocking,
        // marks slot 0 as DrainingReset, and signals uploader to abort.
        backend.handle_zone_reset(2 * zone_sectors).await.unwrap();
        assert_eq!(backend.slot_state(0), SlotState::DrainingReset);
        assert!(backend.is_slot_upload_aborted(0, 2));
        assert_eq!(backend.state.get_zone(2).unwrap().staging_slot, None);
        assert_eq!(backend.state.get_zone(2).unwrap().generation, 2);

        // A new write to zone 3 MUST NOT reuse slot 0 while it is DrainingReset
        let b_clone = Arc::clone(&backend);
        let d3 = vec![0x77u8; 64 * 1024];
        let d3_clone = d3.clone();
        let writer = tokio::spawn(async move {
            b_clone
                .handle_write(3 * zone_sectors, &d3_clone, true)
                .await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !writer.is_finished(),
            "writer must wait until uploader exits DrainingReset slot"
        );

        // Uploader observes abort, exits reading, and releases DrainingReset -> Free
        backend.finish_slot_upload_retry_or_abort(0, 2);
        tokio::time::timeout(Duration::from_secs(2), writer)
            .await
            .expect("writer did not wake after DrainingReset release")
            .unwrap()
            .unwrap();

        assert_eq!(
            backend.slot_state(0),
            SlotState::Active {
                zone_id: 3,
                uploading: false
            }
        );
        let r3 = backend
            .handle_read(3 * zone_sectors, (d3.len() / 512) as u32)
            .await
            .unwrap();
        assert_eq!(r3, d3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn flush_and_fua_persist_wp_for_crash_recovery() {
        let (dir, cfg, mk) = test_env("flush_recover", 4, 4);
        let zone_sectors = cfg.zone_sectors();
        let z2_start = 2 * zone_sectors;

        let p1 = vec![0x11u8; 64 * 1024];
        let p2 = vec![0x22u8; 64 * 1024];
        let p3 = vec![0x33u8; 64 * 1024];
        let p4 = vec![0x44u8; 64 * 1024];

        {
            let backend = make_backend(&dir, &cfg, Arc::clone(&mk), true).await;
            // First write transitions Empty->Open (persisted)
            backend.handle_write(z2_start, &p1, false).await.unwrap();
            assert_eq!(backend.state.get_zone(2).unwrap().valid_bytes, 64 * 1024);

            // Intermediate non-FUA appends advance memory wp but wait for flush
            backend
                .handle_write(z2_start + 128, &p2, false)
                .await
                .unwrap();
            backend
                .handle_write(z2_start + 256, &p3, false)
                .await
                .unwrap();
            assert_eq!(backend.state.get_zone(2).unwrap().valid_bytes, 64 * 1024);

            // handle_flush() persists wp_sector & valid_bytes in one batch transaction
            backend.handle_flush().await.unwrap();
            assert_eq!(backend.state.get_zone(2).unwrap().valid_bytes, 192 * 1024);
            assert_eq!(backend.state.get_zone(2).unwrap().wp_sector, z2_start + 384);

            // FUA write persists immediately without an explicit flush
            backend
                .handle_write(z2_start + 384, &p4, true)
                .await
                .unwrap();
            assert_eq!(backend.state.get_zone(2).unwrap().valid_bytes, 256 * 1024);
            assert_eq!(backend.state.get_zone(2).unwrap().wp_sector, z2_start + 512);
        }

        // Simulate abrupt restart: reload backend from disk and verify exact state & data
        let backend2 = make_backend(&dir, &cfg, mk, false).await;
        let rep = backend2.report_zones(z2_start, 1).await;
        assert_eq!(rep[0].wp_sector, z2_start + 512);
        assert_eq!(rep[0].valid_bytes, 256 * 1024);
        assert_eq!(rep[0].staging_slot, Some(0));

        let read_all = backend2.handle_read(z2_start, 512).await.unwrap();
        assert_eq!(&read_all[0..64 * 1024], &p1[..]);
        assert_eq!(&read_all[64 * 1024..128 * 1024], &p2[..]);
        assert_eq!(&read_all[128 * 1024..192 * 1024], &p3[..]);
        assert_eq!(&read_all[192 * 1024..256 * 1024], &p4[..]);

        // Subsequent append continues cleanly at recovered WP
        let p5 = vec![0x55u8; 64 * 1024];
        backend2
            .handle_write(z2_start + 512, &p5, true)
            .await
            .unwrap();
        assert_eq!(backend2.state.get_zone(2).unwrap().valid_bytes, 320 * 1024);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn legacy_db_and_staging_files_auto_migration() {
        let (dir, cfg, mk) = test_env("legacy_mig", 2, 2);
        let zone_sectors = cfg.zone_sectors();
        let zone_bytes = cfg.zone_size_bytes();

        // 1. Manually construct a legacy SQLite DB WITHOUT `staging_slot` column
        {
            let conn = rusqlite::Connection::open(dir.join("state.db")).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE zones (
                    zone_id        INTEGER PRIMARY KEY,
                    is_conv        INTEGER NOT NULL,
                    cond           INTEGER NOT NULL,
                    wp_sector      INTEGER NOT NULL,
                    generation     INTEGER NOT NULL,
                    storage        INTEGER NOT NULL,
                    valid_bytes    INTEGER NOT NULL,
                    encrypted_size INTEGER NOT NULL,
                    gdrive_file_id TEXT,
                    gdrive_md5     TEXT
                );
                "#,
            )
            .unwrap();
            for z in 0..cfg.nr_zones {
                let is_conv = z < cfg.conv_zones;
                let cond = if is_conv { 0i64 } else { ZONE_COND_EMPTY as i64 };
                let wp = if is_conv {
                    u64::MAX as i64
                } else {
                    ((z as u64) * zone_sectors) as i64
                };
                conn.execute(
                    "INSERT INTO zones VALUES (?1, ?2, ?3, ?4, 1, 0, 0, 0, NULL, NULL)",
                    rusqlite::params![z, if is_conv { 1 } else { 0 }, cond, wp],
                )
                .unwrap();
            }
            // Zone 2: OPEN in DB with stale 64 KiB wp, while legacy file actually has 192 KiB
            conn.execute(
                "UPDATE zones SET cond=?2, wp_sector=?3, valid_bytes=?4 WHERE zone_id=2",
                rusqlite::params![
                    2,
                    ZONE_COND_IMP_OPEN as i64,
                    (2 * zone_sectors + 128) as i64,
                    (64 * 1024) as i64,
                ],
            )
            .unwrap();
            // Zone 3: FULL StagingPendingUpload with full 1 MiB legacy file
            conn.execute(
                "UPDATE zones SET cond=?2, wp_sector=?3, storage=1, valid_bytes=?4 WHERE zone_id=3",
                rusqlite::params![
                    3,
                    ZONE_COND_FULL as i64,
                    (4 * zone_sectors) as i64,
                    zone_bytes as i64,
                ],
            )
            .unwrap();
        }

        // Write legacy staging/zone_*.raw files
        fs::create_dir_all(dir.join("staging")).unwrap();
        let z2_bytes: Vec<u8> = (0..(192 * 1024)).map(|i| ((i * 13 + 1) & 0xff) as u8).collect();
        let z3_bytes: Vec<u8> = (0..(zone_bytes as usize))
            .map(|i| ((i * 17 + 5) & 0xff) as u8)
            .collect();
        let legacy_z2 = dir.join("staging").join("zone_000002.raw");
        let legacy_z3 = dir.join("staging").join("zone_000003.raw");
        fs::write(&legacy_z2, &z2_bytes).unwrap();
        fs::write(&legacy_z3, &z3_bytes).unwrap();

        // 2. Attempting to start with only 1 slot must refuse cleanly without deleting legacy files
        let mut too_small_cfg = cfg.clone();
        too_small_cfg.max_open_zones = 1;
        too_small_cfg.max_active_zones = 1;
        {
            let state = Arc::new(StateStore::open(&dir).unwrap());
            let gdrive = Arc::new(
                GDriveClient::from_rclone_conf(
                    &cfg.rclone_conf,
                    "gdrive",
                    "unit-test",
                    10,
                    0.0,
                    4.0,
                    Arc::clone(&state),
                )
                .unwrap(),
            );
            assert!(
                ZonedBackend::new_for_test(too_small_cfg, state, gdrive, Arc::clone(&mk))
                    .await
                    .is_err()
            );
            assert!(legacy_z2.exists());
            assert!(legacy_z3.exists());
        }

        // 3. Booting with 2 slots migrates both files losslessly into staging.bin and cleans legacy files
        let backend = make_backend(&dir, &cfg, mk, false).await;
        assert!(!legacy_z2.exists());
        assert!(!legacy_z3.exists());
        assert_eq!(
            fs::metadata(backend.state.staging_file_path()).unwrap().len(),
            2 * zone_bytes
        );

        let rec2 = backend.state.get_zone(2).unwrap();
        let rec3 = backend.state.get_zone(3).unwrap();
        assert_eq!(rec2.valid_bytes, 192 * 1024);
        assert_eq!(rec2.wp_sector, 2 * zone_sectors + 384);
        assert!(rec2.staging_slot.is_some());
        assert_eq!(rec3.valid_bytes, zone_bytes);
        assert_eq!(rec3.storage, StorageState::StagingPendingUpload);
        assert!(rec3.staging_slot.is_some());
        assert_ne!(rec2.staging_slot, rec3.staging_slot);

        let r2 = backend
            .handle_read(2 * zone_sectors, (z2_bytes.len() / 512) as u32)
            .await
            .unwrap();
        assert_eq!(r2, z2_bytes);
        let r3 = backend
            .handle_read(3 * zone_sectors, (z3_bytes.len() / 512) as u32)
            .await
            .unwrap();
        assert_eq!(r3, z3_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_upload_quota_reservation_and_slot_claim_isolation() {
        let (dir, mut cfg, mk) = test_env("conc_upload", 2, 4);
        cfg.daily_upload_limit_gib = 1.0;
        let backend = make_backend(&dir, &cfg, mk, true).await;
        let zone_sectors = cfg.zone_sectors();
        let gib = cfg.daily_upload_limit_bytes();

        // Fill and finish two distinct zones (2 and 3) into two separate staging slots
        let d2 = vec![0xA1u8; 64 * 1024];
        let d3 = vec![0xB2u8; 64 * 1024];
        backend.handle_write(2 * zone_sectors, &d2, false).await.unwrap();
        backend.handle_write(3 * zone_sectors, &d3, false).await.unwrap();
        backend.handle_zone_finish(2 * zone_sectors).await.unwrap();
        backend.handle_zone_finish(3 * zone_sectors).await.unwrap();

        let s2 = backend.state.get_zone(2).unwrap().staging_slot.unwrap();
        let s3 = backend.state.get_zone(3).unwrap().staging_slot.unwrap();
        assert_ne!(s2, s3);

        // Two workers can claim distinct zones concurrently, while a duplicate claim on zone 2 is rejected
        assert!(backend.begin_slot_upload(s2, 2));
        assert!(backend.is_zone_uploading(2));
        assert!(!backend.begin_slot_upload(s2, 2));
        assert!(backend.begin_slot_upload(s3, 3));
        assert!(backend.is_zone_uploading(3));

        // Shared 24h quota reservation accounts for in-flight bytes across concurrent workers
        let g1 = backend
            .try_reserve_upload_quota(600 * 1024 * 1024, gib)
            .unwrap()
            .expect("first 600 MiB reservation should succeed");
        let g2 = backend
            .try_reserve_upload_quota(500 * 1024 * 1024, gib)
            .unwrap();
        assert!(
            g2.is_err(),
            "second 500 MiB reservation must block because 600+500 MiB > 1 GiB limit"
        );
        let g3 = backend
            .try_reserve_upload_quota(400 * 1024 * 1024, gib)
            .unwrap()
            .expect("400 MiB reservation fits within 1 GiB alongside 600 MiB in-flight");
        drop(g1);
        // After dropping g1, 600 MiB is immediately available again
        let _g4 = backend
            .try_reserve_upload_quota(600 * 1024 * 1024, gib)
            .unwrap()
            .expect("releasing first reservation must restore quota headroom");
        drop(g3);

        backend.finish_slot_upload_retry_or_abort(s2, 2);
        backend.finish_slot_upload_retry_or_abort(s3, 3);
        assert!(!backend.is_zone_uploading(2));
        assert!(!backend.is_zone_uploading(3));

        let _ = fs::remove_dir_all(&dir);
    }
}
