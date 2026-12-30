use crate::config::{DaemonConfig, SECTOR_SIZE};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ZONE_COND_NOT_WP: u8 = 0x0;
pub const ZONE_COND_EMPTY: u8 = 0x1;
pub const ZONE_COND_IMP_OPEN: u8 = 0x2;
pub const ZONE_COND_EXP_OPEN: u8 = 0x3;
pub const ZONE_COND_CLOSED: u8 = 0x4;
pub const ZONE_COND_FULL: u8 = 0xE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum StorageState {
    /// Empty or actively written in local staging (not yet queued for upload)
    LocalOnly = 0,
    /// Full / Finished in local staging, queued or actively uploading to Google Drive
    StagingPendingUpload = 1,
    /// Uploaded to Google Drive, verified by MD5, local staging file removed
    CloudCommitted = 2,
}

impl StorageState {
    pub fn from_i64(v: i64) -> Self {
        match v {
            1 => Self::StagingPendingUpload,
            2 => Self::CloudCommitted,
            _ => Self::LocalOnly,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ZoneRecord {
    pub zone_id: u32,
    pub is_conv: bool,
    pub cond: u8,
    pub wp_sector: u64,
    pub generation: u64,
    pub storage: StorageState,
    pub valid_bytes: u64,
    pub encrypted_size: u64,
    pub gdrive_file_id: Option<String>,
    pub gdrive_md5: Option<String>,
    pub staging_slot: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct PendingDelete {
    pub id: i64,
    pub file_id: String,
    pub zone_id: u32,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusSnapshot {
    pub nr_zones: u32,
    pub conv_zones: u32,
    pub zone_size_mib: u64,
    pub max_open_zones: u32,
    pub max_active_zones: u32,
    pub empty_zones: u32,
    pub open_zones: u32,
    pub closed_zones: u32,
    pub full_zones: u32,
    pub staging_pending_upload: u32,
    pub cloud_committed: u32,
    pub cloud_committed_bytes: u64,
    pub pending_deletes: u32,
    pub upload_used_24h_bytes: u64,
    pub upload_limit_24h_bytes: u64,
    pub quota_throttled: bool,
    pub staging_bytes: u64,
    pub staging_capacity_bytes: u64,
    pub staging_slots_total: u32,
    pub staging_slots_used: u32,
    pub read_cache_bytes: u64,
    pub cloud_reads_total: u64,
    pub cache_hits_total: u64,
    pub uploads_completed_total: u64,
    pub deletes_completed_total: u64,
    pub bbr_rt_prop_ms: f64,
    pub bbr_btl_bw_mibs: f64,
    pub bbr_window_kib: usize,
    pub bbr_dev_readahead_mib: u64,
    pub prefetch_hits_total: u64,
    pub prefetch_ram_bytes: usize,
    pub read_rate_limit_rps: f64,
    pub read_rate_waits_total: u64,
    pub read_rate_wait_ms_total: u64,
}

pub struct StateStore {
    conn: Mutex<Connection>,
    data_dir: PathBuf,
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl StateStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let db_path = data_dir.join("state.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed to open SQLite DB at {}", db_path.display()))?;
        // Use TRUNCATE + mmap_size=0 instead of WAL so SQLite never mmaps a -shm
        // file that could fault into Linux balance_dirty_pages() under heavy ublk writeback.
        conn.pragma_update(None, "journal_mode", "TRUNCATE")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "mmap_size", 0)?;
        conn.pragma_update(None, "busy_timeout", 30_000)?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS zones (
                zone_id        INTEGER PRIMARY KEY,
                is_conv        INTEGER NOT NULL,
                cond           INTEGER NOT NULL,
                wp_sector      INTEGER NOT NULL,
                generation     INTEGER NOT NULL,
                storage        INTEGER NOT NULL,
                valid_bytes    INTEGER NOT NULL,
                encrypted_size INTEGER NOT NULL,
                gdrive_file_id TEXT,
                gdrive_md5     TEXT,
                staging_slot   INTEGER
            );

            CREATE TABLE IF NOT EXISTS upload_ledger (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_epoch INTEGER NOT NULL,
                bytes    INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_upload_ledger_ts ON upload_ledger(ts_epoch);

            CREATE TABLE IF NOT EXISTS pending_deletes (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id    TEXT NOT NULL,
                zone_id    INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS kv_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            "#,
        )?;
        // Idempotent schema migration for existing state.db created before single-file staging.bin
        {
            let mut has_staging_slot = false;
            let mut stmt = conn.prepare("PRAGMA table_info(zones)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for col in cols {
                if col? == "staging_slot" {
                    has_staging_slot = true;
                    break;
                }
            }
            if !has_staging_slot {
                conn.execute("ALTER TABLE zones ADD COLUMN staging_slot INTEGER", [])?;
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            data_dir: data_dir.to_path_buf(),
        })
    }

    pub fn init_zones(&self, cfg: &DaemonConfig) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let existing: i64 = conn.query_row("SELECT COUNT(*) FROM zones", [], |r| r.get(0))?;
        if existing > 0 {
            return Ok(());
        }
        let zone_sectors = cfg.zone_sectors();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO zones (zone_id, is_conv, cond, wp_sector, generation, storage, valid_bytes, encrypted_size, gdrive_file_id, gdrive_md5, staging_slot)
                 VALUES (?1, ?2, ?3, ?4, 1, 0, 0, 0, NULL, NULL, NULL)",
            )?;
            for z in 0..cfg.nr_zones {
                let is_conv = z < cfg.conv_zones;
                let cond = if is_conv {
                    ZONE_COND_NOT_WP
                } else {
                    ZONE_COND_EMPTY
                };
                let wp = if is_conv {
                    u64::MAX
                } else {
                    (z as u64) * zone_sectors
                };
                stmt.execute(params![
                    z,
                    if is_conv { 1 } else { 0 },
                    cond as i64,
                    wp as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_all_zones(&self) -> Result<Vec<ZoneRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT zone_id, is_conv, cond, wp_sector, generation, storage, valid_bytes, encrypted_size, gdrive_file_id, gdrive_md5, staging_slot
             FROM zones ORDER BY zone_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ZoneRecord {
                zone_id: r.get::<_, u32>(0)?,
                is_conv: r.get::<_, i64>(1)? != 0,
                cond: r.get::<_, i64>(2)? as u8,
                wp_sector: r.get::<_, i64>(3)? as u64,
                generation: r.get::<_, i64>(4)? as u64,
                storage: StorageState::from_i64(r.get::<_, i64>(5)?),
                valid_bytes: r.get::<_, i64>(6)? as u64,
                encrypted_size: r.get::<_, i64>(7)? as u64,
                gdrive_file_id: r.get(8)?,
                gdrive_md5: r.get(9)?,
                staging_slot: r.get::<_, Option<i64>>(10)?.map(|v| v as u32),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    #[allow(dead_code)]
    pub fn get_zone(&self, zone_id: u32) -> Result<ZoneRecord> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT zone_id, is_conv, cond, wp_sector, generation, storage, valid_bytes, encrypted_size, gdrive_file_id, gdrive_md5, staging_slot
             FROM zones WHERE zone_id = ?1",
            params![zone_id],
            |r| {
                Ok(ZoneRecord {
                    zone_id: r.get::<_, u32>(0)?,
                    is_conv: r.get::<_, i64>(1)? != 0,
                    cond: r.get::<_, i64>(2)? as u8,
                    wp_sector: r.get::<_, i64>(3)? as u64,
                    generation: r.get::<_, i64>(4)? as u64,
                    storage: StorageState::from_i64(r.get::<_, i64>(5)?),
                    valid_bytes: r.get::<_, i64>(6)? as u64,
                    encrypted_size: r.get::<_, i64>(7)? as u64,
                    gdrive_file_id: r.get(8)?,
                    gdrive_md5: r.get(9)?,
                    staging_slot: r.get::<_, Option<i64>>(10)?.map(|v| v as u32),
                })
            },
        )
        .with_context(|| format!("zone {zone_id} not found in state.db"))
    }

    pub fn update_zone(&self, rec: &ZoneRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE zones SET cond=?2, wp_sector=?3, generation=?4, storage=?5, valid_bytes=?6, encrypted_size=?7, gdrive_file_id=?8, gdrive_md5=?9, staging_slot=?10
             WHERE zone_id=?1",
            params![
                rec.zone_id,
                rec.cond as i64,
                rec.wp_sector as i64,
                rec.generation as i64,
                rec.storage as i64,
                rec.valid_bytes as i64,
                rec.encrypted_size as i64,
                rec.gdrive_file_id,
                rec.gdrive_md5,
                rec.staging_slot.map(|s| s as i64),
            ],
        )?;
        Ok(())
    }

    /// Persist a batch of ZoneRecords in a single atomic SQLite transaction.
    pub fn update_zones_batch(&self, recs: &[ZoneRecord]) -> Result<()> {
        if recs.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "UPDATE zones SET cond=?2, wp_sector=?3, generation=?4, storage=?5, valid_bytes=?6, encrypted_size=?7, gdrive_file_id=?8, gdrive_md5=?9, staging_slot=?10
                 WHERE zone_id=?1",
            )?;
            for rec in recs {
                stmt.execute(params![
                    rec.zone_id,
                    rec.cond as i64,
                    rec.wp_sector as i64,
                    rec.generation as i64,
                    rec.storage as i64,
                    rec.valid_bytes as i64,
                    rec.encrypted_size as i64,
                    rec.gdrive_file_id,
                    rec.gdrive_md5,
                    rec.staging_slot.map(|s| s as i64),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Monotonically advance `wp_sector` / `valid_bytes` for active local-only SWR zones
    /// during `handle_flush()` in a single transaction, without ever clobbering concurrent
    /// `ZONE_RESET`, `FULL`/`FINISH`, or `CloudCommitted` transitions.
    pub fn flush_active_zones_batch(&self, recs: &[ZoneRecord]) -> Result<()> {
        if recs.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "UPDATE zones
                    SET wp_sector = MAX(wp_sector, ?2),
                        valid_bytes = MAX(valid_bytes, ?3)
                  WHERE zone_id = ?1
                    AND generation = ?4
                    AND storage = 0
                    AND staging_slot IS NOT NULL",
            )?;
            for rec in recs {
                if rec.is_conv || rec.storage != StorageState::LocalOnly || rec.staging_slot.is_none() {
                    continue;
                }
                stmt.execute(params![
                    rec.zone_id,
                    rec.wp_sector as i64,
                    rec.valid_bytes as i64,
                    rec.generation as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically reset zone in DB and enqueue old GDrive file for permanent deletion.
    pub fn reset_zone_and_enqueue_delete(
        &self,
        zone_id: u32,
        zone_start_sector: u64,
    ) -> Result<(u64, Option<String>)> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let (old_gen, old_file): (i64, Option<String>) = tx.query_row(
            "SELECT generation, gdrive_file_id FROM zones WHERE zone_id = ?1",
            params![zone_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let new_gen = (old_gen as u64) + 1;
        tx.execute(
            "UPDATE zones SET cond=?2, wp_sector=?3, generation=?4, storage=0, valid_bytes=0, encrypted_size=0, gdrive_file_id=NULL, gdrive_md5=NULL, staging_slot=NULL
             WHERE zone_id=?1",
            params![zone_id, ZONE_COND_EMPTY as i64, zone_start_sector as i64, new_gen as i64],
        )?;
        if let Some(ref fid) = old_file {
            tx.execute(
                "INSERT INTO pending_deletes (file_id, zone_id, generation, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![fid, zone_id, old_gen, now_epoch()],
            )?;
        }
        tx.commit()?;
        Ok((new_gen, old_file))
    }

    pub fn list_pending_uploads(&self) -> Result<Vec<ZoneRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT zone_id, is_conv, cond, wp_sector, generation, storage, valid_bytes, encrypted_size, gdrive_file_id, gdrive_md5, staging_slot
             FROM zones WHERE is_conv = 0 AND storage = 1 ORDER BY zone_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ZoneRecord {
                zone_id: r.get::<_, u32>(0)?,
                is_conv: false,
                cond: r.get::<_, i64>(2)? as u8,
                wp_sector: r.get::<_, i64>(3)? as u64,
                generation: r.get::<_, i64>(4)? as u64,
                storage: StorageState::StagingPendingUpload,
                valid_bytes: r.get::<_, i64>(6)? as u64,
                encrypted_size: r.get::<_, i64>(7)? as u64,
                gdrive_file_id: r.get(8)?,
                gdrive_md5: r.get(9)?,
                staging_slot: r.get::<_, Option<i64>>(10)?.map(|v| v as u32),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn mark_zone_cloud_committed(
        &self,
        zone_id: u32,
        expected_gen: u64,
        file_id: &str,
        md5: &str,
        encrypted_size: u64,
    ) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute(
            "UPDATE zones SET storage=2, gdrive_file_id=?3, gdrive_md5=?4, encrypted_size=?5, staging_slot=NULL
             WHERE zone_id=?1 AND generation=?2 AND storage=1",
            params![zone_id, expected_gen as i64, file_id, md5, encrypted_size as i64],
        )?;
        Ok(changed > 0)
    }

    pub fn enqueue_delete(&self, file_id: &str, zone_id: u32, generation: u64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO pending_deletes (file_id, zone_id, generation, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![file_id, zone_id, generation as i64, now_epoch()],
        )?;
        Ok(())
    }

    pub fn list_pending_deletes(&self, limit: usize) -> Result<Vec<PendingDelete>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, file_id, zone_id, generation FROM pending_deletes ORDER BY id ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(PendingDelete {
                id: r.get(0)?,
                file_id: r.get(1)?,
                zone_id: r.get::<_, u32>(2)?,
                generation: r.get::<_, i64>(3)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn remove_pending_delete(&self, id: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM pending_deletes WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Record uploaded bytes in rolling 24h quota ledger and prune records older than 24h.
    pub fn record_upload_bytes(&self, bytes: u64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = now_epoch();
        conn.execute(
            "INSERT INTO upload_ledger (ts_epoch, bytes) VALUES (?1, ?2)",
            params![now, bytes as i64],
        )?;
        conn.execute(
            "DELETE FROM upload_ledger WHERE ts_epoch < ?1",
            params![now - 86_400],
        )?;
        Ok(())
    }

    /// Return total uploaded bytes over the trailing 24-hour rolling window.
    pub fn upload_used_24h_bytes(&self) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        let cutoff = now_epoch() - 86_400;
        let total: i64 = conn.query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM upload_ledger WHERE ts_epoch >= ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    /// Compute how long to wait before `needed_bytes` fits inside `limit_bytes` in the 24h rolling window.
    pub fn quota_wait_duration(&self, needed_bytes: u64, limit_bytes: u64) -> Result<Option<Duration>> {
        let conn = self.conn.lock().unwrap();
        let now = now_epoch();
        let cutoff = now - 86_400;
        let used: i64 = conn.query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM upload_ledger WHERE ts_epoch >= ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        let used = used.max(0) as u64;
        if used.saturating_add(needed_bytes) <= limit_bytes {
            return Ok(None);
        }
        let excess = used.saturating_add(needed_bytes).saturating_sub(limit_bytes);
        let mut stmt = conn.prepare(
            "SELECT ts_epoch, bytes FROM upload_ledger WHERE ts_epoch >= ?1 ORDER BY ts_epoch ASC",
        )?;
        let mut rows = stmt.query(params![cutoff])?;
        let mut freed: u64 = 0;
        let mut unlock_ts = now + 60;
        while let Some(row) = rows.next()? {
            let ts: i64 = row.get(0)?;
            let b: i64 = row.get(1)?;
            freed = freed.saturating_add(b.max(0) as u64);
            if freed >= excess {
                unlock_ts = ts + 86_401;
                break;
            }
        }
        let wait_secs = (unlock_ts - now).clamp(5, 3600) as u64;
        Ok(Some(Duration::from_secs(wait_secs)))
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let val = conn
            .query_row("SELECT v FROM kv_meta WHERE k = ?1", params![key], |r| r.get(0))
            .optional()?;
        Ok(val)
    }

    pub fn kv_set(&self, key: &str, val: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO kv_meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, val],
        )?;
        Ok(())
    }

    pub fn count_pending_deletes(&self) -> Result<u32> {
        let conn = self.conn.lock().unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM pending_deletes", [], |r| r.get(0))?;
        Ok(n as u32)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn summary(
        &self,
        cfg: &DaemonConfig,
        staging_bytes_override: Option<u64>,
        staging_slots_used_override: Option<u32>,
        read_cache_bytes: u64,
        quota_throttled: bool,
        cloud_reads_total: u64,
        cache_hits_total: u64,
        uploads_completed_total: u64,
        deletes_completed_total: u64,
    ) -> Result<StatusSnapshot> {
        let zones = self.load_all_zones()?;
        let mut empty = 0u32;
        let mut open = 0u32;
        let mut closed = 0u32;
        let mut full = 0u32;
        let mut pending_up = 0u32;
        let mut cloud_ok = 0u32;
        let mut cloud_bytes = 0u64;
        let mut db_staging_bytes = 0u64;
        let mut db_staging_slots_used = 0u32;

        for z in &zones {
            if z.is_conv {
                continue;
            }
            match z.cond {
                ZONE_COND_EMPTY => empty += 1,
                ZONE_COND_IMP_OPEN | ZONE_COND_EXP_OPEN => open += 1,
                ZONE_COND_CLOSED => closed += 1,
                ZONE_COND_FULL => full += 1,
                _ => {}
            }
            if z.staging_slot.is_some() {
                db_staging_slots_used += 1;
                db_staging_bytes += z.valid_bytes;
            }
            match z.storage {
                StorageState::StagingPendingUpload => pending_up += 1,
                StorageState::CloudCommitted => {
                    cloud_ok += 1;
                    cloud_bytes += z.encrypted_size;
                }
                StorageState::LocalOnly => {}
            }
        }
        let used_24h = self.upload_used_24h_bytes()?;
        let pending_del = self.count_pending_deletes()?;
        Ok(StatusSnapshot {
            nr_zones: cfg.nr_zones,
            conv_zones: cfg.conv_zones,
            zone_size_mib: cfg.zone_size_mib,
            max_open_zones: cfg.max_open_zones,
            max_active_zones: cfg.max_active_zones,
            empty_zones: empty,
            open_zones: open,
            closed_zones: closed,
            full_zones: full,
            staging_pending_upload: pending_up,
            cloud_committed: cloud_ok,
            cloud_committed_bytes: cloud_bytes,
            pending_deletes: pending_del,
            upload_used_24h_bytes: used_24h,
            upload_limit_24h_bytes: cfg.daily_upload_limit_bytes(),
            quota_throttled,
            staging_bytes: staging_bytes_override.unwrap_or(db_staging_bytes),
            staging_capacity_bytes: cfg.staging_capacity_bytes(),
            staging_slots_total: cfg.staging_slot_count(),
            staging_slots_used: staging_slots_used_override.unwrap_or(db_staging_slots_used),
            read_cache_bytes,
            cloud_reads_total,
            cache_hits_total,
            uploads_completed_total,
            deletes_completed_total,
            bbr_rt_prop_ms: 0.0,
            bbr_btl_bw_mibs: 0.0,
            bbr_window_kib: 0,
            bbr_dev_readahead_mib: 0,
            prefetch_hits_total: 0,
            prefetch_ram_bytes: 0,
            read_rate_limit_rps: cfg.read_rate_limit_rps,
            read_rate_waits_total: 0,
            read_rate_wait_ms_total: 0,
        })
    }

    pub fn conv_zone_path(&self, zone_id: u32) -> PathBuf {
        self.data_dir.join("conv").join(format!("conv_{zone_id:06x}.raw"))
    }

    pub fn staging_file_path(&self) -> PathBuf {
        self.data_dir.join("staging.bin")
    }

    /// Legacy per-zone staging file path (`staging/zone_<hex>.raw`), retained for
    /// automatic startup migration and legacy compatibility.
    pub fn staging_zone_path(&self, zone_id: u32) -> PathBuf {
        self.data_dir.join("staging").join(format!("zone_{zone_id:06x}.raw"))
    }

    pub fn read_cache_dir(&self) -> PathBuf {
        self.data_dir.join("cache")
    }

    pub fn zone_start_sector(cfg: &DaemonConfig, zone_id: u32) -> u64 {
        (zone_id as u64) * cfg.zone_sectors()
    }

    pub fn valid_bytes_from_wp(cfg: &DaemonConfig, zone_id: u32, wp_sector: u64) -> u64 {
        let start = Self::zone_start_sector(cfg, zone_id);
        wp_sector.saturating_sub(start) * SECTOR_SIZE
    }

    /// Resize the zone table to `new_nr_zones`.
    /// When shrinking, returns any cloud `gdrive_file_id`s in `[new_nr_zones, old_nr_zones)`
    /// (refusing non-empty zones unless `force_delete_tail` is true).
    pub fn resize_zones(
        &self,
        cfg: &DaemonConfig,
        new_nr_zones: u32,
        force_delete_tail: bool,
    ) -> Result<Vec<String>> {
        if new_nr_zones <= cfg.conv_zones {
            anyhow::bail!(
                "new_nr_zones ({new_nr_zones}) must be > conv_zones ({})",
                cfg.conv_zones
            );
        }
        let mut conn = self.conn.lock().unwrap();
        let old_nr_zones: u32 =
            conn.query_row("SELECT COUNT(*) FROM zones", [], |r| r.get::<_, i64>(0))? as u32;

        let mut deleted_cloud_ids = Vec::new();
        if new_nr_zones < old_nr_zones {
            {
                let mut stmt = conn.prepare(
                    "SELECT zone_id, cond, storage, gdrive_file_id FROM zones WHERE zone_id >= ?1 ORDER BY zone_id",
                )?;
                let rows = stmt.query_map(params![new_nr_zones as i64], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u32,
                        r.get::<_, i64>(1)? as u8,
                        StorageState::from_i64(r.get::<_, i64>(2)?),
                        r.get::<_, Option<String>>(3)?,
                    ))
                })?;
                for row in rows {
                    let (zid, cond, storage, fid) = row?;
                    if !force_delete_tail
                        && (cond != ZONE_COND_EMPTY || storage != StorageState::LocalOnly)
                    {
                        anyhow::bail!(
                            "refusing to shrink past non-empty zone {} (cond=0x{:x}, storage={:?}); \
                             shrink bcachefs first (`bcachefs device resize`) or pass --force-delete-tail",
                            zid,
                            cond,
                            storage
                        );
                    }
                    if let Some(id) = fid {
                        deleted_cloud_ids.push(id);
                    }
                }
            }
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM zones WHERE zone_id >= ?1", params![new_nr_zones as i64])?;
            tx.commit()?;
        } else if new_nr_zones > old_nr_zones {
            let zone_sectors = cfg.zone_sectors();
            let tx = conn.transaction()?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO zones (zone_id, is_conv, cond, wp_sector, generation, storage, valid_bytes, encrypted_size, staging_slot)
                     VALUES (?1, 0, ?2, ?3, 1, 0, 0, 0, NULL)",
                )?;
                for z in old_nr_zones..new_nr_zones {
                    let start_sec = (z as u64) * zone_sectors;
                    stmt.execute(params![z as i64, ZONE_COND_EMPTY as i64, start_sec as i64])?;
                }
            }
            tx.commit()?;
        }
        Ok(deleted_cloud_ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_throttling_and_zone_reset() {
        let tmp = std::env::temp_dir().join(format!("ugz_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let cfg = DaemonConfig {
            zone_size_mib: 256,
            nr_zones: 16,
            conv_zones: 2,
            max_open_zones: 4,
            max_active_zones: 8,
            key_file: tmp.join("k"),
            rclone_conf: tmp.join("r"),
            rclone_remote: "gdrive".into(),
            remote_folder: "test".into(),
            daily_upload_limit_gib: 1.0,
            max_upload_mibs: 0.0,
            min_create_interval_ms: 100,
            upload_concurrency: 2,
            read_cache_gib: 1.0,
            read_chunk_kib: 1024,
            prefetch_ram_mib: 64,
            read_rate_limit_rps: 20.0,
            read_rate_burst: 12.0,
        };
        let store = StateStore::open(&tmp).unwrap();
        store.init_zones(&cfg).unwrap();

        // Quota enforcement: 1 GiB limit
        let gib = 1024 * 1024 * 1024u64;
        assert!(store.quota_wait_duration(512 * 1024 * 1024, gib).unwrap().is_none());
        store.record_upload_bytes(800 * 1024 * 1024).unwrap();
        assert!(store.quota_wait_duration(256 * 1024 * 1024, gib).unwrap().is_some());
        assert!(store.quota_wait_duration(200 * 1024 * 1024, gib).unwrap().is_none());

        // Zone commit + reset clears staging_slot, increments generation and enqueues delete
        let mut z2 = store.get_zone(2).unwrap();
        z2.cond = ZONE_COND_FULL;
        z2.storage = StorageState::StagingPendingUpload;
        z2.staging_slot = Some(3);
        store.update_zone(&z2).unwrap();
        assert_eq!(store.get_zone(2).unwrap().staging_slot, Some(3));
        assert!(store
            .mark_zone_cloud_committed(2, 1, "file_abc", "deadbeef", 12345)
            .unwrap());
        assert_eq!(store.get_zone(2).unwrap().staging_slot, None);
        let (new_gen, old_fid) = store
            .reset_zone_and_enqueue_delete(2, StateStore::zone_start_sector(&cfg, 2))
            .unwrap();
        assert_eq!(new_gen, 2);
        assert_eq!(old_fid.as_deref(), Some("file_abc"));
        assert_eq!(store.get_zone(2).unwrap().staging_slot, None);
        assert_eq!(store.list_pending_deletes(10).unwrap().len(), 1);

        // Shrink fails if a tail zone is non-empty, succeeds once empty
        let mut z12 = store.get_zone(12).unwrap();
        z12.cond = ZONE_COND_FULL;
        z12.storage = StorageState::CloudCommitted;
        z12.gdrive_file_id = Some("file_tail".into());
        store.update_zone(&z12).unwrap();
        assert!(store.resize_zones(&cfg, 10, false).is_err());

        let deleted = store.resize_zones(&cfg, 10, true).unwrap();
        assert_eq!(deleted, vec!["file_tail".to_string()]);
        assert_eq!(store.load_all_zones().unwrap().len(), 10);

        // Grow back to 12 zones
        let deleted2 = store.resize_zones(&cfg, 12, false).unwrap();
        assert!(deleted2.is_empty());
        assert_eq!(store.load_all_zones().unwrap().len(), 12);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
