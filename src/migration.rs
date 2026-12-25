use crate::backend::find_nonzero_tail;
use crate::config::{DaemonConfig, LOGICAL_BLOCK_SIZE, SECTOR_SIZE};
use crate::crypto::MasterKey;
use crate::gdrive::GDriveClient;
use crate::state::{
    StateStore, StorageState, ZONE_COND_CLOSED, ZONE_COND_EXP_OPEN, ZONE_COND_FULL,
    ZONE_COND_IMP_OPEN,
};
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

pub const MIGRATION_MANIFEST_NAME: &str = "migration_manifest.enc";
const MIGRATION_MANIFEST_PURPOSE: &[u8] = b"ublk-gdrive-zoned-migration-manifest-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigratedPart {
    pub zone_id: u32,
    pub zone_id_tag: u32,
    pub generation: u64,
    pub valid_bytes: u64,
    pub file_id: String,
    pub md5_hex: String,
    pub remote_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationManifest {
    pub version: u32,
    pub created_at: String,
    pub bundle_id: String,
    pub config: DaemonConfig,
    pub state_db_file_id: String,
    pub state_db_generation: u64,
    pub state_db_plain_bytes: u64,
    pub state_db_md5: String,
    pub conv_zones: Vec<MigratedPart>,
    pub dirty_swr_zones: Vec<MigratedPart>,
}

/// Pack and stream-upload all local-only state (`config.json`, `state.db`, non-empty
/// `conv/` zones, and any dirty/open/staging SWR zones) to Google Drive `meta/`
/// as an encrypted migration bundle so another machine can restore and mount cleanly.
///
/// Must be run while `ublk-gdrive-zoned serve` is stopped and `/mnt/...` is unmounted.
pub async fn migrate_pack(
    data_dir: &Path,
    cfg: &DaemonConfig,
    master_key: &MasterKey,
    gdrive: &GDriveClient,
    state: &StateStore,
    allow_pending_uploads: bool,
) -> Result<MigrationManifest> {
    let snap = state.summary(cfg, 0, 0, false, 0, 0, 0, 0)?;
    if !allow_pending_uploads && (snap.staging_pending_upload > 0 || snap.pending_deletes > 0) {
        bail!(
            "refusing migrate-pack with {} pending full uploads and {} pending deletes; \
             run `drain` first (or pass --allow-pending-uploads to include them in the migration bundle)",
            snap.staging_pending_upload,
            snap.pending_deletes
        );
    }

    // Reconcile any open SWR zones whose WP advanced in O_DIRECT staging files before shutdown
    let zone_sectors = cfg.zone_sectors();
    let zone_bytes = cfg.zone_size_bytes();
    let mut zones = state.load_all_zones()?;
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
                    state.update_zone(z)?;
                }
            }
        }
    }

    let bundle_id = format!("{:016x}", rand::random::<u64>());
    let base_gen: u64 = rand::random::<u64>().max(1);
    gdrive.ensure_layout().await?;

    // 1. Stream-upload all non-empty conventional zones (trimmed to last non-zero 64 KiB chunk)
    let mut conv_parts = Vec::new();
    for z in 0..cfg.conv_zones {
        let conv_path = state.conv_zone_path(z);
        if !conv_path.exists() {
            continue;
        }
        let valid_bytes = find_nonzero_tail(&conv_path, zone_bytes).unwrap_or(0);
        if valid_bytes == 0 {
            continue;
        }
        let remote_name = format!("mig_{bundle_id}_conv_{z:06x}.enc");
        let part_gen = base_gen.wrapping_add(z as u64 + 1);
        info!(
            "migrate-pack: uploading encrypted conv zone {} ({:.2} MiB active) -> meta/{}",
            z,
            valid_bytes as f64 / (1024.0 * 1024.0),
            remote_name
        );
        let obj = gdrive
            .upload_encrypted_meta_stream(
                &conv_path,
                &remote_name,
                z,
                part_gen,
                valid_bytes,
                master_key,
                cfg.max_upload_mibs,
            )
            .await
            .with_context(|| format!("failed uploading conv zone {z}"))?;
        let _ = state.record_upload_bytes(obj.encrypted_size);
        conv_parts.push(MigratedPart {
            zone_id: z,
            zone_id_tag: z,
            generation: part_gen,
            valid_bytes,
            file_id: obj.file_id,
            md5_hex: obj.md5_hex,
            remote_name,
        });
    }

    // 2. Stream-upload all incomplete/dirty/staging SWR zones still present locally
    let mut dirty_swr_parts = Vec::new();
    for z in &zones {
        if z.is_conv || z.storage == StorageState::CloudCommitted {
            continue;
        }
        let sp = state.staging_zone_path(z.zone_id);
        if !sp.exists() {
            continue;
        }
        let flen = fs::metadata(&sp)?.len().min(zone_bytes);
        let is_dirty = flen > 0
            && (z.cond == ZONE_COND_IMP_OPEN
                || z.cond == ZONE_COND_EXP_OPEN
                || z.cond == ZONE_COND_CLOSED
                || z.storage == StorageState::StagingPendingUpload);
        if !is_dirty {
            continue;
        }
        let valid_bytes = z.valid_bytes.max(flen).min(zone_bytes);
        let remote_name = format!("mig_{bundle_id}_swr_{:06x}.enc", z.zone_id);
        let tag = 0x8000_0000u32 | z.zone_id;
        let part_gen = base_gen.wrapping_add(1_000_000 + z.zone_id as u64);
        info!(
            "migrate-pack: uploading dirty SWR zone {} (cond=0x{:x}, {:.2} MiB) -> meta/{}",
            z.zone_id,
            z.cond,
            valid_bytes as f64 / (1024.0 * 1024.0),
            remote_name
        );
        let obj = gdrive
            .upload_encrypted_meta_stream(
                &sp,
                &remote_name,
                tag,
                part_gen,
                valid_bytes,
                master_key,
                cfg.max_upload_mibs,
            )
            .await
            .with_context(|| format!("failed uploading dirty SWR zone {}", z.zone_id))?;
        let _ = state.record_upload_bytes(obj.encrypted_size);
        dirty_swr_parts.push(MigratedPart {
            zone_id: z.zone_id,
            zone_id_tag: tag,
            generation: part_gen,
            valid_bytes,
            file_id: obj.file_id,
            md5_hex: obj.md5_hex,
            remote_name,
        });
    }

    // 3. Upload state.db snapshot AFTER recording upload ledger entries above
    let db_path = data_dir.join("state.db");
    let db_len = fs::metadata(&db_path)
        .with_context(|| format!("missing state.db at {}", db_path.display()))?
        .len();
    let db_gen = base_gen.wrapping_add(0xFFFF_0001);
    let db_remote_name = format!("mig_{bundle_id}_state_db.enc");
    info!(
        "migrate-pack: uploading encrypted state.db ({:.2} MiB) -> meta/{}",
        db_len as f64 / (1024.0 * 1024.0),
        db_remote_name
    );
    let db_obj = gdrive
        .upload_encrypted_meta_stream(
            &db_path,
            &db_remote_name,
            0xFFFF_FFFE,
            db_gen,
            db_len,
            master_key,
            cfg.max_upload_mibs,
        )
        .await
        .context("failed uploading encrypted state.db")?;

    // 4. Atomically commit encrypted migration manifest last
    let manifest = MigrationManifest {
        version: 1,
        created_at: Utc::now().to_rfc3339(),
        bundle_id,
        config: cfg.clone(),
        state_db_file_id: db_obj.file_id,
        state_db_generation: db_gen,
        state_db_plain_bytes: db_len,
        state_db_md5: db_obj.md5_hex,
        conv_zones: conv_parts,
        dirty_swr_zones: dirty_swr_parts,
    };
    let manifest_json = serde_json::to_vec(&manifest)?;
    let enc_manifest = master_key.encrypt_blob(MIGRATION_MANIFEST_PURPOSE, &manifest_json)?;
    gdrive
        .upload_meta_blob(MIGRATION_MANIFEST_NAME, &enc_manifest)
        .await
        .context("failed uploading encrypted migration_manifest.enc")?;

    info!(
        "migrate-pack COMPLETE: bundle_id={} conv_zones={} dirty_swr_zones={} state_db={}B",
        manifest.bundle_id,
        manifest.conv_zones.len(),
        manifest.dirty_swr_zones.len(),
        manifest.state_db_plain_bytes
    );
    Ok(manifest)
}

/// Download, decrypt, and restore a migration bundle from Google Drive `meta/`
/// onto a fresh machine, fsyncing all files locally and then permanently deleting
/// the migration bundle files from Google Drive (while keeping `zones/` intact).
pub async fn migrate_restore(
    data_dir: &Path,
    key_file: &Path,
    rclone_conf: &Path,
    rclone_remote: &str,
    remote_folder: &str,
    keep_remote: bool,
) -> Result<MigrationManifest> {
    let master_key = MasterKey::load(key_file)?;
    fs::create_dir_all(data_dir)?;
    fs::create_dir_all(data_dir.join("conv"))?;
    fs::create_dir_all(data_dir.join("staging"))?;
    fs::create_dir_all(data_dir.join("cache"))?;

    // Bootstrap temporary StateStore solely for GDriveClient folder cache; replaced below
    let tmp_state_dir = data_dir.join(".restore_bootstrap");
    let _ = fs::remove_dir_all(&tmp_state_dir);
    fs::create_dir_all(&tmp_state_dir)?;
    let bootstrap_state = Arc::new(StateStore::open(&tmp_state_dir)?);
    let gdrive = GDriveClient::from_rclone_conf(
        rclone_conf,
        rclone_remote,
        remote_folder,
        400,
        20.0,
        12.0,
        bootstrap_state,
    )?;

    let manifest_entry = gdrive
        .find_meta_file(MIGRATION_MANIFEST_NAME)
        .await?
        .ok_or_else(|| {
            anyhow!(
                "no migration bundle found at Google Drive '{remote_folder}/meta/{MIGRATION_MANIFEST_NAME}'"
            )
        })?;
    let enc_manifest = gdrive.download_file_bytes(&manifest_entry.id).await?;
    let plain_manifest = master_key
        .decrypt_blob(MIGRATION_MANIFEST_PURPOSE, &enc_manifest)
        .context("failed to decrypt migration_manifest.enc (wrong master.key or tampered bundle)")?;
    let mut manifest: MigrationManifest = serde_json::from_slice(&plain_manifest)?;
    if manifest.version != 1 {
        bail!("unsupported migration manifest version {}", manifest.version);
    }

    // Rewrite local host-specific paths in restored config.json
    manifest.config.key_file = key_file.to_path_buf();
    manifest.config.rclone_conf = rclone_conf.to_path_buf();
    manifest.config.rclone_remote = rclone_remote.to_string();
    manifest.config.remote_folder = remote_folder.to_string();
    manifest.config.validate()?;

    let zone_bytes = manifest.config.zone_size_bytes();

    // 1. Restore state.db
    let db_path = data_dir.join("state.db");
    info!(
        "migrate-restore: downloading state.db ({:.2} MiB)...",
        manifest.state_db_plain_bytes as f64 / (1024.0 * 1024.0)
    );
    gdrive
        .download_encrypted_meta_stream(
            &manifest.state_db_file_id,
            0xFFFF_FFFE,
            manifest.state_db_generation,
            manifest.state_db_plain_bytes,
            manifest.state_db_plain_bytes,
            &db_path,
            &master_key,
        )
        .await
        .context("failed restoring state.db")?;

    // 2. Restore conventional zones (extending sparse backing files to full zone_size_bytes)
    for part in &manifest.conv_zones {
        let dst = data_dir
            .join("conv")
            .join(format!("conv_{:06x}.raw", part.zone_id));
        info!(
            "migrate-restore: downloading conv zone {} ({:.2} MiB active)...",
            part.zone_id,
            part.valid_bytes as f64 / (1024.0 * 1024.0)
        );
        gdrive
            .download_encrypted_meta_stream(
                &part.file_id,
                part.zone_id_tag,
                part.generation,
                part.valid_bytes,
                zone_bytes,
                &dst,
                &master_key,
            )
            .await
            .with_context(|| format!("failed restoring conv zone {}", part.zone_id))?;
    }
    // Ensure any untouched conv zone files also exist at exact zone_bytes
    for z in 0..manifest.config.conv_zones {
        let p = data_dir.join("conv").join(format!("conv_{z:06x}.raw"));
        if !p.exists() {
            let f = OpenOptions::new().create(true).write(true).open(&p)?;
            f.set_len(zone_bytes)?;
            f.sync_all()?;
        }
    }

    // 3. Restore incomplete/dirty SWR staging zones
    for part in &manifest.dirty_swr_zones {
        let dst = data_dir
            .join("staging")
            .join(format!("zone_{:06x}.raw", part.zone_id));
        info!(
            "migrate-restore: downloading dirty SWR zone {} ({:.2} MiB)...",
            part.zone_id,
            part.valid_bytes as f64 / (1024.0 * 1024.0)
        );
        gdrive
            .download_encrypted_meta_stream(
                &part.file_id,
                part.zone_id_tag,
                part.generation,
                part.valid_bytes,
                part.valid_bytes,
                &dst,
                &master_key,
            )
            .await
            .with_context(|| format!("failed restoring dirty SWR zone {}", part.zone_id))?;
    }

    // 4. Write & fsync config.json, then verify restored SQLite zone table
    let cfg_path = data_dir.join("config.json");
    let cfg_tmp = cfg_path.with_extension("tmp");
    fs::write(&cfg_tmp, serde_json::to_string_pretty(&manifest.config)?)?;
    OpenOptions::new().write(true).open(&cfg_tmp)?.sync_all()?;
    fs::rename(&cfg_tmp, &cfg_path)?;

    let restored_store = StateStore::open(data_dir)?;
    let zones = restored_store.load_all_zones()?;
    if zones.len() != manifest.config.nr_zones as usize {
        bail!(
            "restored state.db zone count mismatch: got {}, config expects {}",
            zones.len(),
            manifest.config.nr_zones
        );
    }
    let _ = fs::remove_dir_all(&tmp_state_dir);

    // 5. Permanently delete remote migration bundle from Google Drive once verified locally
    if !keep_remote {
        info!(
            "migrate-restore: local restore verified ({} zones); deleting migration bundle {} from Google Drive...",
            zones.len(),
            manifest.bundle_id
        );
        if let Err(e) = gdrive.delete_file(&manifest_entry.id).await {
            warn!("failed to delete remote manifest {}: {e:#}", manifest_entry.id);
        }
        if let Err(e) = gdrive.delete_file(&manifest.state_db_file_id).await {
            warn!("failed to delete remote state.db {}: {e:#}", manifest.state_db_file_id);
        }
        for part in manifest
            .conv_zones
            .iter()
            .chain(manifest.dirty_swr_zones.iter())
        {
            if let Err(e) = gdrive.delete_file(&part.file_id).await {
                warn!("failed to delete remote migration part {}: {e:#}", part.file_id);
            }
        }
        info!("migrate-restore: remote migration bundle permanently deleted from Google Drive");
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_manifest_encrypt_decrypt_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("ugz_mig_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let kf = tmp.join("master.key");
        MasterKey::create_if_missing(&kf).unwrap();
        let mk = MasterKey::load(&kf).unwrap();

        let manifest = MigrationManifest {
            version: 1,
            created_at: "2026-12-25T00:00:00Z".into(),
            bundle_id: "0123456789abcdef".into(),
            config: DaemonConfig {
                zone_size_mib: 256,
                nr_zones: 400,
                conv_zones: 2,
                max_open_zones: 16,
                max_active_zones: 32,
                key_file: kf.clone(),
                rclone_conf: tmp.join("rclone.conf"),
                rclone_remote: "gdrive".into(),
                remote_folder: "test-store".into(),
                daily_upload_limit_gib: 700.0,
                max_upload_mibs: 0.0,
                min_create_interval_ms: 400,
                max_staging_gib: 7.25,
                read_cache_gib: 0.0,
                read_chunk_kib: 1024,
                prefetch_ram_mib: 128,
                read_rate_limit_rps: 20.0,
                read_rate_burst: 12.0,
            },
            state_db_file_id: "fid_db".into(),
            state_db_generation: 42,
            state_db_plain_bytes: 123456,
            state_db_md5: "deadbeef".into(),
            conv_zones: vec![MigratedPart {
                zone_id: 0,
                zone_id_tag: 0,
                generation: 10,
                valid_bytes: 1_048_576,
                file_id: "fid_c0".into(),
                md5_hex: "aaa".into(),
                remote_name: "mig_conv_0.enc".into(),
            }],
            dirty_swr_zones: vec![MigratedPart {
                zone_id: 5,
                zone_id_tag: 0x8000_0005,
                generation: 11,
                valid_bytes: 4_194_304,
                file_id: "fid_s5".into(),
                md5_hex: "bbb".into(),
                remote_name: "mig_swr_5.enc".into(),
            }],
        };

        let raw = serde_json::to_vec(&manifest).unwrap();
        let enc = mk.encrypt_blob(MIGRATION_MANIFEST_PURPOSE, &raw).unwrap();
        let dec = mk.decrypt_blob(MIGRATION_MANIFEST_PURPOSE, &enc).unwrap();
        let parsed: MigrationManifest = serde_json::from_slice(&dec).unwrap();
        assert_eq!(parsed.bundle_id, manifest.bundle_id);
        assert_eq!(parsed.conv_zones.len(), 1);
        assert_eq!(parsed.dirty_swr_zones.len(), 1);
        assert_eq!(parsed.dirty_swr_zones[0].valid_bytes, 4_194_304);

        let _ = fs::remove_dir_all(&tmp);
    }
}
