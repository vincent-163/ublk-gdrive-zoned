use crate::backend::{ensure_staging_file, find_legacy_staging_file, find_nonzero_tail};
use crate::config::{DaemonConfig, LOGICAL_BLOCK_SIZE, SECTOR_SIZE};
use crate::crypto::MasterKey;
use crate::gdrive::GDriveClient;
use crate::state::{
    StateStore, StorageState, ZoneRecord, ZONE_COND_CLOSED, ZONE_COND_EXP_OPEN, ZONE_COND_FULL,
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
    let snap = state.summary(cfg, None, None, 0, false, 0, 0, 0, 0)?;
    if !allow_pending_uploads && (snap.staging_pending_upload > 0 || snap.pending_deletes > 0) {
        bail!(
            "refusing migrate-pack with {} pending full uploads and {} pending deletes; \
             run `drain` first (or pass --allow-pending-uploads to include them in the migration bundle)",
            snap.staging_pending_upload,
            snap.pending_deletes
        );
    }

    // Reconcile any legacy open SWR zones that still live in per-zone staging files
    let zone_sectors = cfg.zone_sectors();
    let zone_bytes = cfg.zone_size_bytes();
    let mut zones = state.load_all_zones()?;
    for z in &mut zones {
        if !z.is_conv
            && z.staging_slot.is_none()
            && (z.cond == ZONE_COND_IMP_OPEN || z.cond == ZONE_COND_EXP_OPEN)
            && z.storage == StorageState::LocalOnly
        {
            if let Some(sp) = find_legacy_staging_file(state, z.zone_id) {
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
                0,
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

    // 2. Stream-upload all incomplete/dirty/staging SWR zones from fixed staging.bin slot
    //    (falling back to legacy per-zone staging file if not yet migrated).
    let staging_pool_path = state.staging_file_path();
    let mut dirty_swr_parts = Vec::new();
    for z in &zones {
        if z.is_conv || z.storage == StorageState::CloudCommitted {
            continue;
        }
        let active_cond = z.cond == ZONE_COND_IMP_OPEN
            || z.cond == ZONE_COND_EXP_OPEN
            || z.cond == ZONE_COND_CLOSED
            || z.storage == StorageState::StagingPendingUpload;
        if !active_cond {
            continue;
        }
        let (src_path, base_offset, valid_bytes) = if let Some(slot) = z.staging_slot {
            if z.valid_bytes == 0 {
                continue;
            }
            if !staging_pool_path.exists() {
                bail!(
                    "zone {} references staging_slot {} but {} is missing",
                    z.zone_id,
                    slot,
                    staging_pool_path.display()
                );
            }
            (
                staging_pool_path.clone(),
                (slot as u64) * zone_bytes,
                z.valid_bytes.min(zone_bytes),
            )
        } else if let Some(sp) = find_legacy_staging_file(state, z.zone_id) {
            let flen = fs::metadata(&sp)?.len().min(zone_bytes);
            let vb = z.valid_bytes.max(flen).min(zone_bytes);
            if vb == 0 {
                continue;
            }
            (sp, 0u64, vb)
        } else {
            continue;
        };

        let remote_name = format!("mig_{bundle_id}_swr_{:06x}.enc", z.zone_id);
        let tag = 0x8000_0000u32 | z.zone_id;
        let part_gen = base_gen.wrapping_add(1_000_000 + z.zone_id as u64);
        info!(
            "migrate-pack: uploading dirty SWR zone {} (cond=0x{:x}, slot={:?}, {:.2} MiB) -> meta/{}",
            z.zone_id,
            z.cond,
            z.staging_slot,
            valid_bytes as f64 / (1024.0 * 1024.0),
            remote_name
        );
        let obj = gdrive
            .upload_encrypted_meta_stream(
                &src_path,
                base_offset,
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
            0,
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

    // 3. Preallocate fixed-size staging.bin and restore incomplete/dirty SWR zones into slots
    let slot_count = manifest.config.staging_slot_count();
    if manifest.dirty_swr_zones.len() > slot_count as usize {
        bail!(
            "migration bundle has {} dirty SWR zones which exceeds max_active_zones ({})",
            manifest.dirty_swr_zones.len(),
            slot_count
        );
    }
    let restored_store = StateStore::open(data_dir)?;
    let mut zones = restored_store.load_all_zones()?;
    if zones.len() != manifest.config.nr_zones as usize {
        bail!(
            "restored state.db zone count mismatch: got {}, config expects {}",
            zones.len(),
            manifest.config.nr_zones
        );
    }

    let staging_path = restored_store.staging_file_path();
    ensure_staging_file(
        &staging_path,
        manifest.config.staging_capacity_bytes(),
        None,
        slot_count,
    )?;

    // Clear any prior staging_slot assignments and re-pack restored dirty SWR zones cleanly into slots 0..N
    let mut updated_zones: Vec<ZoneRecord> = Vec::new();
    for z in &mut zones {
        if z.staging_slot.take().is_some() {
            updated_zones.push(z.clone());
        }
    }
    for (idx, part) in manifest.dirty_swr_zones.iter().enumerate() {
        let slot = idx as u32;
        let base_offset = (slot as u64) * zone_bytes;
        info!(
            "migrate-restore: downloading dirty SWR zone {} -> staging.bin slot {} ({:.2} MiB)...",
            part.zone_id,
            slot,
            part.valid_bytes as f64 / (1024.0 * 1024.0)
        );
        gdrive
            .download_encrypted_meta_stream_at(
                &part.file_id,
                part.zone_id_tag,
                part.generation,
                part.valid_bytes,
                &staging_path,
                base_offset,
                &master_key,
            )
            .await
            .with_context(|| format!("failed restoring dirty SWR zone {}", part.zone_id))?;
        let z = zones
            .get_mut(part.zone_id as usize)
            .ok_or_else(|| anyhow!("dirty SWR zone {} out of range", part.zone_id))?;
        z.staging_slot = Some(slot);
        z.valid_bytes = part.valid_bytes;
        updated_zones.push(z.clone());
    }
    OpenOptions::new().write(true).open(&staging_path)?.sync_all()?;
    restored_store.update_zones_batch(&updated_zones)?;

    // 4. Write & fsync config.json
    let cfg_path = data_dir.join("config.json");
    let cfg_tmp = cfg_path.with_extension("tmp");
    fs::write(&cfg_tmp, serde_json::to_string_pretty(&manifest.config)?)?;
    OpenOptions::new().write(true).open(&cfg_tmp)?.sync_all()?;
    fs::rename(&cfg_tmp, &cfg_path)?;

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
                max_open_zones: 32,
                max_active_zones: 32,
                key_file: kf.clone(),
                rclone_conf: tmp.join("rclone.conf"),
                rclone_remote: "gdrive".into(),
                remote_folder: "test-store".into(),
                daily_upload_limit_gib: 700.0,
                max_upload_mibs: 0.0,
                min_create_interval_ms: 400,
                upload_concurrency: 2,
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

        // Legacy MigrationManifest containing deprecated `max_staging_gib` must still deserialize
        let mut val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        val["config"]["max_staging_gib"] = serde_json::json!(14.5);
        let legacy_parsed: MigrationManifest = serde_json::from_value(val).unwrap();
        assert_eq!(legacy_parsed.config.max_active_zones, 32);
        assert_eq!(
            legacy_parsed.config.staging_capacity_bytes(),
            32 * 256 * 1024 * 1024
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn migrate_pack_and_restore_fixed_staging_slot_e2e() {
        use crate::backend::ZonedBackend;
        use crate::crypto::{CRYPTO_CHUNK_CIPHER, CRYPTO_CHUNK_PLAIN};
        use std::io::Read;
        use std::os::unix::fs::FileExt;

        let base = std::env::temp_dir().join(format!(
            "ugz_mig_e2e_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let kf = base.join("master.key");
        MasterKey::create_if_missing(&kf).unwrap();
        let mk = Arc::new(MasterKey::load(&kf).unwrap());
        let rc = base.join("rclone.conf");
        fs::write(
            &rc,
            "[gdrive]\ntype = drive\nclient_id = cid\nclient_secret = csec\ntoken = {\"access_token\":\"tok\",\"token_type\":\"Bearer\",\"refresh_token\":\"rtok\",\"expiry\":\"2099-01-01T00:00:00Z\"}\n",
        )
        .unwrap();

        let cfg = DaemonConfig {
            zone_size_mib: 1,
            nr_zones: 8,
            conv_zones: 2,
            max_open_zones: 4,
            max_active_zones: 4,
            key_file: kf.clone(),
            rclone_conf: rc.clone(),
            rclone_remote: "gdrive".into(),
            remote_folder: "test-mig".into(),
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

        // 1. Source backend: write conv zone 0, dirty SWR zone 2 (slot 0) and zone 4 (slot 1), then reset zone 2
        //    so zone 4 sits in a non-zero slot (slot 1) and flush to SQLite.
        let src_state = Arc::new(StateStore::open(&src_dir).unwrap());
        src_state.init_zones(&cfg).unwrap();
        let src_gdrive = Arc::new(
            GDriveClient::from_rclone_conf(&rc, "gdrive", "test-mig", 10, 0.0, 4.0, Arc::clone(&src_state))
                .unwrap(),
        );
        let src_backend = ZonedBackend::new_for_test(
            cfg.clone(),
            Arc::clone(&src_state),
            src_gdrive,
            Arc::clone(&mk),
        )
        .await
        .unwrap();

        let zone_sectors = cfg.zone_sectors();
        let zone_bytes = cfg.zone_size_bytes();
        let conv_data = vec![0x3Cu8; 64 * 1024];
        src_backend.handle_write(0, &conv_data, true).await.unwrap();

        let z2_data = vec![0x11u8; 64 * 1024];
        src_backend.handle_write(2 * zone_sectors, &z2_data, false).await.unwrap();
        let z4_data: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
        src_backend.handle_write(4 * zone_sectors, &z4_data, false).await.unwrap();
        src_backend.handle_zone_reset(2 * zone_sectors).await.unwrap();
        src_backend.handle_flush().await.unwrap();
        drop(src_backend);

        // Verify zone 4 is in slot 1 in source state.db
        let src_z4 = src_state.get_zone(4).unwrap();
        assert_eq!(src_z4.staging_slot, Some(1));
        assert_eq!(src_z4.valid_bytes, z4_data.len() as u64);

        // 2. Pack dirty SWR zone 4 from source staging.bin at slot 1 offset using chunked AEAD
        let tag = 0x8000_0000u32 | 4;
        let part_gen = 777u64;
        let zc = mk.zone_cipher(true, tag, part_gen);
        let num_chunks = src_z4.valid_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64);
        let mut encrypted_swr = Vec::new();
        {
            let src_staging = fs::File::open(src_state.staging_file_path()).unwrap();
            let base_off = (src_z4.staging_slot.unwrap() as u64) * zone_bytes;
            let mut plain = vec![0u8; CRYPTO_CHUNK_PLAIN];
            for idx in 0..num_chunks {
                src_staging
                    .read_exact_at(&mut plain, base_off + idx * (CRYPTO_CHUNK_PLAIN as u64))
                    .unwrap();
                zc.encrypt_chunk(idx as u32, &plain, &mut encrypted_swr).unwrap();
            }
        }
        assert_eq!(encrypted_swr.len() as u64, num_chunks * CRYPTO_CHUNK_CIPHER as u64);

        // 3. Restore into fresh dst_dir: copy state.db & conv, preallocate staging.bin,
        //    decrypt dirty SWR zone 4 into compacted slot 0, and update SQLite batch.
        fs::create_dir_all(dst_dir.join("conv")).unwrap();
        fs::create_dir_all(dst_dir.join("cache")).unwrap();
        fs::copy(src_dir.join("state.db"), dst_dir.join("state.db")).unwrap();
        fs::copy(
            src_state.conv_zone_path(0),
            dst_dir.join("conv").join("conv_000000.raw"),
        )
        .unwrap();

        let dst_state = Arc::new(StateStore::open(&dst_dir).unwrap());
        let dst_staging_path = dst_state.staging_file_path();
        ensure_staging_file(
            &dst_staging_path,
            cfg.staging_capacity_bytes(),
            None,
            cfg.staging_slot_count(),
        )
        .unwrap();
        assert_eq!(
            fs::metadata(&dst_staging_path).unwrap().len(),
            cfg.staging_capacity_bytes()
        );

        let mut zones = dst_state.load_all_zones().unwrap();
        let mut updated = Vec::new();
        for z in &mut zones {
            if z.staging_slot.take().is_some() {
                updated.push(z.clone());
            }
        }
        {
            let dst_file = OpenOptions::new().write(true).open(&dst_staging_path).unwrap();
            let mut plain_out = Vec::new();
            for idx in 0..num_chunks {
                let off = (idx as usize) * CRYPTO_CHUNK_CIPHER;
                zc.decrypt_chunk(
                    idx as u32,
                    &encrypted_swr[off..off + CRYPTO_CHUNK_CIPHER],
                    &mut plain_out,
                )
                .unwrap();
            }
            dst_file.write_all_at(&plain_out[..z4_data.len()], 0).unwrap();
            dst_file.sync_all().unwrap();
        }
        zones[4].staging_slot = Some(0);
        zones[4].valid_bytes = z4_data.len() as u64;
        updated.push(zones[4].clone());
        dst_state.update_zones_batch(&updated).unwrap();

        // 4. Boot destination ZonedBackend and verify exact byte-for-byte readback + telemetry
        let dst_gdrive = Arc::new(
            GDriveClient::from_rclone_conf(&rc, "gdrive", "test-mig", 10, 0.0, 4.0, Arc::clone(&dst_state))
                .unwrap(),
        );
        let dst_backend = ZonedBackend::new_for_test(
            cfg.clone(),
            Arc::clone(&dst_state),
            dst_gdrive,
            Arc::clone(&mk),
        )
        .await
        .unwrap();

        let mut check_conv = vec![0u8; conv_data.len()];
        let mut f = fs::File::open(dst_state.conv_zone_path(0)).unwrap();
        f.read_exact(&mut check_conv).unwrap();
        assert_eq!(check_conv, conv_data);

        let read_z4 = dst_backend
            .handle_read(4 * zone_sectors, (z4_data.len() / 512) as u32)
            .await
            .unwrap();
        assert_eq!(read_z4, z4_data);
        assert_eq!(dst_state.get_zone(4).unwrap().staging_slot, Some(0));

        let snap = dst_backend.status_snapshot().await.unwrap();
        assert_eq!(snap.max_open_zones, 4);
        assert_eq!(snap.max_active_zones, 4);
        assert_eq!(snap.staging_capacity_bytes, 4 * 1024 * 1024);
        assert_eq!(snap.staging_slots_total, 4);
        assert_eq!(snap.staging_slots_used, 1);
        assert_eq!(snap.staging_bytes, z4_data.len() as u64);

        let _ = fs::remove_dir_all(&base);
    }
}
