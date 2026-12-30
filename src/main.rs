mod backend;
mod config;
mod crypto;
mod gdrive;
mod migration;
mod prefetch;
mod state;
mod ublk;

use anyhow::{bail, Context, Result};
use clap::Parser;
use config::{Cli, Command, DaemonConfig};
use crypto::MasterKey;
use gdrive::GDriveClient;
use state::StateStore;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

fn load_config(data_dir: &Path) -> Result<DaemonConfig> {
    let cfg_path = data_dir.join("config.json");
    let raw = fs::read_to_string(&cfg_path)
        .with_context(|| format!("failed to read config at {} (run `init` first)", cfg_path.display()))?;
    let cfg: DaemonConfig = serde_json::from_str(&raw)?;
    cfg.validate()?;
    Ok(cfg)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Init {
            data_dir,
            key_file,
            zone_size_mib,
            nr_zones,
            conv_zones,
            max_open_zones,
            max_active_zones,
            rclone_conf,
            rclone_remote,
            remote_folder,
            daily_upload_limit_gib,
            max_upload_mibs,
            min_create_interval_ms,
            upload_concurrency,
            read_cache_gib,
            read_chunk_kib,
            prefetch_ram_mib,
            read_rate_limit_rps,
            read_rate_burst,
        } => {
            let cfg = DaemonConfig {
                zone_size_mib,
                nr_zones,
                conv_zones,
                max_open_zones,
                max_active_zones,
                key_file: key_file.clone(),
                rclone_conf,
                rclone_remote,
                remote_folder,
                daily_upload_limit_gib,
                max_upload_mibs,
                min_create_interval_ms,
                upload_concurrency,
                read_cache_gib,
                read_chunk_kib,
                prefetch_ram_mib,
                read_rate_limit_rps,
                read_rate_burst,
            };
            cfg.validate()?;
            fs::create_dir_all(&data_dir)?;
            fs::create_dir_all(data_dir.join("conv"))?;
            fs::create_dir_all(data_dir.join("cache"))?;

            let created = MasterKey::create_if_missing(&key_file)?;
            let _mk = MasterKey::load(&key_file)?;
            if created {
                info!("created mandatory 256-bit AES-GCM master key at {} (mode 0600)", key_file.display());
            } else {
                info!("validated existing mandatory master key at {}", key_file.display());
            }

            let cfg_path = data_dir.join("config.json");
            fs::write(&cfg_path, serde_json::to_string_pretty(&cfg)?)?;

            let state = Arc::new(StateStore::open(&data_dir)?);
            state.init_zones(&cfg)?;

            // Preallocate fixed-size staging.bin = max_active_zones * zone_size_bytes
            backend::ensure_staging_file(
                &state.staging_file_path(),
                cfg.staging_capacity_bytes(),
                None,
                cfg.staging_slot_count(),
            )?;

            // Verify Google Drive credentials and create remote folder tree
            let gdrive = GDriveClient::from_rclone_conf(
                &cfg.rclone_conf,
                &cfg.rclone_remote,
                &cfg.remote_folder,
                cfg.min_create_interval_ms,
                cfg.read_rate_limit_rps,
                cfg.read_rate_burst,
                Arc::clone(&state),
            )?;
            let root_id = gdrive.ensure_layout().await?;
            info!(
                "initialized ublk-gdrive-zoned at {}: {} zones x {} MiB ({:.2} GiB), conv_zones={}, max_open={}, max_active={}, staging.bin={:.2} GiB ({} slots), remote_folder={} (id={}), daily_limit={:.1} GiB",
                data_dir.display(),
                cfg.nr_zones,
                cfg.zone_size_mib,
                (cfg.nr_zones as f64 * cfg.zone_size_mib as f64) / 1024.0,
                cfg.conv_zones,
                cfg.max_open_zones,
                cfg.max_active_zones,
                cfg.staging_capacity_bytes() as f64 / (1024.0 * 1024.0 * 1024.0),
                cfg.staging_slot_count(),
                cfg.remote_folder,
                root_id,
                cfg.daily_upload_limit_gib
            );
            Ok(())
        }

        Command::Serve {
            data_dir,
            dev_id,
            queue_depth,
            status_file,
            daily_upload_limit_gib,
            max_upload_mibs,
            upload_concurrency,
            read_rate_limit_rps,
            read_rate_burst,
            auto_restore,
            key_file,
            rclone_conf,
            rclone_remote,
            remote_folder,
            io_timeout_ms,
        } => {
            if auto_restore && !data_dir.join("state.db").exists() {
                info!(
                    "auto-restore enabled and {}/state.db absent; restoring migration bundle from Google Drive '{}'...",
                    data_dir.display(),
                    remote_folder
                );
                migration::migrate_restore(
                    &data_dir,
                    &key_file,
                    &rclone_conf,
                    &rclone_remote,
                    &remote_folder,
                    false,
                )
                .await?;
            }
            let mut cfg = load_config(&data_dir)?;
            if let Some(v) = daily_upload_limit_gib {
                cfg.daily_upload_limit_gib = v;
            }
            if let Some(v) = max_upload_mibs {
                cfg.max_upload_mibs = v;
            }
            if let Some(v) = upload_concurrency {
                cfg.upload_concurrency = v;
            }
            if let Some(v) = read_rate_limit_rps {
                cfg.read_rate_limit_rps = v;
            }
            if let Some(v) = read_rate_burst {
                cfg.read_rate_burst = v;
            }
            cfg.validate()?;

            // Mandatory encryption check: refuse to start if master key is absent/invalid
            let master_key = Arc::new(MasterKey::load(&cfg.key_file)?);
            info!(
                "loaded mandatory 256-bit encryption key from {} (read token bucket: {:.1} req/s, burst {:.1})",
                cfg.key_file.display(),
                cfg.read_rate_limit_rps,
                cfg.read_rate_burst
            );

            let state = Arc::new(StateStore::open(&data_dir)?);
            let gdrive = Arc::new(GDriveClient::from_rclone_conf(
                &cfg.rclone_conf,
                &cfg.rclone_remote,
                &cfg.remote_folder,
                cfg.min_create_interval_ms,
                cfg.read_rate_limit_rps,
                cfg.read_rate_burst,
                Arc::clone(&state),
            )?);

            let backend = backend::ZonedBackend::new(cfg, state, gdrive, master_key).await?;

            let rt = tokio::runtime::Handle::current();
            let runner = ublk::UblkRunner::start(
                Arc::clone(&backend),
                rt,
                dev_id,
                queue_depth,
                io_timeout_ms,
            )?;
            backend.spawn_background_workers(status_file, runner.dev_id);

            // Wait for SIGINT or SIGTERM
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("received SIGINT, initiating clean shutdown");
                }
                _ = sigterm.recv() => {
                    info!("received SIGTERM, initiating clean shutdown");
                }
            }

            // Stop ublk first so kernel flushes & stops issuing new IO, then force a final
            // flush to persist active SWR wp_sector/valid_bytes to SQLite before shutdown.
            // Dirty conv & incomplete SWR zones stay strictly local on SSD;
            // use `migrate-pack` explicitly when moving to another machine.
            runner.stop()?;
            if let Err(errno) = backend.handle_flush().await {
                warn!("final handle_flush() during shutdown failed with errno {}", errno);
            }
            backend.request_shutdown();
            tokio::time::sleep(Duration::from_millis(500)).await;
            info!("ublk-gdrive-zoned exited cleanly");
            Ok(())
        }

        Command::MigratePack {
            data_dir,
            allow_pending_uploads,
        } => {
            let cfg = load_config(&data_dir)?;
            let master_key = MasterKey::load(&cfg.key_file)?;
            let state = Arc::new(StateStore::open(&data_dir)?);
            let gdrive = GDriveClient::from_rclone_conf(
                &cfg.rclone_conf,
                &cfg.rclone_remote,
                &cfg.remote_folder,
                cfg.min_create_interval_ms,
                cfg.read_rate_limit_rps,
                cfg.read_rate_burst,
                Arc::clone(&state),
            )?;
            let manifest = migration::migrate_pack(
                &data_dir,
                &cfg,
                &master_key,
                &gdrive,
                &state,
                allow_pending_uploads,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(())
        }

        Command::MigrateRestore {
            data_dir,
            key_file,
            rclone_conf,
            rclone_remote,
            remote_folder,
            keep_remote,
        } => {
            let manifest = migration::migrate_restore(
                &data_dir,
                &key_file,
                &rclone_conf,
                &rclone_remote,
                &remote_folder,
                keep_remote,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(())
        }

        Command::Resize {
            data_dir,
            nr_zones,
            force_delete_tail,
        } => {
            let mut cfg = load_config(&data_dir)?;
            let old_zones = cfg.nr_zones;
            let state = Arc::new(StateStore::open(&data_dir)?);
            let cloud_ids = state.resize_zones(&cfg, nr_zones, force_delete_tail)?;
            if !cloud_ids.is_empty() {
                let gdrive = GDriveClient::from_rclone_conf(
                    &cfg.rclone_conf,
                    &cfg.rclone_remote,
                    &cfg.remote_folder,
                    cfg.min_create_interval_ms,
                    cfg.read_rate_limit_rps,
                    cfg.read_rate_burst,
                    Arc::clone(&state),
                )?;
                for fid in &cloud_ids {
                    gdrive.delete_file(fid).await?;
                }
            }
            // Remove any leftover staging files beyond new nr_zones
            if nr_zones < old_zones {
                for z in nr_zones..old_zones {
                    let _ = fs::remove_file(state.staging_zone_path(z));
                }
            }
            cfg.nr_zones = nr_zones;
            cfg.validate()?;
            let cfg_path = data_dir.join("config.json");
            let tmp = cfg_path.with_extension("tmp");
            fs::write(&tmp, serde_json::to_string_pretty(&cfg)?)?;
            fs::rename(&tmp, &cfg_path)?;
            let new_gib = (nr_zones as f64 * cfg.zone_size_mib as f64) / 1024.0;
            println!(
                "resized ublk-gdrive-zoned from {} to {} zones ({:.2} GiB / {:.2} TiB); deleted {} cloud tail files",
                old_zones,
                nr_zones,
                new_gib,
                new_gib / 1024.0,
                cloud_ids.len()
            );
            Ok(())
        }

        Command::Status { data_dir } => {
            let cfg = load_config(&data_dir)?;
            let state = StateStore::open(&data_dir)?;
            let mut cache_bytes = 0u64;
            if let Ok(rd) = fs::read_dir(data_dir.join("cache")) {
                for e in rd.flatten() {
                    if let Ok(md) = e.metadata() {
                        cache_bytes += md.len();
                    }
                }
            }
            let mut snap = state.summary(&cfg, None, None, cache_bytes, false, 0, 0, 0, 0)?;
            // Backward-compatible fallback when inspecting an unmigrated legacy data_dir
            if snap.staging_slots_used == 0 && snap.staging_bytes == 0 {
                if let Ok(rd) = fs::read_dir(data_dir.join("staging")) {
                    let mut legacy_bytes = 0u64;
                    for e in rd.flatten() {
                        if let Ok(md) = e.metadata() {
                            legacy_bytes += md.len();
                        }
                    }
                    snap.staging_bytes = legacy_bytes;
                }
            }
            println!("{}", serde_json::to_string_pretty(&snap)?);
            Ok(())
        }

        Command::DropCache { data_dir } => {
            let cache_dir = data_dir.join("cache");
            let mut removed = 0usize;
            if cache_dir.exists() {
                for entry in fs::read_dir(&cache_dir)? {
                    if let Ok(e) = entry {
                        if fs::remove_file(e.path()).is_ok() {
                            removed += 1;
                        }
                    }
                }
            }
            println!("dropped {removed} local read-cache blocks from {}", cache_dir.display());
            Ok(())
        }

        Command::Drain {
            data_dir,
            timeout_secs,
        } => {
            let cfg = load_config(&data_dir)?;
            let state = StateStore::open(&data_dir)?;
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            loop {
                let snap = state.summary(&cfg, None, None, 0, false, 0, 0, 0, 0)?;
                if snap.staging_pending_upload == 0 && snap.pending_deletes == 0 {
                    println!(
                        "DRAINED: cloud_committed={} upload_used_24h_mib={:.2}",
                        snap.cloud_committed,
                        snap.upload_used_24h_bytes as f64 / (1024.0 * 1024.0)
                    );
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    bail!(
                        "drain timed out: staging_pending_upload={} pending_deletes={}",
                        snap.staging_pending_upload,
                        snap.pending_deletes
                    );
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}
