use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const SECTOR_SIZE: u64 = 512;
pub const LOGICAL_BLOCK_SIZE: u64 = 4096;
pub const DEFAULT_ZONE_SIZE_MIB: u64 = 256;

#[derive(Parser, Debug)]
#[command(name = "ublk-gdrive-zoned", about = "Encrypted Google Drive HM-SMR Zoned Block Device (ublk)")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Initialize state directory, mandatory 256-bit encryption key, and zone table
    Init {
        /// Local state directory (SQLite DB, conventional zones, staging, read cache)
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,

        /// Path to mandatory 32-byte encryption master key (created with 0600 if absent)
        #[arg(long, default_value = "/etc/ublk-gdrive-zoned/master.key")]
        key_file: PathBuf,

        /// Zone size in MiB (must be power of 2, default 256)
        #[arg(long, default_value_t = DEFAULT_ZONE_SIZE_MIB)]
        zone_size_mib: u64,

        /// Total number of zones (e.g. 400 = 100 GiB, 114688 = 28 TiB)
        #[arg(long, default_value_t = 400)]
        nr_zones: u32,

        /// Number of leading conventional zones stored on local SSD (sb/journal/metadata)
        #[arg(long, default_value_t = 8)]
        conv_zones: u32,

        /// Max simultaneously open SWR zones (default 32; see README for bcachefs watermark scaling)
        #[arg(long, default_value_t = 32)]
        max_open_zones: u32,

        /// Max simultaneously active (open + closed) SWR zones; determines fixed staging.bin size
        /// (`max_active_zones * zone_size_mib`, default 32 * 256 MiB = 8.0 GiB)
        #[arg(long, default_value_t = 32)]
        max_active_zones: u32,

        /// Path to rclone.conf containing Google Drive OAuth credentials
        #[arg(long, default_value = "/root/.config/rclone/rclone.conf")]
        rclone_conf: PathBuf,

        /// Remote section name inside rclone.conf
        #[arg(long, default_value = "gdrive")]
        rclone_remote: String,

        /// Root folder name on Google Drive where encrypted zones are stored
        #[arg(long, default_value = "bcachefs-zoned-store")]
        remote_folder: String,

        /// Rolling 24h upload quota limit in GiB (hard GDrive cap is 750 GiB)
        #[arg(long, default_value_t = 700.0)]
        daily_upload_limit_gib: f64,

        /// Optional steady-state upload bandwidth cap in MiB/s (0 = unlimited within daily quota)
        #[arg(long, default_value_t = 0.0)]
        max_upload_mibs: f64,

        /// Minimum milliseconds between new Google Drive file creations
        #[arg(long, default_value_t = 400)]
        min_create_interval_ms: u64,

        /// Number of concurrent encrypted zone uploads to Google Drive (default 2, range 1..=8)
        #[arg(long, default_value_t = 2)]
        upload_concurrency: usize,

        /// Max local SSD read cache capacity in GiB
        #[arg(long, default_value_t = 4.0)]
        read_cache_gib: f64,

        /// Read-ahead fetch alignment chunk size in KiB (must be multiple of 64 KiB)
        #[arg(long, default_value_t = 1024)]
        read_chunk_kib: u64,

        /// Bounded in-RAM sliding prefetch buffer for BBR adaptive sequential cold reads (MiB)
        #[arg(long, default_value_t = 128)]
        prefetch_ram_mib: usize,

        /// Sustained Google Drive Range GET rate limit in requests/sec (0 = unlimited).
        /// Default 20.0 req/s (1200 reads/min) stays safely below Google Drive's
        /// 325,000 quota units/min per-user cap (1625 reads/min) to prevent 403/429 jitter.
        #[arg(long, default_value_t = 20.0)]
        read_rate_limit_rps: f64,

        /// Token-bucket burst size for Google Drive Range GET pacing
        #[arg(long, default_value_t = 12.0)]
        read_rate_burst: f64,
    },

    /// Start the ublk zoned block device daemon
    Serve {
        /// Local state directory initialized by `init`
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,

        /// Requested ublk device id (-1 = auto)
        #[arg(long, default_value_t = -1)]
        dev_id: i32,

        /// Queue depth per hardware queue
        #[arg(long, default_value_t = 64)]
        queue_depth: u16,

        /// Path to write periodic JSON telemetry
        #[arg(long, default_value = "/run/ublk-gdrive-zoned-status.json")]
        status_file: PathBuf,

        /// Override daily upload quota limit (GiB) at runtime
        #[arg(long)]
        daily_upload_limit_gib: Option<f64>,

        /// Override max upload speed (MiB/s) at runtime
        #[arg(long)]
        max_upload_mibs: Option<f64>,

        /// Override concurrent encrypted zone upload workers at runtime (range 1..=8)
        #[arg(long)]
        upload_concurrency: Option<usize>,

        /// Override Google Drive Range GET token-bucket rate limit (req/s, 0 = unlimited)
        #[arg(long)]
        read_rate_limit_rps: Option<f64>,

        /// Override Google Drive Range GET token-bucket burst size
        #[arg(long)]
        read_rate_burst: Option<f64>,

        /// Automatically download & delete a remote migration bundle if `data_dir/state.db` is missing
        #[arg(long, default_value_t = false)]
        auto_restore: bool,

        /// Master key path (only used with `--auto-restore` when `config.json` does not exist yet)
        #[arg(long, default_value = "/etc/ublk-gdrive-zoned/master.key")]
        key_file: PathBuf,

        /// rclone.conf path (only used with `--auto-restore` when `config.json` does not exist yet)
        #[arg(long, default_value = "/root/.config/rclone/rclone.conf")]
        rclone_conf: PathBuf,

        /// Remote section name in rclone.conf (only used with `--auto-restore`)
        #[arg(long, default_value = "gdrive")]
        rclone_remote: String,

        /// Root folder name on Google Drive (only used with `--auto-restore`)
        #[arg(long, default_value = "bcachefs-zoned-store")]
        remote_folder: String,

        /// Block device IO timeout in milliseconds (set via sysfs)
        #[arg(long, default_value_t = 300_000)]
        io_timeout_ms: u64,
    },

    /// Pack and upload encrypted local state (conv zones + dirty SWR zones + state.db)
    /// to Google Drive `meta/` for clean migration to another machine (daemon must be stopped)
    MigratePack {
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,

        /// Allow packing even if completed full SWR zones are still waiting to upload
        #[arg(long, default_value_t = false)]
        allow_pending_uploads: bool,
    },

    /// Download, decrypt, and restore a migration bundle onto a new machine, then
    /// permanently delete the remote migration bundle from Google Drive
    MigrateRestore {
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,

        #[arg(long, default_value = "/etc/ublk-gdrive-zoned/master.key")]
        key_file: PathBuf,

        #[arg(long, default_value = "/root/.config/rclone/rclone.conf")]
        rclone_conf: PathBuf,

        #[arg(long, default_value = "gdrive")]
        rclone_remote: String,

        #[arg(long, default_value = "bcachefs-zoned-store")]
        remote_folder: String,

        /// Keep remote migration bundle on Google Drive after restore (default: delete after verify)
        #[arg(long, default_value_t = false)]
        keep_remote: bool,
    },

    /// Resize the virtual zoned device zone count (shrink or grow; daemon must be stopped).
    /// When shrinking after `bcachefs device resize`, verifies tail zones are empty and
    /// guarantees Google Drive occupancy stays within the new size.
    Resize {
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,

        /// Target total number of zones (e.g. 20480 = 5 TiB at 256 MiB/zone)
        #[arg(long)]
        nr_zones: u32,

        /// Force-delete any non-empty tail zones on Google Drive (DANGEROUS unless filesystem already shrunk)
        #[arg(long, default_value_t = false)]
        force_delete_tail: bool,
    },

    /// Show current local zone states, upload quota usage, and pending queues
    Status {
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,
    },

    /// Drop local LRU read cache (useful for forcing cold Range GET reads from Google Drive)
    DropCache {
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,
    },

    /// Wait until all pending SWR uploads and deletes have completed on Google Drive
    Drain {
        #[arg(long, default_value = "/var/lib/ublk-gdrive-zoned")]
        data_dir: PathBuf,
        #[arg(long, default_value_t = 600)]
        timeout_secs: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub zone_size_mib: u64,
    pub nr_zones: u32,
    pub conv_zones: u32,
    pub max_open_zones: u32,
    pub max_active_zones: u32,
    pub key_file: PathBuf,
    pub rclone_conf: PathBuf,
    pub rclone_remote: String,
    pub remote_folder: String,
    pub daily_upload_limit_gib: f64,
    pub max_upload_mibs: f64,
    pub min_create_interval_ms: u64,
    #[serde(default = "default_upload_concurrency")]
    pub upload_concurrency: usize,
    pub read_cache_gib: f64,
    pub read_chunk_kib: u64,
    #[serde(default = "default_prefetch_ram_mib")]
    pub prefetch_ram_mib: usize,
    #[serde(default = "default_read_rate_limit_rps")]
    pub read_rate_limit_rps: f64,
    #[serde(default = "default_read_rate_burst")]
    pub read_rate_burst: f64,
}

fn default_upload_concurrency() -> usize {
    2
}

fn default_prefetch_ram_mib() -> usize {
    128
}

fn default_read_rate_limit_rps() -> f64 {
    20.0
}

fn default_read_rate_burst() -> f64 {
    12.0
}

impl DaemonConfig {
    pub fn validate(&self) -> Result<()> {
        if self.zone_size_mib == 0 || !self.zone_size_mib.is_power_of_two() {
            bail!("zone_size_mib ({}) must be a power of 2", self.zone_size_mib);
        }
        if self.conv_zones == 0 || self.conv_zones >= self.nr_zones {
            bail!(
                "conv_zones ({}) must be >= 1 and < nr_zones ({})",
                self.conv_zones,
                self.nr_zones
            );
        }
        if self.max_open_zones == 0 || self.max_open_zones > self.nr_zones {
            bail!("invalid max_open_zones {}", self.max_open_zones);
        }
        if self.max_active_zones < self.max_open_zones || self.max_active_zones > self.nr_zones {
            bail!("invalid max_active_zones {}", self.max_active_zones);
        }
        if self.daily_upload_limit_gib <= 0.0 || self.daily_upload_limit_gib > 745.0 {
            bail!(
                "daily_upload_limit_gib ({}) must be in (0, 745] to stay under GDrive's 750 GiB/24h hard limit",
                self.daily_upload_limit_gib
            );
        }
        if self.upload_concurrency == 0 || self.upload_concurrency > 8 {
            bail!(
                "upload_concurrency ({}) must be in 1..=8",
                self.upload_concurrency
            );
        }
        if self.read_chunk_kib == 0 || self.read_chunk_kib % 64 != 0 {
            bail!("read_chunk_kib ({}) must be a positive multiple of 64 KiB", self.read_chunk_kib);
        }
        if !self.read_rate_limit_rps.is_finite() || self.read_rate_limit_rps < 0.0 {
            bail!(
                "read_rate_limit_rps ({}) must be finite and >= 0",
                self.read_rate_limit_rps
            );
        }
        if !self.read_rate_burst.is_finite() || self.read_rate_burst < 1.0 {
            bail!(
                "read_rate_burst ({}) must be finite and >= 1.0",
                self.read_rate_burst
            );
        }
        Ok(())
    }

    #[inline]
    pub fn zone_size_bytes(&self) -> u64 {
        self.zone_size_mib * 1024 * 1024
    }

    #[inline]
    pub fn zone_sectors(&self) -> u64 {
        self.zone_size_bytes() / SECTOR_SIZE
    }

    #[inline]
    pub fn dev_sectors(&self) -> u64 {
        (self.nr_zones as u64) * self.zone_sectors()
    }

    #[inline]
    pub fn daily_upload_limit_bytes(&self) -> u64 {
        (self.daily_upload_limit_gib * 1024.0 * 1024.0 * 1024.0) as u64
    }

    #[inline]
    pub fn staging_slot_count(&self) -> u32 {
        self.max_active_zones
    }

    #[inline]
    pub fn staging_capacity_bytes(&self) -> u64 {
        (self.staging_slot_count() as u64) * self.zone_size_bytes()
    }

    #[inline]
    pub fn read_cache_bytes(&self) -> u64 {
        (self.read_cache_gib * 1024.0 * 1024.0 * 1024.0) as u64
    }

    #[inline]
    pub fn read_chunk_bytes(&self) -> usize {
        (self.read_chunk_kib * 1024) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn cli_init_defaults_and_max_staging_removed() {
        let cli = Cli::try_parse_from(["ublk-gdrive-zoned", "init"]).unwrap();
        match cli.command {
            Command::Init {
                max_open_zones,
                max_active_zones,
                zone_size_mib,
                upload_concurrency,
                ..
            } => {
                assert_eq!(max_open_zones, 32);
                assert_eq!(max_active_zones, 32);
                assert_eq!(zone_size_mib, 256);
                assert_eq!(upload_concurrency, 2);
            }
            other => panic!("expected Init command, got {other:?}"),
        }

        // Verify `--max-staging-gib` is completely removed from CLI
        assert!(Cli::try_parse_from([
            "ublk-gdrive-zoned",
            "init",
            "--max-staging-gib",
            "8.0",
        ])
        .is_err());
    }

    #[test]
    fn legacy_config_json_with_max_staging_gib_deserializes_cleanly() {
        let legacy_json = r#"{
            "zone_size_mib": 256,
            "nr_zones": 114688,
            "conv_zones": 2,
            "max_open_zones": 32,
            "max_active_zones": 32,
            "key_file": "/etc/ublk-gdrive-zoned/master.key",
            "rclone_conf": "/root/.config/rclone/rclone.conf",
            "rclone_remote": "gdrive",
            "remote_folder": "bcachefs-zoned-store",
            "daily_upload_limit_gib": 700.0,
            "max_upload_mibs": 0.0,
            "min_create_interval_ms": 400,
            "max_staging_gib": 14.5,
            "read_cache_gib": 0.0,
            "read_chunk_kib": 1024,
            "prefetch_ram_mib": 128,
            "read_rate_limit_rps": 20.0,
            "read_rate_burst": 12.0
        }"#;
        let cfg: DaemonConfig = serde_json::from_str(legacy_json).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.staging_slot_count(), 32);
        assert_eq!(cfg.staging_capacity_bytes(), 32 * 256 * 1024 * 1024);
        assert_eq!(cfg.upload_concurrency, 2);
    }

    #[test]
    fn validate_enforces_active_ge_open_and_upload_concurrency() {
        let mut cfg: DaemonConfig = serde_json::from_str(
            r#"{
                "zone_size_mib": 256,
                "nr_zones": 100,
                "conv_zones": 2,
                "max_open_zones": 32,
                "max_active_zones": 16,
                "key_file": "/tmp/k",
                "rclone_conf": "/tmp/r",
                "rclone_remote": "gdrive",
                "remote_folder": "f",
                "daily_upload_limit_gib": 700.0,
                "max_upload_mibs": 0.0,
                "min_create_interval_ms": 400,
                "read_cache_gib": 0.0,
                "read_chunk_kib": 1024
            }"#,
        )
        .unwrap();
        assert!(cfg.validate().is_err());
        cfg.max_active_zones = 32;
        assert!(cfg.validate().is_ok());
        cfg.upload_concurrency = 0;
        assert!(cfg.validate().is_err());
        cfg.upload_concurrency = 9;
        assert!(cfg.validate().is_err());
        cfg.upload_concurrency = 2;
        assert!(cfg.validate().is_ok());
    }
}
