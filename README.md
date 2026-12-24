# ublk-gdrive-zoned

A pure-Rust Linux `ublk` (`UBLK_F_ZONED`) userspace block device daemon that exposes **Google Drive** as a Host-Managed SMR (HM-SMR) zoned block device (e.g. `256 MiB` sequential-write-required zones, up to multi-tens of TiB) with mandatory client-side encryption, 24-hour upload quota throttling, BBR-inspired adaptive cold-read prefetching, and crash-safe local staging.

Designed primarily to pair with zoned-enabled **[bcachefs](https://github.com/vincent-163/bcachefs-tools)** (using logical sub-buckets + a local SSD tier for metadata, foreground writes, and `promote_target` hot caching), though any Linux HM-SMR filesystem (`bcachefs`, `f2fs`, `btrfs` zoned) can use `/dev/ublkb*`.

---

## Features

- **Native Linux `ublk` Zoned Block Device (`UBLK_F_ZONED | UBLK_F_USER_COPY`)**
  - Direct `io_uring` control + I/O queue handling with zero external C daemon dependencies (`ublksrv` not required).
  - Supports `READ`, `WRITE`, `ZONE_APPEND`, `WRITE_ZEROES`, `FLUSH`, `REPORT_ZONES`, `ZONE_OPEN`, `ZONE_CLOSE`, `ZONE_FINISH`, `ZONE_RESET`, and `ZONE_RESET_ALL`.
  - Configurable leading conventional zones (`--conv-zones`) stored on local SSD and periodically backed up encrypted to Google Drive alongside an encrypted zone manifest.

- **Mandatory Client-Side Encryption (Zero Plaintext in Cloud)**
  - Refuses to start unless a valid 256-bit master key (`0600`) is present (`--key-file`, default `/etc/ublk-gdrive-zoned/master.key`).
  - Every zone is encrypted in independent **64 KiB AEAD chunks** (`AES-256-GCM`, 16-byte tag = `65,552` bytes ciphertext per chunk), enabling exact random-access HTTP `Range GET` decryption without downloading the full 256 MiB zone.
  - Per-`(zone_id, generation)` subkeys derived via **BLAKE3 keyed derivation**, with chunk index and zone metadata bound into the AEAD AAD (tamper-evident and immune to chunk-swapping or zone-reset replay).

- **Google Drive v3 Native Backend & Quota Governor**
  - Reads OAuth2 credentials (`client_id`, `client_secret`, `token`) from an existing `rclone.conf` section and refreshes access tokens automatically over HTTP/2 (`reqwest` + `rustls`).
  - Sealed (`FULL` / `FINISH`) SWR zones are uploaded asynchronously via 16 MiB chunked Resumable Uploads, verified against Google Drive's `md5Checksum`, and immediately unlinked from local staging.
  - Built-in **rolling 24-hour upload quota governor** (default `--daily-upload-limit-gib 700` to stay safely under Google Drive's hard 750 GiB/24h upload limit) plus optional bandwidth cap and file-creation rate limiter.
  - `REQ_OP_ZONE_RESET` increments the zone's generation atomically and permanently deletes the obsolete encrypted object from Google Drive (bypassing Trash).

- **BBR-Inspired Adaptive Cold-Read Engine & Dynamic `dev_readahead`**
  - When local ublk disk read cache is disabled (`--read-cache-gib 0.0`, recommended when bcachefs `promote_target=local` handles persistent hot caching), cold reads use a bounded in-RAM sliding prefetcher (`--prefetch-ram-mib 128`).
  - Random single reads fetch exact 64 KiB-aligned ranges with **zero read amplification**.
  - Sequential reads and concurrent VFS readahead bursts coalesce atomically and ramp exponentially (`512 KiB -> 1 -> 2 -> 4 -> 8 MiB`) while estimating minimum TTFB (`RTprop`) and delivery bandwidth (`BtlBw`), maintaining a `~2 × BDP` pipelined lookahead window with ProbeBW pacing and TTFB-spike congestion backoff.
  - Automatically discovers the mounted bcachefs sysfs directory owning `/dev/ublkb<id>` and dynamically tunes `/sys/fs/bcachefs/<uuid>/options/dev_readahead` (`4M..64M`, 30s cooldown) + `/sys/fs/bcachefs/<uuid>/internal/trigger_recalc_capacity` so Linux VFS `bdi->ra_pages` adapts live—even for physically fragmented extents.

- **Writeback Deadlock Immunity (`O_DIRECT` + `strict_limit`)**
  - All local `staging/` and `conv/` writes use 4 KiB-aligned **`O_DIRECT`** to avoid dirtying the host filesystem's page cache.
  - SQLite zone metadata uses `journal_mode=TRUNCATE` + `synchronous=FULL` + `mmap_size=0` (persisted on zone lifecycle transitions, with crash-time WP reconciliation from `O_DIRECT` staging file lengths), avoiding `-shm` mmap faults into `balance_dirty_pages()`.
  - Automatically enforces `strict_limit=1` and `max_ratio=40` on `/sys/class/bdi/bcachefs-*` so heavy buffered writes to the mounted filesystem cannot exhaust global `vm.dirty_ratio` and stall the backing host filesystem.

---

## Requirements

- **Linux kernel >= 6.8** with `CONFIG_BLK_DEV_UBLK=y|m` and `CONFIG_BLK_DEV_ZONED=y` (tested on Linux 7.2 arm64 & x86_64).
- **Important Kernel Patch for `nr_zones > 8192`**: Upstream Linux `drivers/block/ublk_drv.c` has two multi-chunk bugs in `ublk_report_zones()` when a zoned ublk device exceeds 8,192 zones (e.g., > 2 TiB with 256 MiB zones). Apply [`patches/linux-7.2-ublk-report-zones-large-nr-zones.patch`](patches/linux-7.2-ublk-report-zones-large-nr-zones.patch) to `ublk_drv` if you configure more than 8,192 zones.
- **Rust toolchain** (1.80+) and `libsqlite3` (bundled automatically via `rusqlite` `bundled` feature).
- An `rclone.conf` containing a configured Google Drive OAuth remote (e.g. `[gdrive]`).

---

## Build & Test

```bash
cargo test
cargo build --release
sudo install -m 0755 target/release/ublk-gdrive-zoned /usr/local/sbin/ublk-gdrive-zoned
```

---

## Quick Start (Hybrid bcachefs: 24 GiB Local SSD + 28 TiB Encrypted Google Drive)

The example below budgets **32 GiB** of local SSD strictly as **24 GiB** for bcachefs (`metadata_target`, `foreground_target`, `promote_target`) + **8 GiB** for `ublk-gdrive-zoned` (`0.5 GiB` conv zones + `7.25 GiB` staging ceiling + metadata).

### 1. Initialize the Zoned Device State & Master Key

```bash
sudo ublk-gdrive-zoned init \
  --data-dir /var/lib/ublk-gdrive-zoned \
  --key-file /etc/ublk-gdrive-zoned/master.key \
  --zone-size-mib 256 \
  --nr-zones 114688 \
  --conv-zones 2 \
  --max-open-zones 16 \
  --max-active-zones 32 \
  --rclone-conf /root/.config/rclone/rclone.conf \
  --rclone-remote gdrive \
  --remote-folder bcachefs-zoned-store \
  --daily-upload-limit-gib 700 \
  --max-staging-gib 7.25 \
  --read-cache-gib 0.0 \
  --prefetch-ram-mib 128
```

> **CRITICAL**: Back up `/etc/ublk-gdrive-zoned/master.key` offline immediately. Without this key, encrypted zone objects on Google Drive cannot be decrypted.

### 2. Attach Local SSD Tier & Start the ublk Daemon

Install the unit files from [`systemd/`](systemd/) into `/etc/systemd/system/`:

```bash
sudo cp systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bcachefs-local-loop.service
sudo systemctl enable --now ublk-gdrive-zoned.service
lsblk -o NAME,SIZE,ZONED,ZONE-SZ,ZONE-WGRAN,ZONE-OMAX,ZONE-AMAX /dev/loop0 /dev/ublkb0
```

### 3. Format & Mount Hybrid bcachefs

Requires zoned-enabled bcachefs (e.g. [`vincent-163/bcachefs-tools`](https://github.com/vincent-163/bcachefs-tools)):

```bash
sudo bcachefs format -f \
  --fs_label=gdrive-zoned \
  --compression=lz4 \
  --dev_readahead=16M \
  --metadata_target=local \
  --foreground_target=local \
  --background_target=gdrive \
  --promote_target=local \
  --label=local /dev/loop0 \
  --label=gdrive --bucket_size=2M /dev/ublkb0

sudo systemctl enable --now bcachefs-gdrive-mount.service
```

Optionally mark `local` as SSD (`rotational=0`) and `gdrive` as slow tier (`rotational=1`) so bcachefs always prefers local promoted copies:

```bash
UUID=$(ls /sys/fs/bcachefs/ | head -n 1)
echo 0 | sudo tee /sys/fs/bcachefs/$UUID/dev-0/rotational
echo 1 | sudo tee /sys/fs/bcachefs/$UUID/dev-1/rotational
```

---

## CLI & Telemetry

- `ublk-gdrive-zoned init ...` — Create master key (if missing), SQLite state DB, and Google Drive folder layout (`zones/`, `conv/`, `meta/`).
- `ublk-gdrive-zoned serve ...` — Expose `/dev/ublkb<id>` and run background uploader, permanent deleter, conv backup, and BBR/BDI auto-tuner.
- `ublk-gdrive-zoned status --data-dir /var/lib/ublk-gdrive-zoned` — Print zone & 24h quota summary JSON.
- `ublk-gdrive-zoned drain --data-dir /var/lib/ublk-gdrive-zoned` — Wait until all pending uploads and deletes complete.
- Live runtime telemetry is written every 5s to `/run/ublk-gdrive-zoned-status.json` (including `upload_used_24h_bytes`, `quota_throttled`, `staging_bytes`, `bbr_rt_prop_ms`, `bbr_btl_bw_mibs`, `bbr_window_kib`, `bbr_dev_readahead_mib`, `prefetch_hits_total`).

---

## License

MIT License — see [LICENSE](LICENSE).
