# ublk-gdrive-zoned

A pure-Rust Linux `ublk` (`UBLK_F_ZONED`) userspace block device daemon that exposes **Google Drive** as a Host-Managed SMR (HM-SMR) zoned block device (e.g. `256 MiB` sequential-write-required zones, up to multi-tens of TiB) with mandatory client-side encryption, 24-hour upload quota throttling, GCRA token-bucket read pacing, BBR-inspired adaptive cold-read prefetching, manual cross-host migration (`migrate-pack` / `migrate-restore`), and crash-safe local staging.

Designed primarily to pair with zoned-enabled **[bcachefs](https://github.com/vincent-163/bcachefs-tools)** (using `2 MiB` logical sub-buckets, native SWR btree nodes, and a local SSD tier for `promote_target` hot caching + local metadata acceleration), though any Linux HM-SMR filesystem (`bcachefs`, `f2fs`, `btrfs` zoned) can use `/dev/ublkb*`.

---

## Features

- **Native Linux `ublk` Zoned Block Device (`UBLK_F_ZONED | UBLK_F_USER_COPY`)**
  - Direct `io_uring` control + I/O queue handling with zero external C daemon dependencies (`ublksrv` not required).
  - `1 MiB` max I/O buffer (`MAX_IO_BUF_BYTES`) and `1 MiB` optimal I/O hint (`io_opt_shift=20`) aligned with Google Drive's high-TTFB / low-IOPS / high-bandwidth profile.
  - Supports `READ`, `WRITE`, `ZONE_APPEND`, `WRITE_ZEROES`, `FLUSH`, `REPORT_ZONES`, `ZONE_OPEN`, `ZONE_CLOSE`, `ZONE_FINISH`, `ZONE_RESET`, and `ZONE_RESET_ALL`.
  - **Only completed full zones upload automatically**: incomplete/dirty SWR zones and local `conv` zones remain strictly on local SSD (zero wasted periodic re-upload quota).

- **Mandatory Client-Side Encryption (Zero Plaintext in Cloud)**
  - Refuses to start unless a valid 256-bit master key (`0600`) is present (`--key-file`, default `/etc/ublk-gdrive-zoned/master.key`).
  - Every zone is encrypted in independent **64 KiB AEAD chunks** (`AES-256-GCM`, 16-byte tag = `65,552` bytes ciphertext per chunk), enabling exact random-access HTTP `Range GET` decryption without downloading the full 256 MiB zone.
  - Per-`(zone_id, generation)` subkeys derived via **BLAKE3 keyed derivation**, with chunk index and zone metadata bound into the AEAD AAD (tamper-evident and immune to chunk-swapping or zone-reset replay).

- **Google Drive v3 Native Backend, Upload Quota Governor & Read Token Bucket**
  - Reads OAuth2 credentials (`client_id`, `client_secret`, `token`) from an existing `rclone.conf` section and refreshes access tokens automatically over HTTP/2 (`reqwest` + `rustls`).
  - Sealed (`FULL` / `FINISH`) SWR zones are uploaded asynchronously via concurrent 16 MiB chunked Resumable Uploads (`--upload-concurrency`, default `2`, with a `60s` per-chunk PUT timeout and `bytes */total` resumable offset probing for fast recovery from stalled TCP connections), verified against Google Drive's `md5Checksum`, and their fixed slot in `<data_dir>/staging.bin` is immediately released for reuse.
  - Built-in **rolling 24-hour upload quota governor** (default `--daily-upload-limit-gib 700` to stay safely under Google Drive's hard 750 GiB/24h upload limit) plus optional bandwidth cap and file-creation rate limiter.
  - Built-in **GCRA debt-based token-bucket read rate limiter** (default `--read-rate-limit-rps 20.0`, `--read-rate-burst 12.0` ≈ `1,200 reads/min` = `240,000` quota units/min, safely below Google Drive's `325,000` quota units/min per-user cap). Smoothly paces concurrent reads without lock-held sleeps or 403/429 backoff sawtooth jitter, and acquires tokens *before* BBR TTFB timing so pacing never skews `RTprop`.
  - `REQ_OP_ZONE_RESET` increments the zone's generation atomically and permanently deletes the obsolete encrypted object from Google Drive (bypassing Trash). Empty zones consume **0 bytes** on Google Drive.

- **BBR-Inspired Adaptive Cold-Read Engine & Dynamic `dev_readahead`**
  - When local ublk disk read cache is disabled (`--read-cache-gib 0.0`, recommended when bcachefs `promote_target=local` handles persistent hot caching), cold reads use a bounded in-RAM sliding prefetcher (`--prefetch-ram-mib 128`).
  - Sequential reads and concurrent VFS readahead bursts coalesce atomically and ramp exponentially (`512 KiB -> 1 -> 2 -> 4 -> 8 MiB`) while estimating minimum TTFB (`RTprop`) and delivery bandwidth (`BtlBw`), maintaining a `~2 × BDP` pipelined lookahead window with ProbeBW pacing and TTFB-spike congestion backoff.
  - Automatically discovers the mounted bcachefs sysfs directory owning `/dev/ublkb<id>` and dynamically tunes `/sys/fs/bcachefs/<uuid>/options/dev_readahead` (`4M..64M`, 30s cooldown) + `/sys/fs/bcachefs/<uuid>/internal/trigger_recalc_capacity` so Linux VFS `bdi->ra_pages` adapts live.

- **Manual Cross-Host Migration (`migrate-pack` / `migrate-restore`) & Online Shrinking**
  - `migrate-pack` streams all local-only state (`state.db`, non-empty `conv` zones, and incomplete dirty SWR staging zones) directly into AES-256-GCM encrypted files under `<remote_folder>/meta/` with zero extra local temp disk space.
  - `migrate-restore` (or `serve --auto-restore`) downloads, verifies, and `fsync`s the bundle onto the new machine and **automatically permanently deletes** the migration bundle from Google Drive once verified locally.
  - `resize --nr-zones <N>` shrinks (or grows) the virtual device geometry after `bcachefs device resize` evacuates and resets tail zones, ensuring Google Drive storage stays strictly bounded within the target capacity.

- **Fixed-Size Preallocated `staging.bin` & Writeback Deadlock Immunity (`O_DIRECT` + `strict_limit`)**
  - All local SWR staging writes go into a single fixed-size slot pool file `<data_dir>/staging.bin` preallocated via `fallocate(2)` to exact worst-case size `max_active_zones × zone_size_bytes` (default `32 × 256 MiB = 8.0 GiB`). There is no separate `max_staging_gib` knob, eliminating host-disk ENOSPC surprises and staging file fragmentation.
  - All local `staging.bin` and `conv/` writes use 4 KiB-aligned **`O_DIRECT`** to avoid dirtying the host filesystem's page cache.
  - SQLite zone metadata uses `journal_mode=TRUNCATE` + `synchronous=FULL` + `mmap_size=0`, avoiding `-shm` mmap faults into `balance_dirty_pages()`, and persists active write pointers atomically on zone transitions, FUA writes, `FLUSH`, and graceful shutdown.
  - Automatically enforces `strict_limit=1` and `max_ratio=40` on `/sys/class/bdi/bcachefs-*`.

---

## Requirements

- **Linux kernel >= 6.8** with `CONFIG_BLK_DEV_UBLK=y|m` and `CONFIG_BLK_DEV_ZONED=y` (tested on Linux 7.2 arm64 & x86_64).
- **Important Kernel Patch for `nr_zones > 8192`**: Upstream Linux `drivers/block/ublk_drv.c` has two multi-chunk bugs in `ublk_report_zones()` when a zoned ublk device exceeds 8,192 zones (> 2 TiB with 256 MiB zones). Apply [`patches/linux-7.2-ublk-report-zones-large-nr-zones.patch`](patches/linux-7.2-ublk-report-zones-large-nr-zones.patch) to `ublk_drv` if you configure more than 8,192 zones.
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

## Recommended bcachefs Format & Mount Parameters

Google Drive has high TTFB (`~200–370 ms`), moderate per-user API read IOPS (`27.08 req/s` hard ceiling; `20 req/s` recommended token-bucket rate), and high streaming bandwidth (`60–120 MiB/s`). That means **Bandwidth ÷ IOPS ≈ 1–4 MiB per HTTP read**. Tuning bcachefs extent granularity and tier targets to match this ratio is critical:

| Parameter | Recommended Value | Scope | Why |
|---|---|---|---|
| `--block_size` | `4k` (default) | Format | Keeps small files & metadata overhead low; large read granularity is controlled by `encoded_extent_max`. |
| `--encoded_extent_max` | **`1M`** | Format / offline `set-fs-option` | Default `256k` fragments every compressed/checksummed extent to 256 KiB (capping random reads at ~5 MiB/s under 20 IOPS). Setting `1M` matches `bucket_size=2M` (2 extents/sub-bucket) and increases random-read throughput per IOPS by **4×** at only ~+3% per-request latency. |
| `--bucket_size` (gdrive) | **`2M`** | Per-device (`format` / `device add`) | 128 logical sub-buckets per 256 MiB physical zone; fits 2× `1M` encoded extents cleanly with fine-grained GC. |
| `--compression` | `lz4` | Format / runtime | Fast, negligible CPU overhead; skips incompressible data cleanly. |
| `--metadata_replicas` | **`2`** | Format / runtime | Stores metadata (`btree` in SWR zones + `journal` in conv zones) on **both** `gdrive` and `local` SSD so the filesystem remains mountable even without the local SSD, while reading metadata at local NVMe/SSD speed (`rotational=0`). |
| `--degraded` | **`yes`** | Format / mount | Enables mounting `/dev/ublkb0` alone on a cold host without the original local SSD. |
| `--write_degraded` | **`yes`** (or default `degraded`) | Format / runtime | Allows continued RW writes when mounted degraded without local SSD (`metadata_replicas=2` falls back gracefully to 1 replica on `gdrive`). |
| `--metadata_target` | *(omit / `none` in sysfs)* | Format / runtime | Leaving `metadata_target` unset allows `metadata_replicas=2` to place one copy on `local` and one copy on `gdrive`. |
| `--data_replicas` | `1` | Format / runtime | Single remote encrypted copy on Google Drive. |
| `--foreground_target` | **`gdrive`** | Format / runtime | Streams new writes straight to `/dev/ublkb0` (preserving local SSD for metadata + hot read cache). Use `local` only if you have a large NVMe writeback tier. |
| `--background_target` | **`gdrive`** | Format / runtime | Ensures all durable user data resides on Google Drive. |
| `--promote_target` | **`local`** | Format / runtime | Promotes frequently-read extents (`promote_whole_extents=1`) onto local SSD (`cached`, zero durability risk). |
| `--dev_readahead` | `16M` | Format / runtime (auto-tuned) | Automatically tuned live (`4M..64M`) by `ublk-gdrive-zoned`'s BBR estimator. |

### Recommended Format Command (24 GiB Local SSD + 28 TiB Google Drive)

Requires zoned-enabled bcachefs with native SWR btree support ([`vincent-163/bcachefs-tools`](https://github.com/vincent-163/bcachefs-tools)):

```bash
sudo bcachefs format -f \
  --fs_label=gdrive-zoned \
  --block_size=4k \
  --encoded_extent_max=1M \
  --compression=lz4 \
  --dev_readahead=16M \
  --metadata_replicas=2 \
  --data_replicas=1 \
  --foreground_target=gdrive \
  --background_target=gdrive \
  --promote_target=local \
  --degraded=yes \
  --write_degraded=yes \
  --label=local /dev/loop0 \
  --label=gdrive --bucket_size=2M /dev/ublkb0
```

### Recommended Mount Command

Normal hybrid mount (local SSD + Google Drive):

```bash
sudo mount -t bcachefs -o noatime,degraded=yes /dev/loop0:/dev/ublkb0 /mnt/gdrive

# Prefer local SSD for metadata & promoted reads
UUID=$(ls /sys/fs/bcachefs/ | head -n 1)
echo 0 | sudo tee /sys/fs/bcachefs/$UUID/dev-0/rotational
echo 1 | sudo tee /sys/fs/bcachefs/$UUID/dev-1/rotational
```

Zero-local-SSD mount on a new machine (after `migrate-restore`):

```bash
sudo mount -t bcachefs -o noatime,degraded=yes /dev/ublkb0 /mnt/gdrive
```

> **Upgrading an existing filesystem without reformatting**: Unmount `/mnt/gdrive` and run:
> ```bash
> sudo bcachefs set-fs-option --encoded_extent_max=1M /dev/loop0 /dev/ublkb0
> ```
> Then remount and apply runtime options (`metadata_replicas=2`, `metadata_target=none`, `degraded=yes`, `write_degraded=yes`).

---

## Tuning `max_open_zones`, `max_active_zones` & Fixed `staging.bin` for `bcachefs-tools`

When pairing `ublk-gdrive-zoned` (`zone_size=256M`) with [`vincent-163/bcachefs-tools`](https://github.com/vincent-163/bcachefs-tools) (HM-SMR + `bucket_size=2M` logical sub-buckets + fullest-first multi-zone packing), `ublk-gdrive-zoned` preallocates a single fixed-size slot pool file `<data_dir>/staging.bin` at exact theoretical maximum capacity:

```text
staging_capacity_bytes = max_active_zones × zone_size_bytes
```

There is **no independent `--max-staging-gib` option** — setting `max_active_zones` directly fixes both the hardware active-zone ceiling and the exact local SSD footprint of `staging.bin` (default `32 × 256 MiB = 8.0 GiB`).

### Choosing `max_active_zones >= max_open_zones` for `bcachefs`

`bcachefs` never issues `ZONE_CLOSE` on SWR zones (every active non-full zone stays implicitly open until filled or finished), so its effective hardware open-zone limit is `effective_max_open = min(max_open_zones, max_active_zones)`. Setting `max_active_zones == max_open_zones` (default **`32` / `32`**, `8.0 GiB` `staging.bin`) minimizes SSD footprint; setting `max_active_zones > max_open_zones` (e.g., **`32` / `48`**, `12.0 GiB` `staging.bin`) keeps `bcachefs` strictly at `<= 32` open zones while reserving dedicated fixed staging slots (`max_active_zones - max_open_zones`) as an upload buffer for `FULL` `StagingPendingUpload` zones during transient Google Drive upload slowdowns.

### Minimum & Recommended Values

- **Hard deadlock-free minimum: `8`** — In `bcachefs-tools`, monotonic watermark reservation (`zoned_open_zones_limit`) holds mathematically for any `effective_max_open >= 2`, while real-world concurrent writes + btree node splits + copygc require a practical safety floor of **`6–8`** open zones (`8` reserves `2.0 GiB` for `staging.bin`).
- **Practical minimum: `14`** — Matches enterprise ZNS SSDs. Going below `14` forces frequent early `ZONE_FINISH` calls on partially-filled 256 MiB zones: although `ublk-gdrive-zoned` only uploads the written `valid_bytes` prefix (so Google Drive storage and the `700 GiB / 24h` upload quota are **not** wasted on empty tails), excessive early finishes fragment virtual zone space, trigger earlier bcachefs GC, and increase Google Drive object count and file-creation API overhead.
- **Compact local SSD tier: `16 – 24`** — Uses `4.0 – 6.0 GiB` fixed `staging.bin` while leaving ample room for btree / copygc / reclaim watermarks.
- **Default & balanced recommendation: `32`** (`--max-open-zones 32 --max-active-zones 32`) — Preallocates **`8.0 GiB`** fixed `staging.bin` and gives `bcachefs` 11 hashed foreground write points plus 10 reserved zones above `normal` for `copygc`, `btree`, `reclaim`, and `interior_updates`.
- **High-concurrency large NVMe tier: up to `64`** — Preallocates **`16.0 GiB`** fixed `staging.bin` for heavy parallel multi-stream ingest.

### bcachefs Automatic Watermark Scaling Table (`zone_size = 256 MiB`)

`vincent-163/bcachefs-tools` automatically derives per-watermark open-zone caps (`zoned_open_zones_limit`) and hashed foreground write-point count (`zoned_max_writepoints = max(normal / 2, 1)`) from the block device's `max_open_zones` / `max_active_zones`:

| `max_open_zones` (`== max_active_zones`) | Fixed `staging.bin` (`256 MiB/zone`) | `hashed_wps` | `normal` | `copygc` | `btree` / `btree_copygc` | `reclaim` | `interior_updates` | Profile |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `8` | `2.0 GiB` | `3` | `6` | `6` | `7` | `7` | `8` | Hard deadlock-free floor (frequent early `ZONE_FINISH` / more Drive objects) |
| `14` | `3.5 GiB` | `5` | `10` | `11` | `12` | `13` | `14` | Practical minimum (enterprise ZNS SSD parity) |
| `16` | `4.0 GiB` | `5` | `11` | `12` | `14` | `14` | `16` | Compact SSD tier |
| `24` | `6.0 GiB` | `8` | `16` | `18` | `20` | `21` | `24` | Compact SSD tier (higher concurrency) |
| **`32` (default)** | **`8.0 GiB`** | **`11`** | **`22`** | **`24`** | **`27`** | **`28`** | **`32`** | **Default & balanced recommendation** |
| `64` | `16.0 GiB` | `21` | `43` | `48` | `54` | `56` | `64` | High-concurrency large NVMe tier |

> **Upgrading from older per-zone `staging/zone-*.raw` layouts**: On startup, `ublk-gdrive-zoned` automatically upgrades `state.db` (`ALTER TABLE zones ADD COLUMN staging_slot INTEGER`), preallocates `staging.bin`, copies any leftover dirty `staging/zone-*.raw` files into `staging.bin`, fsyncs, updates SQLite atomically, and deletes the legacy files. When shrinking `max_active_zones` (e.g. `128 -> 32`), unmount/drain first so all occupied slot indices are `< new max_active_zones`.

---

## Quick Start

### 1. Initialize the Zoned Device State & Master Key

```bash
sudo ublk-gdrive-zoned init \
  --data-dir /var/lib/ublk-gdrive-zoned \
  --key-file /etc/ublk-gdrive-zoned/master.key \
  --zone-size-mib 256 \
  --nr-zones 114688 \
  --conv-zones 2 \
  --max-open-zones 32 \
  --max-active-zones 32 \
  --rclone-conf /root/.config/rclone/rclone.conf \
  --rclone-remote gdrive \
  --remote-folder bcachefs-zoned-store \
  --daily-upload-limit-gib 700 \
  --read-cache-gib 0.0 \
  --prefetch-ram-mib 128 \
  --read-rate-limit-rps 20.0 \
  --read-rate-burst 12.0
```

> This preallocates `<data_dir>/staging.bin` at `32 × 256 MiB = 8.0 GiB` immediately via `fallocate`.
> **CRITICAL**: Back up `/etc/ublk-gdrive-zoned/master.key` offline immediately. Without this key, encrypted zone objects on Google Drive cannot be decrypted.

### 2. Attach Local SSD Tier & Start the ublk Daemon

```bash
sudo cp systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bcachefs-local-loop.service
sudo systemctl enable --now ublk-gdrive-zoned.service
lsblk -o NAME,SIZE,ZONED,ZONE-SZ,ZONE-WGRAN,ZONE-OMAX,ZONE-AMAX /dev/loop0 /dev/ublkb0
```

---

## Cross-Host Migration Workflow (`migrate-pack` -> `migrate-restore`)

Because incomplete dirty SWR zones and local `conv` zones stay strictly on local SSD during normal operation, use the explicit migration commands when moving to a new server:

1. **On the old server**:
   ```bash
   sudo umount /mnt/gdrive
   sudo ublk-gdrive-zoned drain --data-dir /var/lib/ublk-gdrive-zoned
   sudo systemctl stop ublk-gdrive-zoned.service
   sudo ublk-gdrive-zoned migrate-pack --data-dir /var/lib/ublk-gdrive-zoned
   ```
2. **On the new server** (with `master.key` and `rclone.conf` copied over):
   ```bash
   # Downloads conv zones + dirty SWR zones + state.db, verifies & fsyncs locally,
   # and permanently deletes the temporary migration bundle from Google Drive:
   sudo ublk-gdrive-zoned migrate-restore \
     --data-dir /var/lib/ublk-gdrive-zoned \
     --key-file /etc/ublk-gdrive-zoned/master.key \
     --rclone-conf /root/.config/rclone/rclone.conf \
     --rclone-remote gdrive \
     --remote-folder bcachefs-zoned-store

   # Or start serve directly with `--auto-restore` to restore & delete on first boot:
   sudo ublk-gdrive-zoned serve --data-dir /var/lib/ublk-gdrive-zoned --auto-restore
   ```

---

## Shrinking Capacity & Controlling Google Drive Occupancy

Empty SWR zones take **0 bytes** on Google Drive (`REQ_OP_ZONE_RESET` permanently deletes obsolete cloud zone objects). To impose a hard upper cap (e.g., shrink from `28 TiB` down to **`5 TiB`**):

1. **Online shrink in bcachefs** (evacuates tail data/btree buckets below 5 TiB and resets all truncated SWR zones, immediately deleting their Google Drive files):
   ```bash
   sudo bcachefs device resize /dev/ublkb0 5T
   ```
2. **Wait for cloud deletes to drain**, then optionally shrink the virtual `ublk` device geometry to match (`20480 × 256 MiB = 5 TiB`):
   ```bash
   sudo ublk-gdrive-zoned drain --data-dir /var/lib/ublk-gdrive-zoned
   sudo umount /mnt/gdrive
   sudo systemctl stop ublk-gdrive-zoned.service
   sudo ublk-gdrive-zoned resize --data-dir /var/lib/ublk-gdrive-zoned --nr-zones 20480
   sudo systemctl start ublk-gdrive-zoned.service
   sudo mount /mnt/gdrive
   ```

---

## CLI & Telemetry

- `ublk-gdrive-zoned init ...` — Create master key (if missing), SQLite state DB, and Google Drive folder layout (`zones/`, `conv/`, `meta/`).
- `ublk-gdrive-zoned serve ...` — Expose `/dev/ublkb<id>` and run background uploader, permanent deleter, token-bucket read pacer, and BBR/BDI auto-tuner. Supports `--auto-restore`, `--read-rate-limit-rps`, `--read-rate-burst`.
- `ublk-gdrive-zoned migrate-pack` — Encrypt & stream-upload local `conv` zones, dirty SWR zones, and `state.db` to Google Drive `meta/`.
- `ublk-gdrive-zoned migrate-restore` — Restore migration bundle on a new host and permanently delete the remote bundle once verified.
- `ublk-gdrive-zoned resize --nr-zones <N>` — Shrink or grow virtual zone count (refuses non-empty tail zones unless `--force-delete-tail`).
- `ublk-gdrive-zoned status` — Print zone counts, `max_open_zones`/`max_active_zones`, `staging_bytes` vs fixed `staging_capacity_bytes` / slot utilization, `cloud_committed_bytes`, 24h upload quota, BBR metrics, and read rate-limiter telemetry JSON.
- `ublk-gdrive-zoned drain` — Wait until all pending uploads and deletes complete.

---

## License

MIT License — see [LICENSE](LICENSE).
