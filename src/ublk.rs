use crate::backend::ZonedBackend;
use crate::config::SECTOR_SIZE;
use crate::state::ZoneRecord;
use anyhow::{anyhow, bail, Context, Result};
use io_uring::{opcode, squeue, types, IoUring};
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use tracing::{debug, error, info, warn};

// Linux ublk ioctl encoding (identical on x86_64 and aarch64)
const IOC_READ: u32 = 2;
const IOC_WRITE: u32 = 1;
const IOC_RW: u32 = IOC_READ | IOC_WRITE;

const fn ioc(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((ty as u32) << 8) | (nr as u32)
}

const UBLK_U_CMD_ADD_DEV: u32 = ioc(IOC_RW, b'u', 0x04, 32);
const UBLK_U_CMD_DEL_DEV: u32 = ioc(IOC_RW, b'u', 0x05, 32);
const UBLK_U_CMD_START_DEV: u32 = ioc(IOC_RW, b'u', 0x06, 32);
const UBLK_U_CMD_STOP_DEV: u32 = ioc(IOC_RW, b'u', 0x07, 32);
const UBLK_U_CMD_SET_PARAMS: u32 = ioc(IOC_RW, b'u', 0x08, 32);

const UBLK_U_IO_FETCH_REQ: u32 = ioc(IOC_RW, b'u', 0x20, 16);
const UBLK_U_IO_COMMIT_AND_FETCH_REQ: u32 = ioc(IOC_RW, b'u', 0x21, 16);

const UBLK_F_CMD_IOCTL_ENCODE: u64 = 1 << 6;
const UBLK_F_USER_COPY: u64 = 1 << 7;
const UBLK_F_ZONED: u64 = 1 << 8;

const UBLK_ATTR_VOLATILE_CACHE: u32 = 1 << 2;
const UBLK_ATTR_FUA: u32 = 1 << 3;

const UBLK_PARAM_TYPE_BASIC: u32 = 1 << 0;
const UBLK_PARAM_TYPE_DISCARD: u32 = 1 << 1;
const UBLK_PARAM_TYPE_ZONED: u32 = 1 << 3;

const UBLK_IO_RES_OK: i32 = 0;
const UBLK_IO_RES_ABORT: i32 = -libc::ENODEV;

const UBLK_IO_OP_READ: u8 = 0;
const UBLK_IO_OP_WRITE: u8 = 1;
const UBLK_IO_OP_FLUSH: u8 = 2;
const UBLK_IO_OP_DISCARD: u8 = 3;
const UBLK_IO_OP_WRITE_ZEROES: u8 = 5;
const UBLK_IO_OP_ZONE_OPEN: u8 = 10;
const UBLK_IO_OP_ZONE_CLOSE: u8 = 11;
const UBLK_IO_OP_ZONE_FINISH: u8 = 12;
const UBLK_IO_OP_ZONE_APPEND: u8 = 13;
const UBLK_IO_OP_ZONE_RESET_ALL: u8 = 14;
const UBLK_IO_OP_ZONE_RESET: u8 = 15;
const UBLK_IO_OP_REPORT_ZONES: u8 = 18;

const UBLK_IO_F_FUA: u32 = 1 << 13;

const UBLKSRV_IO_BUF_OFFSET: u64 = 0x8000_0000;
const UBLK_TAG_OFF: u32 = 25;
const UBLK_QID_OFF: u32 = 41;

const BLK_ZONE_TYPE_CONVENTIONAL: u8 = 0x1;
const BLK_ZONE_TYPE_SEQWRITE_REQ: u8 = 0x2;

const MAX_IO_BUF_BYTES: u32 = 1024 * 1024; // 1 MiB (256 pages == BIO_MAX_VECS, matches encoded_extent_max=1M)
const MAX_ZONE_APPEND_SECTORS: u32 = 1024; // 512 KiB per ZONE_APPEND bio (>= 256 KiB btree node size)

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblksrvCtrlCmd {
    dev_id: u32,
    queue_id: u16,
    len: u16,
    addr: u64,
    data: [u64; 1],
    dev_path_len: u16,
    pad: u16,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblksrvCtrlDevInfo {
    nr_hw_queues: u16,
    queue_depth: u16,
    state: u16,
    pad0: u16,
    max_io_buf_bytes: u32,
    dev_id: u32,
    ublksrv_pid: i32,
    pad1: u32,
    flags: u64,
    ublksrv_flags: u64,
    owner_uid: u32,
    owner_gid: u32,
    reserved1: u64,
    reserved2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblksrvIoDesc {
    op_flags: u32,
    nr_sectors: u32,
    start_sector: u64,
    addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblksrvIoCmd {
    q_id: u16,
    tag: u16,
    result: i32,
    addr_or_lba: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblkParamBasic {
    attrs: u32,
    logical_bs_shift: u8,
    physical_bs_shift: u8,
    io_opt_shift: u8,
    io_min_shift: u8,
    max_sectors: u32,
    chunk_sectors: u32,
    dev_sectors: u64,
    virt_boundary_mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblkParamDiscard {
    discard_alignment: u32,
    discard_granularity: u32,
    max_discard_sectors: u32,
    max_write_zeroes_sectors: u32,
    max_discard_segments: u16,
    reserved0: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblkParamDevt {
    char_major: u32,
    char_minor: u32,
    disk_major: u32,
    disk_minor: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblkParamZoned {
    max_open_zones: u32,
    max_active_zones: u32,
    max_zone_append_sectors: u32,
    reserved: [u8; 20],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UblkParams {
    len: u32,
    types: u32,
    basic: UblkParamBasic,
    discard: UblkParamDiscard,
    devt: UblkParamDevt,
    zoned: UblkParamZoned,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BlkZone {
    start: u64,
    len: u64,
    wp: u64,
    zone_type: u8,
    cond: u8,
    non_seq: u8,
    reset: u8,
    resv: [u8; 4],
    capacity: u64,
    reserved: [u8; 24],
}

// Compile-time Linux UAPI layout assertions
const _: () = assert!(std::mem::size_of::<UblksrvCtrlCmd>() == 32);
const _: () = assert!(std::mem::size_of::<UblksrvCtrlDevInfo>() == 64);
const _: () = assert!(std::mem::size_of::<UblksrvIoDesc>() == 24);
const _: () = assert!(std::mem::size_of::<UblksrvIoCmd>() == 16);
const _: () = assert!(std::mem::size_of::<BlkZone>() == 64);
const _: () = assert!(std::mem::size_of::<UblkParamZoned>() == 32);

#[inline]
fn user_copy_offset(q_id: u16, tag: u16, buf_off: u32) -> u64 {
    UBLKSRV_IO_BUF_OFFSET
        + (buf_off as u64)
        + ((tag as u64) << UBLK_TAG_OFF)
        + ((q_id as u64) << UBLK_QID_OFF)
}

fn to_cmd80<T: Copy>(val: &T) -> [u8; 80] {
    let mut buf = [0u8; 80];
    let len = std::mem::size_of::<T>();
    unsafe {
        std::ptr::copy_nonoverlapping(val as *const T as *const u8, buf.as_mut_ptr(), len);
    }
    buf
}

fn send_ctrl_cmd(
    ring: &mut IoUring<squeue::Entry128, io_uring::cqueue::Entry32>,
    ctrl_fd: RawFd,
    cmd_op: u32,
    cmd: UblksrvCtrlCmd,
) -> Result<i32> {
    let sqe = opcode::UringCmd80::new(types::Fd(ctrl_fd), cmd_op)
        .cmd(to_cmd80(&cmd))
        .build()
        .user_data(1);
    unsafe {
        ring.submission()
            .push(&sqe)
            .map_err(|_| anyhow!("ctrl ring submission queue full"))?;
    }
    ring.submit_and_wait(1)?;
    let cqe = ring
        .completion()
        .next()
        .ok_or_else(|| anyhow!("ctrl ring missing CQE"))?;
    let res = cqe.result();
    if res < 0 {
        let err = std::io::Error::from_raw_os_error(-res);
        bail!("ublk ctrl cmd 0x{cmd_op:08x} failed: {err} (errno={})", -res);
    }
    Ok(res)
}

struct IoCompletion {
    tag: u16,
    result: i32,
    zone_append_lba: u64,
}

const EVENTFD_USER_DATA: u64 = u64::MAX;

pub struct UblkRunner {
    pub dev_id: u32,
    ctrl_file: File,
    ctrl_ring: IoUring<squeue::Entry128, io_uring::cqueue::Entry32>,
    queue_thread: Option<std::thread::JoinHandle<Result<()>>>,
    stop_flag: Arc<AtomicBool>,
}

impl UblkRunner {
    pub fn start(
        backend: Arc<ZonedBackend>,
        rt: tokio::runtime::Handle,
        requested_dev_id: i32,
        queue_depth: u16,
        io_timeout_ms: u64,
    ) -> Result<Self> {
        let ctrl_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/ublk-control")
            .context("failed to open /dev/ublk-control (is `modprobe ublk_drv` loaded?)")?;

        let mut ctrl_ring: IoUring<squeue::Entry128, io_uring::cqueue::Entry32> =
            IoUring::builder().build(16)?;

        let cfg = backend.cfg.clone();
        let max_io_buf_bytes = MAX_IO_BUF_BYTES;

        let mut dev_info = UblksrvCtrlDevInfo {
            nr_hw_queues: 1,
            queue_depth,
            max_io_buf_bytes,
            dev_id: requested_dev_id as u32,
            ublksrv_pid: std::process::id() as i32,
            flags: UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_USER_COPY | UBLK_F_ZONED,
            ..Default::default()
        };

        let add_cmd = UblksrvCtrlCmd {
            dev_id: requested_dev_id as u32,
            queue_id: u16::MAX,
            len: std::mem::size_of::<UblksrvCtrlDevInfo>() as u16,
            addr: &mut dev_info as *mut UblksrvCtrlDevInfo as u64,
            ..Default::default()
        };
        send_ctrl_cmd(&mut ctrl_ring, ctrl_file.as_raw_fd(), UBLK_U_CMD_ADD_DEV, add_cmd)
            .context("UBLK_U_CMD_ADD_DEV failed")?;
        let dev_id = dev_info.dev_id;
        info!(
            "allocated ublk zoned device /dev/ublkb{} (queue_depth={}, max_io_buf={} KiB, flags=0x{:x})",
            dev_id, queue_depth, dev_info.max_io_buf_bytes / 1024, dev_info.flags
        );

        let max_sectors = dev_info.max_io_buf_bytes / (SECTOR_SIZE as u32);
        let mut params = UblkParams {
            len: std::mem::size_of::<UblkParams>() as u32,
            types: UBLK_PARAM_TYPE_BASIC | UBLK_PARAM_TYPE_DISCARD | UBLK_PARAM_TYPE_ZONED,
            basic: UblkParamBasic {
                attrs: UBLK_ATTR_VOLATILE_CACHE | UBLK_ATTR_FUA,
                logical_bs_shift: 12,  // 4096 B
                physical_bs_shift: 12, // 4096 B
                io_min_shift: 12,      // 4096 B
                io_opt_shift: 20,      // 1 MiB (matches Google Drive IOPS/BW sweet spot)
                max_sectors,
                chunk_sectors: cfg.zone_sectors() as u32,
                dev_sectors: cfg.dev_sectors(),
                virt_boundary_mask: 0,
            },
            discard: UblkParamDiscard {
                discard_alignment: 0,
                discard_granularity: 4096,
                max_discard_sectors: 0,
                max_write_zeroes_sectors: MAX_ZONE_APPEND_SECTORS,
                max_discard_segments: 1,
                reserved0: 0,
            },
            devt: UblkParamDevt::default(),
            zoned: UblkParamZoned {
                max_open_zones: cfg.max_open_zones,
                max_active_zones: cfg.max_active_zones,
                max_zone_append_sectors: MAX_ZONE_APPEND_SECTORS.min(max_sectors),
                reserved: [0u8; 20],
            },
        };

        let set_params_cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            len: std::mem::size_of::<UblkParams>() as u16,
            addr: &mut params as *mut UblkParams as u64,
            ..Default::default()
        };
        if let Err(e) = send_ctrl_cmd(
            &mut ctrl_ring,
            ctrl_file.as_raw_fd(),
            UBLK_U_CMD_SET_PARAMS,
            set_params_cmd,
        ) {
            let _ = delete_dev(&mut ctrl_ring, ctrl_file.as_raw_fd(), dev_id);
            return Err(e.context("UBLK_U_CMD_SET_PARAMS failed"));
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let (ready_tx, ready_rx) = mpsc::channel::<Result<()>>();

        // Spawn queue-0 io_uring thread BEFORE START_DEV (START_DEV immediately issues REPORT_ZONES!)
        let queue_thread = std::thread::Builder::new()
            .name(format!("ublk-q0-dev{dev_id}"))
            .spawn(move || {
                run_queue_loop(dev_id, queue_depth, backend, rt, stop_clone, ready_tx)
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = delete_dev(&mut ctrl_ring, ctrl_file.as_raw_fd(), dev_id);
                return Err(e);
            }
            Err(_) => {
                let _ = delete_dev(&mut ctrl_ring, ctrl_file.as_raw_fd(), dev_id);
                bail!("ublk queue thread exited prematurely");
            }
        }

        // Start the block device (blocks until kernel probes zones & publishes /dev/ublkbN)
        let start_cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            data: [std::process::id() as u64],
            ..Default::default()
        };
        if let Err(e) = send_ctrl_cmd(
            &mut ctrl_ring,
            ctrl_file.as_raw_fd(),
            UBLK_U_CMD_START_DEV,
            start_cmd,
        ) {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = delete_dev(&mut ctrl_ring, ctrl_file.as_raw_fd(), dev_id);
            return Err(e.context("UBLK_U_CMD_START_DEV failed"));
        }

        // Raise kernel block IO timeout so transient Google Drive 429/backoff never causes EIO
        let timeout_path = format!("/sys/block/ublkb{dev_id}/queue/io_timeout");
        if let Err(e) = fs::write(&timeout_path, format!("{io_timeout_ms}\n")) {
            warn!("failed to set {timeout_path} to {io_timeout_ms}ms: {e}");
        } else {
            info!("set {timeout_path} = {io_timeout_ms}ms");
        }

        // Raise kernel readahead to 4 MiB so sequential cold reads pipeline multiple
        // concurrent 512 KiB HTTP/2 Range GETs to Google Drive (hiding ~200ms TTFB)
        let ra_path = format!("/sys/block/ublkb{dev_id}/queue/read_ahead_kb");
        if let Err(e) = fs::write(&ra_path, "4096\n") {
            warn!("failed to set {ra_path} to 4096 KiB: {e}");
        } else {
            info!("set {ra_path} = 4096 KiB");
        }

        info!(
            "ublk zoned device /dev/ublkb{} is LIVE ({} zones x {} MiB = {:.2} GiB, conv_zones={})",
            dev_id,
            cfg.nr_zones,
            cfg.zone_size_mib,
            (cfg.nr_zones as f64 * cfg.zone_size_mib as f64) / 1024.0,
            cfg.conv_zones
        );

        Ok(Self {
            dev_id,
            ctrl_file,
            ctrl_ring,
            queue_thread: Some(queue_thread),
            stop_flag,
        })
    }

    pub fn stop(mut self) -> Result<()> {
        info!("stopping /dev/ublkb{}...", self.dev_id);
        self.stop_flag.store(true, Ordering::SeqCst);
        let stop_cmd = UblksrvCtrlCmd {
            dev_id: self.dev_id,
            queue_id: u16::MAX,
            ..Default::default()
        };
        if let Err(e) = send_ctrl_cmd(
            &mut self.ctrl_ring,
            self.ctrl_file.as_raw_fd(),
            UBLK_U_CMD_STOP_DEV,
            stop_cmd,
        ) {
            warn!("UBLK_U_CMD_STOP_DEV returned: {e:#}");
        }
        if let Some(jh) = self.queue_thread.take() {
            match jh.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!("queue thread ended with error: {e:#}"),
                Err(_) => warn!("queue thread panicked"),
            }
        }
        if let Err(e) = delete_dev(&mut self.ctrl_ring, self.ctrl_file.as_raw_fd(), self.dev_id) {
            warn!("UBLK_U_CMD_DEL_DEV returned: {e:#}");
        }
        info!("stopped and removed /dev/ublkb{}", self.dev_id);
        Ok(())
    }
}

fn delete_dev(
    ring: &mut IoUring<squeue::Entry128, io_uring::cqueue::Entry32>,
    ctrl_fd: RawFd,
    dev_id: u32,
) -> Result<()> {
    let del_cmd = UblksrvCtrlCmd {
        dev_id,
        queue_id: u16::MAX,
        ..Default::default()
    };
    let _ = send_ctrl_cmd(ring, ctrl_fd, UBLK_U_CMD_DEL_DEV, del_cmd)?;
    Ok(())
}

fn run_queue_loop(
    dev_id: u32,
    queue_depth: u16,
    backend: Arc<ZonedBackend>,
    rt: tokio::runtime::Handle,
    stop_flag: Arc<AtomicBool>,
    ready_tx: mpsc::Sender<Result<()>>,
) -> Result<()> {
    let char_path = format!("/dev/ublkc{dev_id}");
    let char_file = Arc::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&char_path)
            .with_context(|| format!("failed to open {char_path}"))?,
    );
    let char_fd = char_file.as_raw_fd();

    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let raw_sz = (queue_depth as usize) * std::mem::size_of::<UblksrvIoDesc>();
    let mmap_sz = raw_sz.div_ceil(page_size) * page_size;
    let mmap_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            mmap_sz,
            libc::PROT_READ,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            char_fd,
            0,
        )
    };
    if mmap_ptr == libc::MAP_FAILED {
        let e = std::io::Error::last_os_error();
        let _ = ready_tx.send(Err(anyhow!("mmap {char_path} failed: {e}")));
        bail!("mmap {char_path} failed: {e}");
    }
    let iods = unsafe {
        std::slice::from_raw_parts(mmap_ptr as *const UblksrvIoDesc, queue_depth as usize)
    };

    // Create eventfd to wake io_uring loop whenever Tokio async IO workers complete
    let evfd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if evfd < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::munmap(mmap_ptr, mmap_sz) };
        let _ = ready_tx.send(Err(anyhow!("eventfd failed: {e}")));
        bail!("eventfd failed: {e}");
    }

    let mut ring: IoUring<squeue::Entry128, io_uring::cqueue::Entry32> =
        IoUring::builder().build((queue_depth as u32) * 2 + 16)?;

    // Submit initial FETCH_REQ for every tag [0..queue_depth)
    for tag in 0..queue_depth {
        let cmd = UblksrvIoCmd {
            q_id: 0,
            tag,
            result: 0,
            addr_or_lba: 0,
        };
        let sqe = opcode::UringCmd80::new(types::Fd(char_fd), UBLK_U_IO_FETCH_REQ)
            .cmd(to_cmd80(&cmd))
            .build()
            .user_data(tag as u64);
        unsafe {
            ring.submission()
                .push(&sqe)
                .map_err(|_| anyhow!("initial FETCH_REQ push failed"))?;
        }
    }

    // Arm eventfd poll in io_uring
    let poll_sqe: squeue::Entry128 = opcode::PollAdd::new(types::Fd(evfd), libc::POLLIN as u32)
        .build()
        .user_data(EVENTFD_USER_DATA)
        .into();
    unsafe {
        ring.submission()
            .push(&poll_sqe)
            .map_err(|_| anyhow!("eventfd poll push failed"))?;
    }
    ring.submit()?;

    let _ = ready_tx.send(Ok(()));

    let (comp_tx, comp_rx) = mpsc::channel::<IoCompletion>();
    let mut aborted = false;

    loop {
        if let Err(e) = ring.submit_and_wait(1) {
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            error!("io_uring submit_and_wait error: {e}");
            break;
        }

        let mut rearm_evfd = false;
        let mut new_requests: Vec<(u16, UblksrvIoDesc)> = Vec::new();

        for cqe in ring.completion() {
            let ud = cqe.user_data();
            let res = cqe.result();
            if ud == EVENTFD_USER_DATA {
                rearm_evfd = true;
                let mut val = 0u64;
                unsafe {
                    libc::read(evfd, &mut val as *mut u64 as *mut libc::c_void, 8);
                }
                continue;
            }

            let tag = ud as u16;
            if res == UBLK_IO_RES_ABORT {
                debug!("ublk tag {tag} received UBLK_IO_RES_ABORT");
                aborted = true;
                continue;
            }
            if res != UBLK_IO_RES_OK {
                warn!("ublk tag {tag} unexpected cqe result {res}");
                continue;
            }
            let iod = iods[tag as usize];
            new_requests.push((tag, iod));
        }

        // Dispatch fetched IO requests to Tokio async pool with a Drop guard so
        // no ublk tag can ever leak even if a worker task panics.
        struct CompletionGuard {
            tag: u16,
            comp_tx: mpsc::Sender<IoCompletion>,
            evfd: RawFd,
            sent: bool,
        }
        impl CompletionGuard {
            fn send(mut self, comp: IoCompletion) {
                self.sent = true;
                let _ = self.comp_tx.send(comp);
                let one: u64 = 1;
                unsafe {
                    libc::write(self.evfd, &one as *const u64 as *const libc::c_void, 8);
                }
            }
        }
        impl Drop for CompletionGuard {
            fn drop(&mut self) {
                if !self.sent {
                    error!("ublk tag {} task aborted/panicked; returning -EIO", self.tag);
                    let _ = self.comp_tx.send(IoCompletion {
                        tag: self.tag,
                        result: -libc::EIO,
                        zone_append_lba: 0,
                    });
                    let one: u64 = 1;
                    unsafe {
                        libc::write(self.evfd, &one as *const u64 as *const libc::c_void, 8);
                    }
                }
            }
        }
        for (tag, iod) in new_requests {
            let backend = Arc::clone(&backend);
            let char_file = Arc::clone(&char_file);
            let guard = CompletionGuard {
                tag,
                comp_tx: comp_tx.clone(),
                evfd,
                sent: false,
            };
            rt.spawn(async move {
                // Hard safety ceiling: no single ublk IO may ever trap a blk_mq
                // tag indefinitely (e.g. hung network/backpressure).
                let comp = match tokio::time::timeout(
                    std::time::Duration::from_secs(270),
                    execute_io(tag, iod, backend, char_file),
                )
                .await
                {
                    Ok(c) => c,
                    Err(_) => {
                        error!(
                            "ublk tag {} (op={} sector={} nr={}) timed out after 270s; returning -ETIMEDOUT",
                            tag,
                            iod.op_flags & 0xff,
                            iod.start_sector,
                            iod.nr_sectors
                        );
                        IoCompletion {
                            tag,
                            result: -libc::ETIMEDOUT,
                            zone_append_lba: 0,
                        }
                    }
                };
                guard.send(comp);
            });
        }

        // Drain completed async IOs and submit COMMIT_AND_FETCH_REQ
        while let Ok(comp) = comp_rx.try_recv() {
            if aborted {
                continue;
            }
            let cmd = UblksrvIoCmd {
                q_id: 0,
                tag: comp.tag,
                result: comp.result,
                addr_or_lba: comp.zone_append_lba,
            };
            let sqe = opcode::UringCmd80::new(types::Fd(char_fd), UBLK_U_IO_COMMIT_AND_FETCH_REQ)
                .cmd(to_cmd80(&cmd))
                .build()
                .user_data(comp.tag as u64);
            unsafe {
                if ring.submission().push(&sqe).is_err() {
                    let _ = ring.submit();
                    let _ = ring.submission().push(&sqe);
                }
            }
        }

        if aborted || stop_flag.load(Ordering::Relaxed) {
            if aborted {
                break;
            }
        }

        if rearm_evfd {
            let poll_sqe: squeue::Entry128 =
                opcode::PollAdd::new(types::Fd(evfd), libc::POLLIN as u32)
                    .build()
                    .user_data(EVENTFD_USER_DATA)
                    .into();
            unsafe {
                if ring.submission().push(&poll_sqe).is_err() {
                    let _ = ring.submit();
                    if let Err(e) = ring.submission().push(&poll_sqe) {
                        error!("CRITICAL: failed to re-arm eventfd PollAdd: {e}");
                    }
                }
            }
        }
    }

    unsafe {
        libc::close(evfd);
        libc::munmap(mmap_ptr, mmap_sz);
    }
    Ok(())
}

async fn execute_io(
    tag: u16,
    iod: UblksrvIoDesc,
    backend: Arc<ZonedBackend>,
    char_file: Arc<File>,
) -> IoCompletion {
    let op = (iod.op_flags & 0xff) as u8;
    let flags = iod.op_flags >> 8;
    let fua = (flags & (UBLK_IO_F_FUA >> 8)) != 0;
    let ucopy_off = user_copy_offset(0, tag, 0);

    match op {
        UBLK_IO_OP_READ => {
            match backend.handle_read(iod.start_sector, iod.nr_sectors).await {
                Ok(buf) => {
                    let len = buf.len();
                    let wres = tokio::task::spawn_blocking(move || {
                        char_file.write_all_at(&buf, ucopy_off)
                    })
                    .await;
                    match wres {
                        Ok(Ok(())) => IoCompletion {
                            tag,
                            result: len as i32,
                            zone_append_lba: 0,
                        },
                        _ => IoCompletion {
                            tag,
                            result: -libc::EIO,
                            zone_append_lba: 0,
                        },
                    }
                }
                Err(errno) => IoCompletion {
                    tag,
                    result: -errno,
                    zone_append_lba: 0,
                },
            }
        }

        UBLK_IO_OP_WRITE => {
            let len = (iod.nr_sectors as usize) * (SECTOR_SIZE as usize);
            let rres = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                let mut buf = vec![0u8; len];
                char_file.read_exact_at(&mut buf, ucopy_off)?;
                Ok(buf)
            })
            .await;
            let buf = match rres {
                Ok(Ok(b)) => b,
                _ => {
                    return IoCompletion {
                        tag,
                        result: -libc::EIO,
                        zone_append_lba: 0,
                    };
                }
            };
            match backend.handle_write(iod.start_sector, &buf, fua).await {
                Ok(()) => IoCompletion {
                    tag,
                    result: len as i32,
                    zone_append_lba: 0,
                },
                Err(errno) => IoCompletion {
                    tag,
                    result: -errno,
                    zone_append_lba: 0,
                },
            }
        }

        UBLK_IO_OP_ZONE_APPEND => {
            let len = (iod.nr_sectors as usize) * (SECTOR_SIZE as usize);
            let rres = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                let mut buf = vec![0u8; len];
                char_file.read_exact_at(&mut buf, ucopy_off)?;
                Ok(buf)
            })
            .await;
            let buf = match rres {
                Ok(Ok(b)) => b,
                _ => {
                    return IoCompletion {
                        tag,
                        result: -libc::EIO,
                        zone_append_lba: 0,
                    };
                }
            };
            match backend.handle_zone_append(iod.start_sector, &buf, fua).await {
                Ok(lba) => IoCompletion {
                    tag,
                    result: len as i32,
                    zone_append_lba: lba,
                },
                Err(errno) => IoCompletion {
                    tag,
                    result: -errno,
                    zone_append_lba: 0,
                },
            }
        }

        UBLK_IO_OP_WRITE_ZEROES => {
            match backend
                .handle_write_zeroes(iod.start_sector, iod.nr_sectors, fua)
                .await
            {
                Ok(()) => IoCompletion {
                    tag,
                    result: 0,
                    zone_append_lba: 0,
                },
                Err(errno) => IoCompletion {
                    tag,
                    result: -errno,
                    zone_append_lba: 0,
                },
            }
        }

        UBLK_IO_OP_FLUSH => match backend.handle_flush().await {
            Ok(()) => IoCompletion {
                tag,
                result: 0,
                zone_append_lba: 0,
            },
            Err(errno) => IoCompletion {
                tag,
                result: -errno,
                zone_append_lba: 0,
            },
        },

        UBLK_IO_OP_REPORT_ZONES => {
            let req_zones = iod.nr_sectors; // union: nr_zones
            let recs = backend.report_zones(iod.start_sector, req_zones).await;
            let zone_sectors = backend.cfg.zone_sectors();
            let total_bytes = (req_zones as usize) * std::mem::size_of::<BlkZone>();
            let mut raw = vec![0u8; total_bytes];
            for (i, rec) in recs.iter().enumerate() {
                let bz = zone_record_to_blk_zone(rec, zone_sectors);
                let off = i * std::mem::size_of::<BlkZone>();
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &bz as *const BlkZone as *const u8,
                        raw.as_mut_ptr().add(off),
                        std::mem::size_of::<BlkZone>(),
                    );
                }
            }
            let wres = tokio::task::spawn_blocking(move || {
                char_file.write_all_at(&raw, ucopy_off)
            })
            .await;
            match wres {
                Ok(Ok(())) => IoCompletion {
                    tag,
                    result: total_bytes as i32,
                    zone_append_lba: 0,
                },
                _ => IoCompletion {
                    tag,
                    result: -libc::EIO,
                    zone_append_lba: 0,
                },
            }
        }

        UBLK_IO_OP_ZONE_OPEN => match backend.handle_zone_open(iod.start_sector).await {
            Ok(()) => IoCompletion { tag, result: 0, zone_append_lba: 0 },
            Err(e) => IoCompletion { tag, result: -e, zone_append_lba: 0 },
        },

        UBLK_IO_OP_ZONE_CLOSE => match backend.handle_zone_close(iod.start_sector).await {
            Ok(()) => IoCompletion { tag, result: 0, zone_append_lba: 0 },
            Err(e) => IoCompletion { tag, result: -e, zone_append_lba: 0 },
        },

        UBLK_IO_OP_ZONE_FINISH => match backend.handle_zone_finish(iod.start_sector).await {
            Ok(()) => IoCompletion { tag, result: 0, zone_append_lba: 0 },
            Err(e) => IoCompletion { tag, result: -e, zone_append_lba: 0 },
        },

        UBLK_IO_OP_ZONE_RESET => match backend.handle_zone_reset(iod.start_sector).await {
            Ok(()) => IoCompletion { tag, result: 0, zone_append_lba: 0 },
            Err(e) => IoCompletion { tag, result: -e, zone_append_lba: 0 },
        },

        UBLK_IO_OP_ZONE_RESET_ALL => match backend.handle_zone_reset_all().await {
            Ok(()) => IoCompletion { tag, result: 0, zone_append_lba: 0 },
            Err(e) => IoCompletion { tag, result: -e, zone_append_lba: 0 },
        },

        UBLK_IO_OP_DISCARD => IoCompletion {
            tag,
            result: -libc::EOPNOTSUPP,
            zone_append_lba: 0,
        },

        other => {
            warn!("unsupported ublk op {other}");
            IoCompletion {
                tag,
                result: -libc::EOPNOTSUPP,
                zone_append_lba: 0,
            }
        }
    }
}

fn zone_record_to_blk_zone(rec: &ZoneRecord, zone_sectors: u64) -> BlkZone {
    let start = (rec.zone_id as u64) * zone_sectors;
    BlkZone {
        start,
        len: zone_sectors,
        wp: if rec.is_conv { u64::MAX } else { rec.wp_sector },
        zone_type: if rec.is_conv {
            BLK_ZONE_TYPE_CONVENTIONAL
        } else {
            BLK_ZONE_TYPE_SEQWRITE_REQ
        },
        cond: rec.cond,
        non_seq: 0,
        reset: 0,
        resv: [0; 4],
        capacity: zone_sectors,
        reserved: [0; 24],
    }
}
