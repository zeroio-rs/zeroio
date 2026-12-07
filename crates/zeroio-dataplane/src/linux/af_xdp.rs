//! Linux `AF_XDP` 4-ring (`Fill`, `RX`, `TX`, `Completion`) UMEM socket driver
//! implementing [`XskDevice`] with explicit zero-copy -> copy bind fallback.

use crate::XskBindMode;
use crate::device::{TxSubmitError, XskDevice};
use crate::linux::DataplaneError;
use crate::umem::{UmemConfig, UmemFrameToken};
use std::cell::RefCell;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::mem::{self, MaybeUninit};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{self, NonNull};
use std::rc::Rc;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Configuration for opening an [`AfXdpDevice`] bound to a specific interface and NIC queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AfXdpConfig {
    pub interface: String,
    pub queue_id: u32,
    pub umem: UmemConfig,
    pub prefer_zerocopy: bool,
    pub allow_copy_fallback: bool,
    pub need_wakeup: bool,
}

impl AfXdpConfig {
    /// Construct a default configuration for `interface` and `queue_id`.
    pub fn new(interface: impl Into<String>, queue_id: u32, umem: UmemConfig) -> Self {
        Self {
            interface: interface.into(),
            queue_id,
            umem,
            prefer_zerocopy: true,
            allow_copy_fallback: true,
            need_wakeup: true,
        }
    }
}

struct MmapRegion {
    ptr: NonNull<libc::c_void>,
    len: usize,
}

impl MmapRegion {
    fn map_anonymous_umem(len: usize) -> io::Result<Self> {
        // SAFETY: `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` with `ptr::null_mut()` and `fd = -1`
        // allocates a fresh page-aligned region of `len` bytes managed solely by `MmapRegion`.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw)
            .ok_or_else(|| io::Error::other("anonymous mmap returned null pointer"))?;
        Ok(Self { ptr, len })
    }

    fn map_shared_fd(fd: RawFd, len: usize, offset: libc::off_t) -> io::Result<Self> {
        // SAFETY: `fd` is a live `AF_XDP` socket descriptor whose kernel ring offsets were
        // retrieved from `getsockopt(SOL_XDP, XDP_MMAP_OFFSETS)`; `len` covers descriptor arrays.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                offset,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw)
            .ok_or_else(|| io::Error::other("socket mmap returned null pointer"))?;
        Ok(Self { ptr, len })
    }

    fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr().cast::<u8>()
    }
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `libc::mmap` call.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr(), self.len);
        }
    }
}

// SAFETY: Ownership of `MmapRegion` permits moving the queue-private UMEM and ring maps across threads
// before pinning onto the destination CPU core.
unsafe impl Send for MmapRegion {}

struct XdpRing {
    _mmap: MmapRegion,
    producer: *mut u32,
    consumer: *mut u32,
    flags: *mut u32,
    desc: *mut u8,
    size: u32,
    mask: u32,
    cached_prod: u32,
    cached_cons: u32,
}

// SAFETY: `XdpRing` raw pointers index exclusively into its owned `MmapRegion`.
unsafe impl Send for XdpRing {}

impl XdpRing {
    fn new(
        fd: RawFd,
        ring_entries: u32,
        entry_size: usize,
        pgoff: libc::off_t,
        offsets: &libc::xdp_ring_offset,
    ) -> io::Result<Self> {
        let map_len = offsets.desc as usize + (ring_entries as usize) * entry_size;
        let mmap = MmapRegion::map_shared_fd(fd, map_len, pgoff)?;
        let base = mmap.as_ptr();
        // SAFETY: Kernel guarantees `offsets.{producer,consumer,flags,desc}` lie within `map_len`.
        let (producer, consumer, flags, desc) = unsafe {
            (
                base.add(offsets.producer as usize).cast::<u32>(),
                base.add(offsets.consumer as usize).cast::<u32>(),
                base.add(offsets.flags as usize).cast::<u32>(),
                base.add(offsets.desc as usize),
            )
        };
        // SAFETY: Kernel initializes producer/consumer counters inside the mapped ring header.
        let (prod, cons) = unsafe {
            (
                AtomicU32::from_ptr(producer).load(Ordering::Acquire),
                AtomicU32::from_ptr(consumer).load(Ordering::Acquire),
            )
        };
        Ok(Self {
            _mmap: mmap,
            producer,
            consumer,
            flags,
            desc,
            size: ring_entries,
            mask: ring_entries - 1,
            cached_prod: prod,
            cached_cons: cons,
        })
    }

    fn needs_wakeup(&self) -> bool {
        // SAFETY: `self.flags` points inside `self._mmap` and is `u32`-aligned in XDP ABI.
        let f = unsafe { AtomicU32::from_ptr(self.flags).load(Ordering::Relaxed) };
        (f & libc::XDP_RING_NEED_WAKEUP) != 0
    }

    fn producer_free(&mut self, nb: u32) -> u32 {
        let free = self.size - self.cached_prod.wrapping_sub(self.cached_cons);
        if free >= nb {
            return free;
        }
        // SAFETY: `self.consumer` is kernel-owned shared atomic index inside `_mmap`.
        self.cached_cons = unsafe { AtomicU32::from_ptr(self.consumer).load(Ordering::Acquire) };
        self.size - self.cached_prod.wrapping_sub(self.cached_cons)
    }

    fn consumer_avail(&mut self, nb: u32) -> u32 {
        let avail = self.cached_prod.wrapping_sub(self.cached_cons);
        if avail >= nb {
            return avail;
        }
        // SAFETY: `self.producer` is kernel-owned shared atomic index inside `_mmap`.
        self.cached_prod = unsafe { AtomicU32::from_ptr(self.producer).load(Ordering::Acquire) };
        self.cached_prod.wrapping_sub(self.cached_cons)
    }

    fn publish_producer(&self, new_prod: u32) {
        // SAFETY: `self.producer` is shared between userspace writer and kernel reader;
        // `Release` orders descriptor writes before kernel observation.
        unsafe {
            AtomicU32::from_ptr(self.producer).store(new_prod, Ordering::Release);
        }
    }

    fn publish_consumer(&self, new_cons: u32) {
        // SAFETY: `self.consumer` is shared between kernel writer and userspace reader;
        // `Release` frees consumed descriptor slots for kernel reuse.
        unsafe {
            AtomicU32::from_ptr(self.consumer).store(new_cons, Ordering::Release);
        }
    }

    fn write_u64(&mut self, idx: u32, val: u64) {
        let slot = (idx & self.mask) as usize;
        // SAFETY: `slot < self.size`, and Fill/Completion rings store `u64` UMEM addresses.
        unsafe {
            self.desc.cast::<u64>().add(slot).write(val);
        }
    }

    fn read_u64(&self, idx: u32) -> u64 {
        let slot = (idx & self.mask) as usize;
        // SAFETY: `slot < self.size`, and kernel populated the `u64` slot prior to `Acquire` read.
        unsafe { self.desc.cast::<u64>().add(slot).read() }
    }

    fn write_desc(&mut self, idx: u32, desc: libc::xdp_desc) {
        let slot = (idx & self.mask) as usize;
        // SAFETY: `slot < self.size`, and TX/RX rings store `libc::xdp_desc` structs.
        unsafe {
            self.desc.cast::<libc::xdp_desc>().add(slot).write(desc);
        }
    }

    fn read_desc(&self, idx: u32) -> libc::xdp_desc {
        let slot = (idx & self.mask) as usize;
        // SAFETY: `slot < self.size`, and kernel populated `xdp_desc` prior to `Acquire` read.
        unsafe { self.desc.cast::<libc::xdp_desc>().add(slot).read() }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameOwner {
    Free,
    Fill,
    Rx { addr: u64, len: u32 },
    Tx,
    Pool,
    InFlight,
}

struct SharedUmem {
    region: MmapRegion,
    config: UmemConfig,
    // Only destruction of a pool and the next refill touch this handoff. The
    // normal packet loop and frame drops use the thread-local pool directly.
    abandoned: AtomicBool,
    released: Mutex<Vec<u64>>,
}

// SAFETY: the mapping is exposed only through a queue's checked owner table or
// through exclusive frame loans from one thread-local pool. No shared owner
// may read or write a frame while it is assigned to the kernel or another loan.
unsafe impl Sync for SharedUmem {}

struct TxPoolInner {
    umem: Arc<SharedUmem>,
    available: RefCell<Vec<u64>>,
}

impl Drop for TxPoolInner {
    fn drop(&mut self) {
        let available = self.available.get_mut();
        if !available.is_empty() {
            self.umem
                .released
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .append(available);
            self.umem.abandoned.store(true, Ordering::Release);
        }
    }
}

/// Thread-local TX frame pool for producers that write packets into UMEM before
/// the queue is ready to submit them. Clones share the same reserved slots.
#[derive(Clone)]
pub struct AfXdpTxPool(Rc<TxPoolInner>);

impl AfXdpTxPool {
    /// Borrow an exclusive slot of `len` bytes. Returns `None` if the pool is
    /// empty or the requested wire length exceeds the UMEM frame capacity.
    pub fn allocate(&self, len: usize) -> Option<AfXdpTxFrame> {
        if len > self.0.umem.config.max_payload_bytes() {
            return None;
        }
        let addr = self.0.available.borrow_mut().pop()?;
        Some(AfXdpTxFrame {
            pool: self.clone(),
            addr: Some(addr),
            len,
        })
    }
}

/// Exclusive ownership of a not-yet-submitted UMEM frame. Dropping it returns
/// the frame to its pool; submitting it transfers ownership to the TX ring.
pub struct AfXdpTxFrame {
    pool: AfXdpTxPool,
    addr: Option<u64>,
    len: usize,
}

impl AfXdpTxFrame {
    /// Borrow the current wire bytes. A submitted frame exposes no bytes.
    pub fn bytes(&self) -> &[u8] {
        let Some(base) = self.addr else { return &[] };
        let umem = &self.pool.0.umem;
        let start = base as usize + umem.config.headroom as usize;
        // SAFETY: `addr` is present only while this frame owns the slot, and
        // `len` never exceeds the space remaining in that slot.
        unsafe { slice::from_raw_parts(umem.region.as_ptr().add(start), self.len) }
    }

    /// Borrow the current wire bytes for in-place serialization or rewriting.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let Some(base) = self.addr else {
            return &mut [];
        };
        let umem = &self.pool.0.umem;
        let start = base as usize + umem.config.headroom as usize;
        // SAFETY: the frame owns this slot and `&mut self` prevents concurrent
        // borrows. The requested length fits inside the slot.
        unsafe { slice::from_raw_parts_mut(umem.region.as_ptr().add(start), self.len) }
    }

    /// Change the wire length within the same slot without copying bytes.
    pub fn resize(&mut self, len: usize) -> bool {
        if self.addr.is_none() || len > self.pool.0.umem.config.max_payload_bytes() {
            return false;
        }
        self.len = len;
        true
    }
}

impl Drop for AfXdpTxFrame {
    fn drop(&mut self) {
        if let Some(addr) = self.addr.take() {
            self.pool.0.available.borrow_mut().push(addr);
        }
    }
}

/// AF_XDP socket statistics reported by Linux `XDP_STATISTICS`.
#[derive(Clone, Copy)]
pub struct AfXdpStatistics(libc::xdp_statistics);

impl AfXdpStatistics {
    /// Receive packets dropped by the socket.
    pub fn rx_dropped(self) -> u64 {
        self.0.rx_dropped
    }
    /// Receive descriptors rejected by the socket.
    pub fn rx_invalid_descs(self) -> u64 {
        self.0.rx_invalid_descs
    }
    /// Transmit descriptors rejected by the socket.
    pub fn tx_invalid_descs(self) -> u64 {
        self.0.tx_invalid_descs
    }
    /// Receive attempts that found the RX ring full.
    pub fn rx_ring_full(self) -> u64 {
        self.0.rx_ring_full
    }
    /// Receive attempts that found no Fill descriptor.
    pub fn rx_fill_ring_empty_descs(self) -> u64 {
        self.0.rx_fill_ring_empty_descs
    }
    /// Transmit attempts that found no TX descriptor ready.
    pub fn tx_ring_empty_descs(self) -> u64 {
        self.0.tx_ring_empty_descs
    }
}

/// Linux `AF_XDP` queue-bound socket owning UMEM and the Fill, RX, TX, and Completion rings.
pub struct AfXdpDevice {
    fd: OwnedFd,
    queue_id: u32,
    bind_mode: XskBindMode,
    need_wakeup: bool,
    umem_cfg: UmemConfig,
    umem: Arc<SharedUmem>,
    owners: Box<[FrameOwner]>,
    free_frames: Vec<u64>,
    initial_fill_count: usize,
    tx_outstanding: usize,
    fill_ring: XdpRing,
    rx_ring: XdpRing,
    tx_ring: XdpRing,
    comp_ring: XdpRing,
}

impl AsFd for AfXdpDevice {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl fmt::Debug for AfXdpDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AfXdpDevice")
            .field("queue_id", &self.queue_id)
            .field("bind_mode", &self.bind_mode)
            .finish_non_exhaustive()
    }
}

impl AfXdpDevice {
    /// Open and bind a Linux `AF_XDP` socket with explicit `XDP_ZEROCOPY -> XDP_COPY` fallback.
    pub fn open(config: &AfXdpConfig) -> Result<Self, DataplaneError> {
        config
            .umem
            .validate()
            .map_err(DataplaneError::InvalidConfig)?;
        let ifindex = interface_index(&config.interface)?;

        // SAFETY: Creating an `AF_XDP` raw datagram socket via kernel syscall.
        let raw_fd = unsafe { libc::socket(libc::AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: `raw_fd` was just returned as a valid owned file descriptor from `libc::socket`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let sock_fd = fd.as_raw_fd();

        let umem_len = config.umem.total_bytes();
        let umem_region = MmapRegion::map_anonymous_umem(umem_len)?;

        let reg = libc::xdp_umem_reg {
            addr: umem_region.as_ptr() as u64,
            len: umem_len as u64,
            chunk_size: config.umem.frame_size,
            headroom: config.umem.headroom,
            flags: 0,
            tx_metadata_len: 0,
        };
        set_sockopt(sock_fd, libc::XDP_UMEM_REG, &reg)?;
        set_sockopt(
            sock_fd,
            libc::XDP_UMEM_FILL_RING,
            &config.umem.fill_ring_size,
        )?;
        set_sockopt(
            sock_fd,
            libc::XDP_UMEM_COMPLETION_RING,
            &config.umem.comp_ring_size,
        )?;
        set_sockopt(sock_fd, libc::XDP_RX_RING, &config.umem.rx_ring_size)?;
        set_sockopt(sock_fd, libc::XDP_TX_RING, &config.umem.tx_ring_size)?;

        let offsets = get_mmap_offsets(sock_fd)?;
        let mut fill_ring = XdpRing::new(
            sock_fd,
            config.umem.fill_ring_size,
            mem::size_of::<u64>(),
            libc::XDP_UMEM_PGOFF_FILL_RING as libc::off_t,
            &offsets.fr,
        )?;
        let rx_ring = XdpRing::new(
            sock_fd,
            config.umem.rx_ring_size,
            mem::size_of::<libc::xdp_desc>(),
            libc::XDP_PGOFF_RX_RING,
            &offsets.rx,
        )?;
        let tx_ring = XdpRing::new(
            sock_fd,
            config.umem.tx_ring_size,
            mem::size_of::<libc::xdp_desc>(),
            libc::XDP_PGOFF_TX_RING,
            &offsets.tx,
        )?;
        let comp_ring = XdpRing::new(
            sock_fd,
            config.umem.comp_ring_size,
            mem::size_of::<u64>(),
            libc::XDP_UMEM_PGOFF_COMPLETION_RING as libc::off_t,
            &offsets.cr,
        )?;

        let bind_mode = bind_xsk(
            sock_fd,
            ifindex,
            config.queue_id,
            config.prefer_zerocopy,
            config.allow_copy_fallback,
            config.need_wakeup,
        )?;

        let mut free_frames = Vec::with_capacity(config.umem.frame_count as usize);
        let fill_target = (config.umem.frame_count / 2).min(config.umem.fill_ring_size);
        let fsize = u64::from(config.umem.frame_size);
        let mut owners =
            vec![FrameOwner::Free; config.umem.frame_count as usize].into_boxed_slice();

        let avail = fill_ring.producer_free(fill_target).min(fill_target);
        for i in 0..avail {
            owners[i as usize] = FrameOwner::Fill;
            fill_ring.write_u64(fill_ring.cached_prod.wrapping_add(i), u64::from(i) * fsize);
        }
        fill_ring.cached_prod = fill_ring.cached_prod.wrapping_add(avail);
        fill_ring.publish_producer(fill_ring.cached_prod);

        for i in (avail..config.umem.frame_count).rev() {
            free_frames.push(u64::from(i) * fsize);
        }

        let device = Self {
            fd,
            queue_id: config.queue_id,
            bind_mode,
            need_wakeup: config.need_wakeup,
            umem_cfg: config.umem,
            umem: Arc::new(SharedUmem {
                region: umem_region,
                config: config.umem,
                released: Mutex::new(Vec::new()),
                abandoned: AtomicBool::new(false),
            }),
            owners,
            free_frames,
            initial_fill_count: avail as usize,
            tx_outstanding: 0,
            fill_ring,
            rx_ring,
            tx_ring,
            comp_ring,
        };
        device.wake_rx()?;
        Ok(device)
    }

    fn frame_index(&self, addr: u64) -> usize {
        (addr / u64::from(self.umem_cfg.frame_size)) as usize
    }

    fn owned_by(&self, addr: u64, owner: FrameOwner) -> Option<usize> {
        if addr >= self.umem.region.len as u64 {
            return None;
        }
        let slot = self.frame_index(addr);
        (self.owners[slot] == owner).then_some(slot)
    }

    fn base_addr(&self, slot: usize) -> u64 {
        slot as u64 * u64::from(self.umem_cfg.frame_size)
    }

    fn take_free(&mut self, owner: FrameOwner) -> Option<u64> {
        let addr = self.free_frames.pop()?;
        let slot = self.frame_index(addr);
        self.owners[slot] = owner;
        Some(addr)
    }

    fn release_slot(&mut self, slot: usize) {
        self.owners[slot] = FrameOwner::Free;
        self.free_frames.push(self.base_addr(slot));
    }

    fn reclaim_abandoned_pool(&mut self) {
        if self.umem.abandoned.load(Ordering::Acquire) {
            self.umem.abandoned.store(false, Ordering::Relaxed);
            let mut returned = self.umem.released.lock().unwrap_or_else(|e| e.into_inner());
            for addr in returned.drain(..) {
                let slot = self.frame_index(addr);
                self.owners[slot] = FrameOwner::Free;
                self.free_frames.push(addr);
            }
        }
    }

    /// Number of frames immediately available outside of the Fill ring and TX pools.
    pub fn free_frames_len(&self) -> usize {
        self.free_frames.len()
    }

    /// Check whether the RX ring has any unread descriptors. An empty batch
    /// alone is not sufficient if its descriptors were rejected.
    pub fn rx_ring_empty(&mut self) -> bool {
        self.rx_ring.consumer_avail(1) == 0
    }

    /// Number of descriptors used to prime the Fill ring during initial bind.
    pub fn initial_fill_count(&self) -> usize {
        self.initial_fill_count
    }

    /// Read statistics reported by the bound XSK socket.
    pub fn statistics(&self) -> io::Result<AfXdpStatistics> {
        get_sockopt(self.fd.as_raw_fd(), libc::XDP_STATISTICS).map(AfXdpStatistics)
    }

    /// Create an empty producer pool associated with this queue's UMEM.
    pub fn tx_pool(&self) -> AfXdpTxPool {
        AfXdpTxPool(Rc::new(TxPoolInner {
            umem: Arc::clone(&self.umem),
            available: RefCell::new(Vec::with_capacity(self.umem_cfg.frame_count as usize)),
        }))
    }

    /// Adjust the number of available (not loaned) slots in this producer pool.
    /// An unrelated queue's pool is not modified.
    pub fn refill_tx_pool(&mut self, pool: &AfXdpTxPool, target: usize) {
        if !Arc::ptr_eq(&self.umem, &pool.0.umem) {
            return;
        }
        self.reclaim_abandoned_pool();
        let mut available = pool.0.available.borrow_mut();
        while available.len() > target {
            if let Some(addr) = available.pop() {
                self.release_slot(self.frame_index(addr));
            }
        }
        while available.len() < target {
            let Some(addr) = self.take_free(FrameOwner::Pool) else {
                break;
            };
            available.push(addr);
        }
    }

    /// Submit a producer frame. An error leaves the frame available for retry.
    pub fn try_submit_owned(&mut self, frame: &mut AfXdpTxFrame) -> Result<(), TxSubmitError> {
        if !Arc::ptr_eq(&self.umem, &frame.pool.0.umem) {
            return Err(TxSubmitError::InvalidFrame);
        }
        let addr = frame.addr.ok_or(TxSubmitError::InvalidFrame)?;
        let slot = self.frame_index(addr);
        self.submit_slot(slot, frame.len as u32)?;
        frame.addr = None;
        Ok(())
    }

    fn submit_slot(&mut self, slot: usize, len: u32) -> Result<(), TxSubmitError> {
        if len as usize > self.umem_cfg.max_payload_bytes() {
            return Err(TxSubmitError::FrameTooLarge);
        }
        if self.tx_ring.producer_free(1) == 0 {
            return Err(TxSubmitError::RingFull);
        }
        let addr = self.base_addr(slot) + u64::from(self.umem_cfg.headroom);
        let prod = self.tx_ring.cached_prod;
        self.tx_ring.write_desc(
            prod,
            libc::xdp_desc {
                addr,
                len,
                options: 0,
            },
        );
        self.owners[slot] = FrameOwner::InFlight;
        self.tx_outstanding += 1;
        self.tx_ring.cached_prod = prod.wrapping_add(1);
        self.tx_ring.publish_producer(self.tx_ring.cached_prod);
        Ok(())
    }

    /// Return received slots to the Fill ring with one producer-index update.
    /// Call [`Self::wake_rx`] after refilling in a polling worker.
    pub fn recycle_rx_batch(&mut self, tokens: &[UmemFrameToken]) -> usize {
        let max = u32::try_from(tokens.len()).unwrap_or(u32::MAX);
        let limit = self.fill_ring.producer_free(max);
        let prod = self.fill_ring.cached_prod;
        let mut supplied = 0;
        for token in tokens {
            let owner = FrameOwner::Rx {
                addr: token.addr,
                len: token.len,
            };
            if token.queue != self.queue_id {
                continue;
            }
            let Some(slot) = self.owned_by(token.addr, owner) else {
                continue;
            };
            if supplied < limit {
                self.owners[slot] = FrameOwner::Fill;
                self.fill_ring
                    .write_u64(prod.wrapping_add(supplied), self.base_addr(slot));
                supplied += 1;
            } else {
                self.release_slot(slot);
            }
        }
        if supplied != 0 {
            self.fill_ring.cached_prod = prod.wrapping_add(supplied);
            self.fill_ring.publish_producer(self.fill_ring.cached_prod);
        }
        supplied as usize
    }

    /// Replenish the Fill ring from spare local slots after RX starvation.
    /// Call [`Self::wake_rx`] after refilling in a polling worker.
    pub fn replenish_fill(&mut self, max: usize) -> usize {
        self.reclaim_abandoned_pool();
        let limit = max.min(self.free_frames.len());
        let max = u32::try_from(limit).unwrap_or(u32::MAX);
        let supplied = self.fill_ring.producer_free(max).min(max);
        let prod = self.fill_ring.cached_prod;
        for offset in 0..supplied {
            if let Some(addr) = self.take_free(FrameOwner::Fill) {
                self.fill_ring.write_u64(prod.wrapping_add(offset), addr);
            }
        }
        if supplied != 0 {
            self.fill_ring.cached_prod = prod.wrapping_add(supplied);
            self.fill_ring.publish_producer(self.fill_ring.cached_prod);
        }
        supplied as usize
    }

    /// Wake a driver whose RX path went idle while waiting for Fill descriptors.
    pub fn wake_rx(&self) -> io::Result<()> {
        if self.fill_ring.needs_wakeup() {
            self.poll_rx(0)?;
        }
        Ok(())
    }

    fn poll_rx(&self, timeout_ms: i32) -> io::Result<()> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a writable pollfd for the socket owned by self.
        if unsafe { libc::poll(&mut pfd, 1, timeout_ms) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        } else if (pfd.revents & libc::POLLNVAL) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        Ok(())
    }
}

impl XskDevice for AfXdpDevice {
    fn queue_id(&self) -> u32 {
        self.queue_id
    }

    fn bind_mode(&self) -> XskBindMode {
        self.bind_mode
    }

    fn fd(&self) -> Option<i32> {
        Some(self.fd.as_raw_fd())
    }

    fn recv_batch(&mut self, max: usize, out: &mut Vec<UmemFrameToken>) -> usize {
        let req = u32::try_from(max).unwrap_or(u32::MAX);
        let avail = self.rx_ring.consumer_avail(req).min(req);
        if avail == 0 {
            return 0;
        }
        let cons = self.rx_ring.cached_cons;
        let before = out.len();
        for i in 0..avail {
            let desc = self.rx_ring.read_desc(cons.wrapping_add(i));
            if let Some(slot) = self.owned_by(desc.addr, FrameOwner::Fill) {
                let offset = desc.addr - self.base_addr(slot);
                if desc.options == 0
                    && offset + u64::from(desc.len) <= u64::from(self.umem_cfg.frame_size)
                {
                    self.owners[slot] = FrameOwner::Rx {
                        addr: desc.addr,
                        len: desc.len,
                    };
                    out.push(UmemFrameToken {
                        queue: self.queue_id,
                        addr: desc.addr,
                        len: desc.len,
                    });
                } else {
                    self.release_slot(slot);
                }
            }
        }
        self.rx_ring.cached_cons = cons.wrapping_add(avail);
        self.rx_ring.publish_consumer(self.rx_ring.cached_cons);
        out.len() - before
    }

    fn frame_data(&self, token: UmemFrameToken) -> Option<&[u8]> {
        if token.queue != self.queue_id {
            return None;
        }
        self.owned_by(
            token.addr,
            FrameOwner::Rx {
                addr: token.addr,
                len: token.len,
            },
        )?;
        // SAFETY: the exact checked descriptor is in userspace RX ownership, and
        // `&self` rules out recycling while the borrowed slice is live.
        Some(unsafe {
            slice::from_raw_parts(
                self.umem.region.as_ptr().add(token.addr as usize),
                token.len as usize,
            )
        })
    }

    fn alloc_tx_frame(&mut self) -> Option<UmemFrameToken> {
        if self.free_frames.is_empty() {
            self.reclaim_abandoned_pool();
        }
        let addr = self.take_free(FrameOwner::Tx)?;
        Some(UmemFrameToken {
            queue: self.queue_id,
            addr,
            len: 0,
        })
    }

    fn frame_buf_mut(&mut self, addr: u64) -> Option<&mut [u8]> {
        let slot = self.owned_by(addr, FrameOwner::Tx)?;
        let start = self.base_addr(slot) as usize + self.umem_cfg.headroom as usize;
        let cap = self.umem_cfg.max_payload_bytes();
        // SAFETY: the slot is reserved for this direct TX path, not in the pool
        // or held by the kernel. The exclusive queue borrow covers the slice.
        Some(unsafe { slice::from_raw_parts_mut(self.umem.region.as_ptr().add(start), cap) })
    }

    fn submit_tx(&mut self, token: UmemFrameToken) -> Result<(), TxSubmitError> {
        if token.queue != self.queue_id {
            return Err(TxSubmitError::InvalidFrame);
        }
        let slot = self
            .owned_by(token.addr, FrameOwner::Tx)
            .ok_or(TxSubmitError::InvalidFrame)?;
        self.submit_slot(slot, token.len)
    }

    fn release_tx_frame(&mut self, token: UmemFrameToken) {
        if token.queue == self.queue_id
            && let Some(slot) = self.owned_by(token.addr, FrameOwner::Tx)
        {
            self.release_slot(slot);
        }
    }

    fn kick_tx(&mut self) -> Result<(), TxSubmitError> {
        // Copy drivers can leave queued frames unserviced despite a cleared
        // wakeup flag. Retry when any previously submitted TX remains in flight.
        if self.tx_outstanding != 0
            && (self.bind_mode == XskBindMode::Copy
                || !self.need_wakeup
                || self.tx_ring.needs_wakeup())
        {
            // SAFETY: an empty nonblocking sendto wakes processing of the XSK TX ring.
            let rc = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    ptr::null(),
                    0,
                    libc::MSG_DONTWAIT,
                    ptr::null(),
                    0,
                )
            };
            if rc < 0 {
                match io::Error::last_os_error().raw_os_error() {
                    Some(libc::ENOBUFS | libc::EAGAIN | libc::EBUSY | libc::EINTR) => {}
                    Some(code) => return Err(TxSubmitError::DeviceError(code)),
                    None => return Err(TxSubmitError::DeviceError(libc::EIO)),
                }
            }
        }
        Ok(())
    }

    fn recycle_rx(&mut self, token: UmemFrameToken) {
        self.recycle_rx_batch(&[token]);
    }

    fn recycle_rx_frames(&mut self, tokens: &[UmemFrameToken]) -> io::Result<()> {
        self.recycle_rx_batch(tokens);
        self.replenish_fill(tokens.len());
        self.wake_rx()
    }

    fn reclaim_completions(&mut self, max: usize) -> usize {
        let req = u32::try_from(max).unwrap_or(u32::MAX);
        let avail = self.comp_ring.consumer_avail(req).min(req);
        if avail == 0 {
            return 0;
        }
        let cons = self.comp_ring.cached_cons;
        let mut completed = 0;
        for i in 0..avail {
            let addr = self.comp_ring.read_u64(cons.wrapping_add(i));
            if let Some(slot) = self.owned_by(addr, FrameOwner::InFlight) {
                self.release_slot(slot);
                completed += 1;
            }
        }
        self.tx_outstanding -= completed;
        self.comp_ring.cached_cons = cons.wrapping_add(avail);
        self.comp_ring.publish_consumer(self.comp_ring.cached_cons);
        completed
    }

    fn poll_wait(&mut self, timeout: Duration) -> io::Result<()> {
        let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        self.poll_rx(timeout_ms)
    }
}

fn interface_index(name: &str) -> Result<u32, DataplaneError> {
    let c_name =
        CString::new(name).map_err(|_| DataplaneError::InvalidConfig("interior NUL in name"))?;
    // SAFETY: `c_name` is a valid NUL-terminated string passed to `if_nametoindex`.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(idx)
}

fn set_sockopt<T>(fd: RawFd, optname: libc::c_int, val: &T) -> io::Result<()> {
    let optlen = u32::try_from(mem::size_of::<T>()).unwrap_or(u32::MAX);
    // SAFETY: `val` points to `optlen` initialized bytes for `setsockopt(SOL_XDP, optname)`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_XDP,
            optname,
            ptr::from_ref(val).cast::<libc::c_void>(),
            optlen,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn get_mmap_offsets(fd: RawFd) -> io::Result<libc::xdp_mmap_offsets> {
    get_sockopt(fd, libc::XDP_MMAP_OFFSETS)
}

// These kernel structs contain only integers or nested integer structs, and
// short legacy responses (XDP_STATISTICS v1) leave the zero-filled tail intact.
fn get_sockopt<T: Copy>(fd: RawFd, optname: libc::c_int) -> io::Result<T> {
    let mut value = MaybeUninit::<T>::zeroed();
    let mut len = mem::size_of::<T>() as libc::socklen_t;
    // SAFETY: `value` owns `len` writable bytes of storage for the socket option.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_XDP,
            optname,
            value.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: All call sites use Linux ABI structs containing only integers;
    // the kernel initialized the returned bytes, and any unwritten fields are zero.
    Ok(unsafe { value.assume_init() })
}

fn bind_xsk(
    fd: RawFd,
    ifindex: u32,
    queue_id: u32,
    prefer_zerocopy: bool,
    allow_copy_fallback: bool,
    need_wakeup: bool,
) -> Result<XskBindMode, DataplaneError> {
    let wakeup_flag = if need_wakeup {
        libc::XDP_USE_NEED_WAKEUP
    } else {
        0
    };
    let bind = |mode| {
        try_bind_sockaddr(
            fd,
            &libc::sockaddr_xdp {
                sxdp_family: libc::AF_XDP as u16,
                sxdp_flags: mode | wakeup_flag,
                sxdp_ifindex: ifindex,
                sxdp_queue_id: queue_id,
                sxdp_shared_umem_fd: 0,
            },
        )
    };
    if prefer_zerocopy {
        match bind(libc::XDP_ZEROCOPY) {
            Ok(()) => {}
            Err(err) if allow_copy_fallback && is_zerocopy_unsupported(&err) => {
                bind(libc::XDP_COPY)?;
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        bind(libc::XDP_COPY)?;
    }
    let options: libc::xdp_options = get_sockopt(fd, libc::XDP_OPTIONS)?;
    if options.flags & libc::XDP_OPTIONS_ZEROCOPY != 0 {
        Ok(XskBindMode::ZeroCopy)
    } else if prefer_zerocopy && !allow_copy_fallback {
        Err(DataplaneError::UnsupportedBindMode)
    } else {
        Ok(XskBindMode::Copy)
    }
}

fn try_bind_sockaddr(fd: RawFd, sa: &libc::sockaddr_xdp) -> io::Result<()> {
    let len = u32::try_from(mem::size_of::<libc::sockaddr_xdp>()).unwrap_or(u32::MAX);
    // SAFETY: `sa` is a valid initialized `sockaddr_xdp` of exact size `len`.
    let rc = unsafe { libc::bind(fd, ptr::from_ref(sa).cast::<libc::sockaddr>(), len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn is_zerocopy_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported
        || matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL))
}
