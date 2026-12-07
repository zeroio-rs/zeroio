//! Single-core non-blocking queue event loop uniting [`XskDevice`], [`TcpStack`],
//! [`UdpTable`], [`NeighborTable`], [`Scheduler`], and [`Codel`].

use crate::device::{TxSubmitError, XskDevice};
use crate::neighbor::{NeighborTable, encode_arp_reply_ipv4, parse_arp_ipv4};
use crate::runtime::ConfigError;
use crate::umem::UmemFrameToken;
use core::net::{IpAddr, SocketAddr};
use std::collections::VecDeque;
use std::time::Duration;
use zeroio_core::codel::{Codel, CodelAction, DEFAULT_INTERVAL, DEFAULT_TARGET, Stamp};
use zeroio_core::packet::{
    IP_PROTO_TCP, IP_PROTO_UDP, PacketView, UdpFrameSpec, encode_udp_frame, mark_ip_ecn_ce,
};
use zeroio_core::sched::{Admit, FlowId, MAX_BUSY_WAIT_US, Scheduler};
use zeroio_core::{
    ConnHandle, SynCookieKey, TcpConfig, TcpStack, TransportInstant, UdpFlowKey, UdpTable,
};

const DEFAULT_RX_BATCH_SIZE: usize = 64;
const TCP_FLOW_ID_BIT: u64 = 1u64 << 63;
const UDP_HASH_FLOW_ID_BIT: u64 = 1u64 << 62;
const STATELESS_TCP_FLOW_ID: FlowId = u64::MAX;
const ARP_FLOW_ID: FlowId = u64::MAX - 1;

#[inline]
fn tcp_sched_flow_id(handle: ConnHandle) -> FlowId {
    TCP_FLOW_ID_BIT | ((u64::from(handle.generation) & 0x7FFF_FFFF) << 32) | u64::from(handle.index)
}

#[inline]
fn udp_sched_flow_id(handle: Option<ConnHandle>, flow: UdpFlowKey) -> FlowId {
    if let Some(h) = handle {
        ((u64::from(h.generation) & 0x3FFF_FFFF) << 32) | u64::from(h.index)
    } else {
        UDP_HASH_FLOW_ID_BIT | (hash_udp_flow(flow) & 0x3FFF_FFFF_FFFF_FFFF)
    }
}

fn hash_udp_flow(flow: UdpFlowKey) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    };
    for addr in [flow.local, flow.peer] {
        match addr.ip() {
            IpAddr::V4(v4) => mix(&v4.octets()),
            IpAddr::V6(v6) => mix(&v6.octets()),
        }
        mix(&addr.port().to_be_bytes());
    }
    h
}

#[derive(Clone, Copy, Debug)]
struct DeferredTxFrame {
    token: UmemFrameToken,
    enqueued_at: TransportInstant,
    ecn: u8,
    flow_id: FlowId,
    ready_at: Option<TransportInstant>,
    is_udp: bool,
}

/// Per-queue configuration for a [`QueueReactor`].
#[derive(Clone, Debug)]
pub struct QueueConfig {
    pub queue_id: u32,
    pub local_mac: [u8; 6],
    pub local_ips: Vec<IpAddr>,
    pub tcp: TcpConfig,
    pub cookie_key: SynCookieKey,
    pub max_udp_sessions: usize,
    pub max_neighbors: usize,
    pub rx_batch_size: usize,
    pub rate_bps: Option<u64>,
    pub link_overhead_bytes: u64,
    pub busy_wait_budget_us: u64,
    pub neighbor_ttl: Duration,
    pub udp_idle_ttl: Duration,
}

impl QueueConfig {
    /// Construct a queue configuration with sensible dataplane defaults.
    pub fn new(
        queue_id: u32,
        local_mac: [u8; 6],
        local_ips: Vec<IpAddr>,
        cookie_key: SynCookieKey,
    ) -> Self {
        let tcp = TcpConfig {
            src_mac: local_mac,
            ..TcpConfig::default()
        };
        Self {
            queue_id,
            local_mac,
            local_ips,
            tcp,
            cookie_key,
            max_udp_sessions: 4096,
            max_neighbors: 1024,
            rx_batch_size: DEFAULT_RX_BATCH_SIZE,
            rate_bps: None,
            link_overhead_bytes: 24,
            busy_wait_budget_us: MAX_BUSY_WAIT_US,
            neighbor_ttl: Duration::from_secs(300),
            udp_idle_ttl: Duration::from_secs(60),
        }
    }

    /// Validate queue configuration before constructing a [`QueueReactor`].
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.rx_batch_size == 0 {
            return Err(ConfigError::InvalidQueue("rx_batch_size must be >= 1"));
        }
        if self.max_udp_sessions == 0 {
            return Err(ConfigError::InvalidQueue("max_udp_sessions must be >= 1"));
        }
        if self.max_neighbors == 0 {
            return Err(ConfigError::InvalidQueue("max_neighbors must be >= 1"));
        }
        if self.rate_bps == Some(0) {
            return Err(ConfigError::InvalidQueue("rate_bps must be >= 1 when set"));
        }
        Ok(())
    }
}

/// Cumulative packet and error counters recorded by a [`QueueReactor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub tx_kicks: u64,
    pub tx_drops: u64,
    pub arp_requests: u64,
    pub arp_replies_sent: u64,
    pub tcp_rx: u64,
    pub udp_rx: u64,
    pub udp_tx: u64,
    pub parse_errors: u64,
    /// XSK RX or TX wakeup operations that failed.
    pub device_errors: u64,
}

/// Per-iteration counts returned by [`QueueReactor::poll_once`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollOutcome {
    pub rx_frames: usize,
    pub tx_frames: usize,
    pub udp_datagrams: usize,
    pub arp_handled: usize,
    pub reclaimed_completions: usize,
}

/// Single-core non-blocking transport reactor bound to one [`XskDevice`] queue.
pub struct QueueReactor<D: XskDevice> {
    device: D,
    config: QueueConfig,
    tcp: TcpStack,
    udp: UdpTable,
    neighbors: NeighborTable,
    scheduler: Scheduler,
    codel: Codel,
    stats: QueueStats,
    rx_scratch: Vec<UmemFrameToken>,
    sched_ready_scratch: Vec<FlowId>,
    deferred_tx: VecDeque<DeferredTxFrame>,
    last_udp_evict: TransportInstant,
}

impl<D: XskDevice> QueueReactor<D> {
    /// Validate `config`, construct a queue reactor owning `device`, and
    /// pre-allocate all hot-path scratch storage.
    pub fn try_new(device: D, mut config: QueueConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        config.tcp.src_mac = config.local_mac;
        let rx_batch = config.rx_batch_size;
        let tcp = TcpStack::new(config.tcp.clone(), config.cookie_key);
        let udp = UdpTable::new(config.max_udp_sessions);
        let neighbors = NeighborTable::try_new(config.max_neighbors)?;
        let scheduler = Scheduler::new(config.rate_bps, config.link_overhead_bytes);
        let codel = Codel::new(DEFAULT_TARGET, DEFAULT_INTERVAL);
        Ok(Self {
            device,
            config,
            tcp,
            udp,
            neighbors,
            scheduler,
            codel,
            stats: QueueStats::default(),
            rx_scratch: Vec::with_capacity(rx_batch),
            sched_ready_scratch: Vec::with_capacity(rx_batch),
            deferred_tx: VecDeque::with_capacity(rx_batch),
            last_udp_evict: TransportInstant::ZERO,
        })
    }

    /// Create a queue reactor owning `device` and pre-allocating all hot-path scratch storage.
    ///
    /// Panics if [`QueueConfig::validate`] fails; use [`Self::try_new`] for fallible construction.
    pub fn new(device: D, config: QueueConfig) -> Self {
        Self::try_new(device, config).expect("invalid QueueConfig")
    }

    pub fn device(&self) -> &D {
        &self.device
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    pub fn tcp(&self) -> &TcpStack {
        &self.tcp
    }

    pub fn tcp_mut(&mut self) -> &mut TcpStack {
        &mut self.tcp
    }

    pub fn udp(&self) -> &UdpTable {
        &self.udp
    }

    pub fn udp_mut(&mut self) -> &mut UdpTable {
        &mut self.udp
    }

    pub fn neighbors(&self) -> &NeighborTable {
        &self.neighbors
    }

    pub fn neighbors_mut(&mut self) -> &mut NeighborTable {
        &mut self.neighbors
    }

    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    pub fn codel(&self) -> &Codel {
        &self.codel
    }

    pub fn stats(&self) -> QueueStats {
        self.stats
    }

    pub fn config(&self) -> &QueueConfig {
        &self.config
    }

    fn owns_ip(&self, ip: IpAddr) -> bool {
        self.config.local_ips.contains(&ip)
    }

    /// Encode and enqueue a UDP datagram onto the queue's TX ring.
    pub fn send_udp(
        &mut self,
        local: SocketAddr,
        peer: SocketAddr,
        peer_mac: Option<[u8; 6]>,
        vlan_id: Option<u16>,
        payload: &[u8],
        now: TransportInstant,
    ) -> Result<usize, TxSubmitError> {
        let dst_mac = match peer_mac {
            Some(mac) => mac,
            None => self
                .neighbors
                .lookup(&peer.ip(), now, self.config.neighbor_ttl)
                .map(|(mac, _)| mac)
                .ok_or(TxSubmitError::DeviceError(libc_enonet()))?,
        };
        let mut tok = self
            .device
            .alloc_tx_frame()
            .ok_or(TxSubmitError::NoFreeFrames)?;
        let spec = UdpFrameSpec {
            src_mac: self.config.local_mac,
            dst_mac,
            vlan_id,
            src_ip: local.ip(),
            dst_ip: peer.ip(),
            ip_ecn: 0,
            ttl: self.config.tcp.ttl,
            src_port: local.port(),
            dst_port: peer.port(),
            payload,
        };
        let encoded_len = {
            self.device
                .frame_buf_mut(tok.addr)
                .and_then(|buf| encode_udp_frame(buf, &spec).ok())
        };
        let Some(encoded_len) = encoded_len else {
            self.device.release_tx_frame(tok);
            return Err(TxSubmitError::FrameTooLarge);
        };
        tok.len = encoded_len as u32;
        let flow = UdpFlowKey::new(local, peer);
        let udp_handle = self.udp.get_or_insert(flow, now);
        let flow_id = udp_sched_flow_id(udp_handle, flow);
        if let Admit::Wait(delay) = self.scheduler.charge(now, flow_id, encoded_len as u64) {
            let ready_at = now.saturating_add(delay);
            self.scheduler.schedule(flow_id, 0, ready_at);
            self.deferred_tx.push_back(DeferredTxFrame {
                token: tok,
                enqueued_at: now,
                ecn: spec.ip_ecn,
                flow_id,
                ready_at: Some(ready_at),
                is_udp: true,
            });
            return Ok(payload.len());
        }
        if let Err(err) = self.device.submit_tx(tok) {
            self.device.release_tx_frame(tok);
            return Err(err);
        }
        self.stats.tx_frames += 1;
        self.stats.udp_tx += 1;
        if let Some(handle) = udp_handle {
            self.udp.record_tx(handle, payload.len() as u64, now);
        }
        if let Err(err) = self.device.kick_tx() {
            self.stats.device_errors += 1;
            return Err(err);
        }
        self.stats.tx_kicks += 1;
        Ok(payload.len())
    }

    fn drain_scheduler(&mut self, now: TransportInstant, batch_max: usize) {
        loop {
            self.sched_ready_scratch.clear();
            let popped = self
                .scheduler
                .pop_ready(now, batch_max, &mut self.sched_ready_scratch);
            if popped < batch_max {
                break;
            }
        }
    }

    /// Execute one non-blocking RX -> protocol -> TX cycle without a UDP payload callback.
    pub fn poll_once(&mut self, now: TransportInstant) -> PollOutcome {
        self.poll_once_with(now, &mut |_, _, _| {})
    }

    /// Execute one non-blocking RX -> protocol -> TX cycle, invoking `on_udp` for each valid UDP datagram.
    pub fn poll_once_with(
        &mut self,
        now: TransportInstant,
        on_udp: &mut impl FnMut(UdpFlowKey, &[u8], TransportInstant),
    ) -> PollOutcome {
        let mut outcome = PollOutcome::default();
        let batch_max = self.config.rx_batch_size;
        outcome.reclaimed_completions = self.device.reclaim_completions(batch_max);

        self.drain_scheduler(now, batch_max);
        self.drain_deferred_tx(now, &mut outcome);

        self.rx_scratch.clear();
        let received = self.device.recv_batch(batch_max, &mut self.rx_scratch);
        outcome.rx_frames = received;
        self.stats.rx_frames += received as u64;

        for idx in 0..self.rx_scratch.len() {
            let tok = self.rx_scratch[idx];
            if let Some(frame) = self.device.frame_data(tok) {
                if let Some(arp) = parse_arp_ipv4(frame) {
                    self.neighbors.learn(
                        IpAddr::V4(arp.sender_ip),
                        arp.sender_mac,
                        arp.vlan_id,
                        now,
                    );
                    outcome.arp_handled += 1;
                    if arp.is_request {
                        self.stats.arp_requests += 1;
                        if self.owns_ip(IpAddr::V4(arp.target_ip)) {
                            self.send_arp_reply(arp, now, &mut outcome);
                        }
                    }
                } else if let Some(view) = PacketView::parse(frame) {
                    self.neighbors
                        .learn(view.src_ip, view.src_mac(), view.vlan_id, now);
                    if view.proto == IP_PROTO_TCP {
                        self.stats.tcp_rx += 1;
                        self.tcp.on_rx(now, &view);
                    } else if view.proto == IP_PROTO_UDP && view.verify_checksums() {
                        let payload = view.payload();
                        let flow = UdpFlowKey::new(view.dst_addr(), view.src_addr());
                        self.stats.udp_rx += 1;
                        outcome.udp_datagrams += 1;
                        if let Some(handle) = self.udp.get_or_insert(flow, now) {
                            self.udp.record_rx(handle, payload.len() as u64, now);
                        }
                        on_udp(flow, payload, now);
                    }
                } else {
                    self.stats.parse_errors += 1;
                }
            }
        }
        if self.device.recycle_rx_frames(&self.rx_scratch).is_err() {
            self.stats.device_errors += 1;
        }

        self.tcp.on_timer(now);
        if now.duration_since(self.last_udp_evict) >= Duration::from_secs(1) {
            self.udp.expire_idle(now, self.config.udp_idle_ttl);
            self.last_udp_evict = now;
        }

        self.flush_tcp_tx(now, &mut outcome);
        outcome
    }

    fn drain_deferred_tx(&mut self, now: TransportInstant, outcome: &mut PollOutcome) {
        let mut kicked = false;
        while let Some(deferred) = self.deferred_tx.front().copied() {
            if let Some(ready_at) = deferred.ready_at {
                if now < ready_at {
                    break;
                }
                if let Admit::Wait(delay) =
                    self.scheduler
                        .charge(now, deferred.flow_id, u64::from(deferred.token.len))
                {
                    let next_ready = now.saturating_add(delay);
                    if let Some(front) = self.deferred_tx.front_mut() {
                        front.ready_at = Some(next_ready);
                    }
                    self.scheduler.schedule(deferred.flow_id, 0, next_ready);
                    break;
                }
            }
            let action = self.codel.dequeue(
                now,
                Stamp {
                    enqueued_at: deferred.enqueued_at,
                    ecn: deferred.ecn,
                },
                self.deferred_tx.len() <= 1,
            );
            if action == CodelAction::Drop {
                self.deferred_tx.pop_front();
                self.device.release_tx_frame(deferred.token);
                self.stats.tx_drops += 1;
                continue;
            }
            if action == CodelAction::MarkCe
                && let Some(buf) = self
                    .device
                    .frame_buf_mut(deferred.token.addr)
                    .and_then(|b| b.get_mut(..deferred.token.len as usize))
            {
                mark_ip_ecn_ce(buf);
            }
            match self.device.submit_tx(deferred.token) {
                Ok(()) => {}
                Err(TxSubmitError::RingFull) => {
                    if let Some(front) = self.deferred_tx.front_mut() {
                        front.ready_at = None;
                    }
                    break;
                }
                Err(_) => {
                    self.deferred_tx.pop_front();
                    self.device.release_tx_frame(deferred.token);
                    self.stats.tx_drops += 1;
                    continue;
                }
            }
            self.deferred_tx.pop_front();
            outcome.tx_frames += 1;
            self.stats.tx_frames += 1;
            if deferred.is_udp {
                self.stats.udp_tx += 1;
            }
            kicked = true;
        }
        if kicked {
            match self.device.kick_tx() {
                Ok(()) => self.stats.tx_kicks += 1,
                Err(_) => self.stats.device_errors += 1,
            }
        }
    }

    fn send_arp_reply(
        &mut self,
        arp: crate::neighbor::ArpIpv4Packet,
        now: TransportInstant,
        outcome: &mut PollOutcome,
    ) {
        let Some(mut tok) = self.device.alloc_tx_frame() else {
            self.stats.tx_drops += 1;
            return;
        };
        let encoded_len = {
            self.device.frame_buf_mut(tok.addr).and_then(|buf| {
                encode_arp_reply_ipv4(
                    buf,
                    arp.vlan_id,
                    self.config.local_mac,
                    arp.target_ip,
                    arp.sender_mac,
                    arp.sender_ip,
                )
            })
        };
        let Some(encoded_len) = encoded_len else {
            self.device.release_tx_frame(tok);
            self.stats.tx_drops += 1;
            return;
        };
        tok.len = encoded_len as u32;
        match self.device.submit_tx(tok) {
            Ok(()) => {
                self.stats.arp_replies_sent += 1;
                self.stats.tx_frames += 1;
                outcome.tx_frames += 1;
                match self.device.kick_tx() {
                    Ok(()) => self.stats.tx_kicks += 1,
                    Err(_) => self.stats.device_errors += 1,
                }
            }
            Err(TxSubmitError::RingFull) => {
                self.deferred_tx.push_back(DeferredTxFrame {
                    token: tok,
                    enqueued_at: now,
                    ecn: 0,
                    flow_id: ARP_FLOW_ID,
                    ready_at: None,
                    is_udp: false,
                });
            }
            Err(_) => {
                self.device.release_tx_frame(tok);
                self.stats.tx_drops += 1;
            }
        }
    }

    fn flush_tcp_tx(&mut self, now: TransportInstant, outcome: &mut PollOutcome) {
        let mut submitted_any = false;
        let device = &mut self.device;
        let scheduler = &mut self.scheduler;
        let stats = &mut self.stats;
        let codel = &mut self.codel;

        self.tcp.poll_tx_direct(now, |meta, encode| {
            let flow_id = match meta.conn {
                Some(handle) => tcp_sched_flow_id(handle),
                None => STATELESS_TCP_FLOW_ID,
            };
            let action = codel.dequeue(
                now,
                Stamp {
                    enqueued_at: meta.enqueued_at,
                    ecn: meta.ip_ecn,
                },
                meta.queue_empty,
            );
            if action == CodelAction::Drop {
                stats.tx_drops += 1;
                return true;
            }
            let Some(mut tok) = device.alloc_tx_frame() else {
                return false;
            };
            let encoded_len = {
                let Some(dst) = device.frame_buf_mut(tok.addr) else {
                    device.release_tx_frame(tok);
                    stats.tx_drops += 1;
                    return false;
                };
                match encode(dst) {
                    Ok(len) => {
                        if action == CodelAction::MarkCe {
                            mark_ip_ecn_ce(&mut dst[..len]);
                        }
                        len
                    }
                    Err(_) => {
                        device.release_tx_frame(tok);
                        stats.tx_drops += 1;
                        return false;
                    }
                }
            };
            if let Admit::Wait(delay) = scheduler.charge(now, flow_id, encoded_len as u64) {
                device.release_tx_frame(tok);
                scheduler.schedule(flow_id, 0, now.saturating_add(delay));
                return false;
            }
            tok.len = encoded_len as u32;
            match device.submit_tx(tok) {
                Ok(()) => {
                    submitted_any = true;
                    stats.tx_frames += 1;
                    outcome.tx_frames += 1;
                    true
                }
                Err(_) => {
                    device.release_tx_frame(tok);
                    false
                }
            }
        });

        // Keep making progress even if this iteration could not submit a new
        // frame because a copy-mode driver's TX ring is still full.
        match self.device.kick_tx() {
            Ok(()) if submitted_any => self.stats.tx_kicks += 1,
            Ok(()) => {}
            Err(_) => self.stats.device_errors += 1,
        }
    }

    /// Compute how long the worker should sleep before the next timer/pacing deadline,
    /// returning `Duration::ZERO` within the configured [`MAX_BUSY_WAIT_US`] spin window.
    pub fn next_sleep_duration(&self, now: TransportInstant, idle_cap: Duration) -> Duration {
        let mut next_due = self.tcp.next_deadline();
        if let Some(sched_due) = self.scheduler.next_due() {
            next_due = Some(next_due.map_or(sched_due, |d| d.min(sched_due)));
        }
        let Some(due) = next_due else {
            return idle_cap;
        };
        let remaining = due.duration_since(now);
        let spin_budget = Duration::from_micros(self.config.busy_wait_budget_us);
        if remaining <= spin_budget {
            Duration::ZERO
        } else {
            (remaining - spin_budget).min(idle_cap)
        }
    }

    /// Execute one reactor step and sleep up to `idle_cap` via `poll_wait` when idle.
    pub fn run_step(&mut self, now: TransportInstant, idle_cap: Duration) -> PollOutcome {
        let outcome = self.poll_once(now);
        if outcome.rx_frames == 0 && outcome.tx_frames == 0 {
            let wait = self.next_sleep_duration(now, idle_cap);
            if !wait.is_zero()
                && let Err(err) = self.device.poll_wait(wait)
                && err.kind() != std::io::ErrorKind::Interrupted
            {
                self.stats.device_errors += 1;
            }
        }
        outcome
    }
}

const fn libc_enonet() -> i32 {
    101
}
