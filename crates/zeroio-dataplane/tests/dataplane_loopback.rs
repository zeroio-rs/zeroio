//! End-to-end tests driving [`QueueReactor`] over in-memory 4-ring [`LoopbackXskDevice`] pairs.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use zeroio_core::sched::MAX_BUSY_WAIT_US;
use zeroio_core::{SynCookieKey, TcpConfig, TcpState, TransportInstant, UdpFlowKey};
use zeroio_dataplane::neighbor::ETHERTYPE_ARP;
use zeroio_dataplane::{LoopbackXskDevice, QueueConfig, QueueReactor, UmemConfig, XskBindMode};

fn build_arp_request(sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let mut frame = vec![0u8; 42];
    frame[0..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&sender_mac);
    frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    let arp = &mut frame[14..42];
    arp[0..2].copy_from_slice(&1u16.to_be_bytes());
    arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
    arp[4] = 6;
    arp[5] = 4;
    arp[6..8].copy_from_slice(&1u16.to_be_bytes());
    arp[8..14].copy_from_slice(&sender_mac);
    arp[14..18].copy_from_slice(&sender_ip.octets());
    arp[18..24].copy_from_slice(&[0u8; 6]);
    arp[24..28].copy_from_slice(&target_ip.octets());
    frame
}

fn pump_pair(
    a: &mut QueueReactor<LoopbackXskDevice>,
    b: &mut QueueReactor<LoopbackXskDevice>,
    now: TransportInstant,
) {
    a.device_mut().pump_tx_to(b.device_mut());
    b.device_mut().pump_tx_to(a.device_mut());
    a.poll_once(now);
    b.poll_once(now);
}

#[test]
fn loopback_arp_tcp_handshake_transfer_and_close() {
    let umem = UmemConfig::default();
    let client_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
    let server_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
    let client_ip = Ipv4Addr::new(10, 10, 0, 1);
    let server_ip = Ipv4Addr::new(10, 10, 0, 2);

    let mut client_cfg = QueueConfig::new(
        0,
        client_mac,
        vec![IpAddr::V4(client_ip)],
        SynCookieKey::from_seed([1u8; 16]),
    );
    client_cfg.tcp = TcpConfig::default();
    let mut server_cfg = QueueConfig::new(
        0,
        server_mac,
        vec![IpAddr::V4(server_ip)],
        SynCookieKey::from_seed([2u8; 16]),
    );
    server_cfg.tcp = TcpConfig::default();

    let mut client = QueueReactor::new(
        LoopbackXskDevice::new(0, umem, XskBindMode::Copy),
        client_cfg,
    );
    let mut server = QueueReactor::new(
        LoopbackXskDevice::new(0, umem, XskBindMode::Copy),
        server_cfg,
    );

    let mut now = TransportInstant::from_micros(10_000);
    let arp_req = build_arp_request(client_mac, client_ip, server_ip);
    assert!(server.device_mut().push_rx_packet(&arp_req));
    server.poll_once(now);
    assert_eq!(server.stats().arp_requests, 1);
    assert_eq!(server.stats().arp_replies_sent, 1);

    now = now.saturating_add(Duration::from_millis(1));
    pump_pair(&mut server, &mut client, now);
    assert_eq!(
        client
            .neighbors()
            .lookup(&IpAddr::V4(server_ip), now, Duration::from_secs(60)),
        Some((server_mac, None))
    );

    server.tcp_mut().listen(8080).unwrap();
    let conn_c = client
        .tcp_mut()
        .connect(
            SocketAddr::new(IpAddr::V4(client_ip), 40000),
            SocketAddr::new(IpAddr::V4(server_ip), 8080),
            server_mac,
            now,
        )
        .unwrap();

    for _ in 0..6 {
        now = now.saturating_add(Duration::from_millis(2));
        client.poll_once(now);
        pump_pair(&mut client, &mut server, now);
    }

    let conn_s = server
        .tcp_mut()
        .accept()
        .expect("server accepted connection");
    assert_eq!(
        client.tcp().snapshot(conn_c).unwrap().state,
        TcpState::Established
    );
    assert_eq!(
        server.tcp().snapshot(conn_s).unwrap().state,
        TcpState::Established
    );

    let msg = b"hello zeroio dataplane";
    assert_eq!(client.tcp_mut().send(conn_c, msg).unwrap(), msg.len());

    let mut rx_buf = [0u8; 64];
    let mut received = Vec::new();
    for _ in 0..8 {
        now = now.saturating_add(Duration::from_millis(2));
        client.poll_once(now);
        pump_pair(&mut client, &mut server, now);
        let n = server.tcp_mut().recv(conn_s, &mut rx_buf).unwrap();
        received.extend_from_slice(&rx_buf[..n]);
        if received.len() == msg.len() {
            break;
        }
    }
    assert_eq!(received, msg);

    client.tcp_mut().close(conn_c).unwrap();
    server.tcp_mut().close(conn_s).unwrap();
    for _ in 0..8 {
        now = now.saturating_add(Duration::from_millis(5));
        client.poll_once(now);
        server.poll_once(now);
        pump_pair(&mut client, &mut server, now);
    }

    assert!(matches!(
        client.tcp().snapshot(conn_c).map(|s| s.state),
        None | Some(TcpState::FinWait2 | TcpState::TimeWait | TcpState::Closed)
    ));
}

#[test]
fn loopback_udp_send_receive_and_sleep_budget() {
    let umem = UmemConfig::default();
    let mac_a = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x02];
    let ip_a = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 2));

    let mut cfg_a = QueueConfig::new(0, mac_a, vec![ip_a], SynCookieKey::from_seed([3u8; 16]));
    cfg_a.busy_wait_budget_us = MAX_BUSY_WAIT_US;
    let cfg_b = QueueConfig::new(0, mac_b, vec![ip_b], SynCookieKey::from_seed([4u8; 16]));

    let mut a = QueueReactor::new(LoopbackXskDevice::new(0, umem, XskBindMode::Copy), cfg_a);
    let mut b = QueueReactor::new(LoopbackXskDevice::new(0, umem, XskBindMode::Copy), cfg_b);

    let now = TransportInstant::from_micros(50_000);
    a.neighbors_mut().insert_static(ip_b, mac_b, None);

    let local = SocketAddr::new(ip_a, 5000);
    let peer = SocketAddr::new(ip_b, 9000);
    assert_eq!(
        a.send_udp(local, peer, None, None, b"ping-udp", now)
            .unwrap(),
        8
    );

    assert_eq!(a.device_mut().pump_tx_to(b.device_mut()), 1);
    let mut seen = Vec::new();
    let out = b.poll_once_with(now, &mut |flow: UdpFlowKey, payload: &[u8], _| {
        seen.push((flow, payload.to_vec()));
    });
    assert_eq!(out.udp_datagrams, 1);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, b"ping-udp");
    assert_eq!(seen[0].0.local, peer);
    assert_eq!(seen[0].0.peer, local);

    // Idle sleep respects idle_cap when no deadlines are pending.
    let idle_sleep = a.next_sleep_duration(now, Duration::from_millis(5));
    assert_eq!(idle_sleep, Duration::from_millis(5));
}

#[test]
fn oversized_and_ring_full_udp_do_not_exhaust_umem() {
    use zeroio_dataplane::TxSubmitError;

    let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let local = SocketAddr::new(ip_a, 5300);
    let peer = SocketAddr::new(ip_b, 5300);
    let mac = [2, 0, 0, 0, 0, 2];
    let umem = UmemConfig {
        tx_ring_size: 1,
        ..UmemConfig::default()
    };
    let config = QueueConfig::new(
        0,
        [2, 0, 0, 0, 0, 1],
        vec![ip_a],
        SynCookieKey::from_seed([1; 16]),
    );
    let mut queue = QueueReactor::new(LoopbackXskDevice::new(0, umem, XskBindMode::Copy), config);
    let now = TransportInstant::ZERO;
    let baseline = queue.device().free_tx_frames();
    for _ in 0..baseline + 1 {
        assert_eq!(
            queue.send_udp(local, peer, Some(mac), None, &[0; 4096], now),
            Err(TxSubmitError::FrameTooLarge)
        );
    }
    assert_eq!(queue.device().free_tx_frames(), baseline);

    assert_eq!(
        queue.send_udp(local, peer, Some(mac), None, b"in flight", now),
        Ok(9)
    );
    for _ in 0..baseline + 1 {
        assert_eq!(
            queue.send_udp(local, peer, Some(mac), None, b"blocked", now),
            Err(TxSubmitError::RingFull)
        );
    }
    assert_eq!(queue.device().free_tx_frames(), baseline - 1);
    assert!(queue.device_mut().pop_tx_packet().is_some());
    assert_eq!(queue.poll_once(now).reclaimed_completions, 1);
    assert_eq!(queue.device().free_tx_frames(), baseline);
}

#[test]
fn deferred_tx_codel_measures_real_sojourn_and_drops_sustained_overload() {
    let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let mac_a = [0x02, 0x10, 0x00, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0x10, 0x00, 0x00, 0x00, 0x02];
    let local = SocketAddr::new(ip_a, 6000);
    let peer = SocketAddr::new(ip_b, 7000);

    let umem = UmemConfig {
        frame_count: 512,
        fill_ring_size: 128,
        comp_ring_size: 128,
        rx_ring_size: 128,
        tx_ring_size: 128,
        ..UmemConfig::default()
    };
    let mut cfg = QueueConfig::new(0, mac_a, vec![ip_a], SynCookieKey::from_seed([7u8; 16]));
    // 1 MB/s (1000 B burst) with 0 overhead so two 600B frames exhaust the burst and defer the rest.
    cfg.rate_bps = Some(1_000_000);
    cfg.link_overhead_bytes = 0;

    let mut reactor = QueueReactor::new(LoopbackXskDevice::new(0, umem, XskBindMode::Copy), cfg);

    // Enqueue 40 bursts of deferred UDP frames every 5 ms while draining 15 ms after enqueue
    // (sustained 15 ms sojourn > 5 ms CoDel target for > 100 ms interval).
    let payload = [0xABu8; 500];
    let mut now = TransportInstant::from_micros(10_000);
    for round in 0..30u64 {
        let enq_t = now;
        // Burn initial burst then enqueue 3 deferred frames at `enq_t`.
        for _ in 0..5 {
            reactor
                .send_udp(local, peer, Some(mac_b), None, &payload, enq_t)
                .unwrap();
        }
        // Advance 15 ms so deferred frames experience a real 15 ms sojourn when drained.
        now = enq_t.saturating_add(Duration::from_millis(15));
        // Drain TX ring between rounds so frames don't stall on RingFull.
        while reactor.device_mut().pop_tx_packet().is_some() {}
        reactor.poll_once(now);
        let _ = round;
    }

    assert!(
        reactor.codel().is_dropping() || reactor.codel().dropped > 0,
        "CoDel must observe real non-zero sojourn on deferred_tx (packets_in={}, dropped={})",
        reactor.codel().packets_in,
        reactor.codel().dropped,
    );
    assert!(reactor.codel().dropped > 0);
    assert!(reactor.stats().tx_drops >= reactor.codel().dropped);
}

#[test]
fn scheduler_pop_ready_unpins_next_sleep_duration_and_separates_flows() {
    let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let mac_a = [0x02, 0x20, 0x00, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0x20, 0x00, 0x00, 0x00, 0x02];

    let mut cfg = QueueConfig::new(0, mac_a, vec![ip_a], SynCookieKey::from_seed([8u8; 16]));
    cfg.rate_bps = Some(1_000_000);
    cfg.link_overhead_bytes = 0;

    let mut reactor = QueueReactor::new(
        LoopbackXskDevice::new(0, UmemConfig::default(), XskBindMode::Copy),
        cfg,
    );

    let t0 = TransportInstant::from_micros(50_000);
    let payload = [0x42u8; 500];
    let flow1_local = SocketAddr::new(ip_a, 5001);
    let flow1_peer = SocketAddr::new(ip_b, 9001);
    let flow2_local = SocketAddr::new(ip_a, 5002);
    let flow2_peer = SocketAddr::new(ip_b, 9002);

    // Exhaust the 1ms (1000B) burst so both distinct UDP flows hit Admit::Wait.
    reactor
        .send_udp(flow1_local, flow1_peer, Some(mac_b), None, &payload, t0)
        .unwrap();
    reactor
        .send_udp(flow1_local, flow1_peer, Some(mac_b), None, &payload, t0)
        .unwrap();
    reactor
        .send_udp(flow1_local, flow1_peer, Some(mac_b), None, &payload, t0)
        .unwrap();
    reactor
        .send_udp(flow2_local, flow2_peer, Some(mac_b), None, &payload, t0)
        .unwrap();

    assert!(
        reactor.scheduler().next_due().is_some(),
        "Admit::Wait must schedule a deadline in the timing wheel"
    );
    assert!(
        reactor.scheduler().len() >= 2,
        "distinct UDP sessions must receive distinct scheduler flow IDs"
    );

    // Advance well past the Wait deadlines and poll until deferred TX drains.
    let mut now = t0.saturating_add(Duration::from_millis(5));
    for _ in 0..4 {
        while reactor.device_mut().pop_tx_packet().is_some() {}
        reactor.poll_once(now);
        now = now.saturating_add(Duration::from_millis(5));
    }

    assert_eq!(
        reactor.scheduler().next_due(),
        None,
        "due scheduler entries must be drained by pop_ready"
    );
    let idle_cap = Duration::from_millis(10);
    assert_eq!(
        reactor.next_sleep_duration(now, idle_cap),
        idle_cap,
        "next_sleep_duration must not stay permanently pinned to Duration::ZERO"
    );
}

struct FaultyXskDevice {
    inner: LoopbackXskDevice,
    fail_kick_tx: bool,
    poll_wait_error: Option<i32>,
}

impl zeroio_dataplane::XskDevice for FaultyXskDevice {
    fn queue_id(&self) -> u32 {
        self.inner.queue_id()
    }
    fn bind_mode(&self) -> XskBindMode {
        self.inner.bind_mode()
    }
    fn fd(&self) -> Option<i32> {
        self.inner.fd()
    }
    fn recv_batch(&mut self, max: usize, out: &mut Vec<zeroio_dataplane::UmemFrameToken>) -> usize {
        self.inner.recv_batch(max, out)
    }
    fn frame_data(&self, token: zeroio_dataplane::UmemFrameToken) -> Option<&[u8]> {
        self.inner.frame_data(token)
    }
    fn alloc_tx_frame(&mut self) -> Option<zeroio_dataplane::UmemFrameToken> {
        self.inner.alloc_tx_frame()
    }
    fn frame_buf_mut(&mut self, addr: u64) -> Option<&mut [u8]> {
        self.inner.frame_buf_mut(addr)
    }
    fn submit_tx(
        &mut self,
        token: zeroio_dataplane::UmemFrameToken,
    ) -> Result<(), zeroio_dataplane::TxSubmitError> {
        self.inner.submit_tx(token)
    }
    fn release_tx_frame(&mut self, token: zeroio_dataplane::UmemFrameToken) {
        self.inner.release_tx_frame(token)
    }
    fn kick_tx(&mut self) -> Result<(), zeroio_dataplane::TxSubmitError> {
        if self.fail_kick_tx {
            Err(zeroio_dataplane::TxSubmitError::DeviceError(5))
        } else {
            self.inner.kick_tx()
        }
    }
    fn recycle_rx(&mut self, token: zeroio_dataplane::UmemFrameToken) {
        self.inner.recycle_rx(token)
    }
    fn reclaim_completions(&mut self, max: usize) -> usize {
        self.inner.reclaim_completions(max)
    }
    fn poll_wait(&mut self, timeout: Duration) -> std::io::Result<()> {
        if let Some(code) = self.poll_wait_error {
            Err(std::io::Error::from_raw_os_error(code))
        } else {
            self.inner.poll_wait(timeout)
        }
    }
}

#[test]
fn kick_tx_and_poll_wait_errors_count_device_errors_without_inflating_tx_kicks() {
    let ip_s = Ipv4Addr::new(10, 99, 0, 2);
    let ip_c = Ipv4Addr::new(10, 99, 0, 1);
    let mac_s = [0x02, 0x30, 0x00, 0x00, 0x00, 0x02];
    let mac_c = [0x02, 0x30, 0x00, 0x00, 0x00, 0x01];

    let mut cfg = QueueConfig::new(
        0,
        mac_s,
        vec![IpAddr::V4(ip_s)],
        SynCookieKey::from_seed([9u8; 16]),
    );
    cfg.rate_bps = Some(1_000_000);
    cfg.link_overhead_bytes = 0;

    let dev = FaultyXskDevice {
        inner: LoopbackXskDevice::new(0, UmemConfig::default(), XskBindMode::Copy),
        fail_kick_tx: true,
        poll_wait_error: None,
    };
    let mut reactor = QueueReactor::new(dev, cfg);

    // 1) ARP reply kick_tx failure: counts device_errors, NOT tx_kicks.
    let t0 = TransportInstant::from_micros(10_000);
    let arp_req = build_arp_request(mac_c, ip_c, ip_s);
    assert!(reactor.device_mut().inner.push_rx_packet(&arp_req));
    reactor.poll_once(t0);
    assert_eq!(reactor.stats().arp_replies_sent, 1);
    assert_eq!(reactor.stats().tx_kicks, 0);
    assert!(reactor.stats().device_errors >= 2); // send_arp_reply + flush_tcp_tx kick_tx

    // 2) Deferred UDP drain kick_tx failure: counts device_errors, NOT tx_kicks.
    let local = SocketAddr::new(IpAddr::V4(ip_s), 5000);
    let peer = SocketAddr::new(IpAddr::V4(ip_c), 6000);
    let payload = [0x55u8; 500];
    // Immediate send_udp fails kick_tx -> returns Err and bumps device_errors without tx_kicks.
    let before_errs = reactor.stats().device_errors;
    assert_eq!(
        reactor.send_udp(local, peer, Some(mac_c), None, &payload, t0),
        Err(zeroio_dataplane::TxSubmitError::DeviceError(5))
    );
    assert_eq!(reactor.stats().tx_kicks, 0);
    assert_eq!(reactor.stats().device_errors, before_errs + 1);

    // Burn remainder of 1ms burst and defer a frame via Admit::Wait.
    let _ = reactor.send_udp(local, peer, Some(mac_c), None, &payload, t0);
    assert_eq!(
        reactor.send_udp(local, peer, Some(mac_c), None, &payload, t0),
        Ok(payload.len())
    );
    let before_drain_errs = reactor.stats().device_errors;
    let t1 = t0.saturating_add(Duration::from_millis(5));
    reactor.poll_once(t1);
    assert_eq!(reactor.stats().tx_kicks, 0);
    assert!(reactor.stats().device_errors >= before_drain_errs + 2);

    // 3) Fatal poll_wait error (EBADF = 9) increments device_errors in run_step.
    reactor.device_mut().fail_kick_tx = false;
    // Drain any remaining deferred frame so the queue is truly idle before testing poll_wait.
    let t_drain = t1.saturating_add(Duration::from_millis(20));
    reactor.poll_once(t_drain);
    reactor.device_mut().poll_wait_error = Some(9);
    let before_poll_errs = reactor.stats().device_errors;
    let t2 = t_drain.saturating_add(Duration::from_millis(10));
    let step = reactor.run_step(t2, Duration::from_millis(5));
    assert_eq!(step.rx_frames, 0);
    assert_eq!(step.tx_frames, 0);
    assert_eq!(reactor.stats().device_errors, before_poll_errs + 1);
}

#[test]
fn queue_config_validate_rejects_zero_bounds() {
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let base = QueueConfig::new(
        0,
        [2, 0, 0, 0, 0, 1],
        vec![ip],
        SynCookieKey::from_seed([1; 16]),
    );
    assert!(base.validate().is_ok());

    let mut bad_batch = base.clone();
    bad_batch.rx_batch_size = 0;
    assert!(bad_batch.validate().is_err());
    assert!(
        QueueReactor::try_new(
            LoopbackXskDevice::new(0, UmemConfig::default(), XskBindMode::Copy),
            bad_batch,
        )
        .is_err()
    );

    let mut bad_udp = base.clone();
    bad_udp.max_udp_sessions = 0;
    assert!(bad_udp.validate().is_err());

    let mut bad_nbr = base.clone();
    bad_nbr.max_neighbors = 0;
    assert!(bad_nbr.validate().is_err());

    let mut bad_rate = base;
    bad_rate.rate_bps = Some(0);
    assert!(bad_rate.validate().is_err());
}
