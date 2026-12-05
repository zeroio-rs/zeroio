//! Root-only AF_XDP ownership checks on a dedicated, otherwise idle veth.
#![cfg(target_os = "linux")]

use zeroio_dataplane::linux::{AfXdpConfig, AfXdpDevice};
use zeroio_dataplane::{TxSubmitError, UmemConfig, XskBindMode, XskDevice};

#[test]
#[ignore = "requires CAP_NET_RAW and a dedicated veth supplied as ZEROIO_TEST_VETH"]
fn tx_ring_full_preserves_exclusive_frame_and_drop_recycles_it() {
    let interface =
        std::env::var("ZEROIO_TEST_VETH").expect("set ZEROIO_TEST_VETH to an idle veth");
    let umem = UmemConfig {
        frame_count: 64,
        fill_ring_size: 16,
        comp_ring_size: 16,
        rx_ring_size: 16,
        tx_ring_size: 16,
        headroom: 32,
        ..UmemConfig::default()
    };
    let mut config = AfXdpConfig::new(interface, 0, umem);
    config.prefer_zerocopy = false;
    let mut queue = AfXdpDevice::open(&config).unwrap();
    assert_eq!(queue.bind_mode(), XskBindMode::Copy);
    assert_eq!(queue.initial_fill_count(), 16);
    assert!(queue.rx_ring_empty());
    assert_eq!(queue.statistics().unwrap().rx_invalid_descs(), 0);
    let base_free = queue.free_frames_len();

    let pool = queue.tx_pool();
    queue.refill_tx_pool(&pool, 20);
    assert_eq!(queue.free_frames_len(), base_free - 20);
    for _ in 0..16 {
        let mut frame = pool.allocate(64).unwrap();
        frame.bytes_mut().fill(0x5a);
        assert!(frame.resize(60));
        queue.try_submit_owned(&mut frame).unwrap();
        assert!(frame.bytes().is_empty());
        assert_eq!(
            queue.try_submit_owned(&mut frame),
            Err(TxSubmitError::InvalidFrame)
        );
    }
    let mut deferred = pool.allocate(64).unwrap();
    deferred.bytes_mut().fill(0x39);
    assert_eq!(
        queue.try_submit_owned(&mut deferred),
        Err(TxSubmitError::RingFull)
    );
    assert_eq!(deferred.bytes(), &[0x39; 64]);
    drop(deferred);
    assert_eq!(pool.allocate(64).unwrap().bytes(), &[0x39; 64]);
    let mut direct = queue.alloc_tx_frame().unwrap();
    direct.len = 64;
    assert_eq!(queue.submit_tx(direct), Err(TxSubmitError::RingFull));
    queue.release_tx_frame(direct);
    assert_eq!(queue.free_frames_len(), base_free - 20);

    drop(pool);
    queue.replenish_fill(0);
    assert_eq!(queue.free_frames_len(), base_free - 16);
}
