//! Red/Green TDD tests for Task 3.4:
//! - Default `use_hw_ccmp_tx == true` on STA and SoftAP across unicast, broadcast, retry, and rekey
//! - SoftAP hardware CCMP key-slot allocation/eviction (`5..=19` with SW fallback when full)
//! - Zero per-packet `Aes128Key::new` re-expansion in software fallback paths

use esp32_cam_wifi_mac::lmac_mmio::TxCrypto;
use esp32_cam_wifi_mac::{ApConfig, ApError, ApMacCore, ApTxSink, StaMacCore, WifiPhyRate};
use esp32_cam_wpa2::crypto::aes::aes128_key_expansion_count;
use esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu;

const AP_MAC: [u8; 6] = [0xD6, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const STA_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];

static KEY_EXPANSION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn hw_ccmp_multi_vif_sta_default_true() {
    let _guard = KEY_EXPANSION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sta = StaMacCore::new(STA_MAC);
    assert!(sta.hw_ccmp_tx(), "STA use_hw_ccmp_tx must default to true");
}

#[test]
fn hw_ccmp_multi_vif_softap_default_true_and_slot_alloc_evict() {
    let _guard = KEY_EXPANSION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let cfg = ApConfig::new_wpa2(AP_MAC, b"TestSoftAP", b"correcthorsebatterystaple", 6);
    let mut ap = ApMacCore::new(cfg).expect("ApMacCore::new");
    assert!(
        ap.hw_ccmp_tx(),
        "SoftAP use_hw_ccmp_tx must default to true"
    );

    // Allocate all 15 SoftAP HW key slots (5..=19).
    let mut slots = [0u8; 15];
    for (i, slot_out) in slots.iter_mut().enumerate() {
        let mac = [0x02, 0x00, 0x00, 0x00, 0x01, i as u8];
        let slot = ap
            .alloc_hw_key_slot_for_test(mac)
            .expect("slot 5..=19 should be available");
        assert!((5..=19).contains(&slot), "slot {slot} out of 5..=19");
        *slot_out = slot;
    }

    // 16th client must return None (triggers automatic software-CCMP fallback).
    let overflow_mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0xFF];
    assert_eq!(ap.alloc_hw_key_slot_for_test(overflow_mac), None);

    // Evict slot 0's MAC and verify the slot is reclaimed for the 16th client.
    let evicted_mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let freed_slot = ap.release_hw_key_slot_for_test(evicted_mac);
    assert_eq!(freed_slot, Some(slots[0]));

    let reused = ap.alloc_hw_key_slot_for_test(overflow_mac);
    assert_eq!(reused, Some(slots[0]));
}

#[test]
fn hw_ccmp_multi_vif_softap_unicast_broadcast_retry_and_rekey() {
    let _guard = KEY_EXPANSION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    struct CaptureApSink {
        tx_calls: Vec<(TxCrypto, u8, usize)>,
        installed_keys: Vec<(u8, u8, Option<[u8; 6]>)>,
        fail_next: bool,
    }

    impl ApTxSink for CaptureApSink {
        fn send_mpdu(
            &mut self,
            mpdu: &[u8],
            _rate: WifiPhyRate,
            _wait_ack: bool,
        ) -> Result<(), ApError> {
            self.send_mpdu_with_crypto(mpdu, _rate, _wait_ack, TxCrypto::SoftwareBypass)
        }

        fn send_mpdu_with_crypto(
            &mut self,
            mpdu: &[u8],
            _rate: WifiPhyRate,
            _wait_ack: bool,
            tx_crypto: TxCrypto,
        ) -> Result<(), ApError> {
            if self.fail_next {
                self.fail_next = false;
                return Err(ApError::BufferTooSmall);
            }
            let fc1 = mpdu.get(1).copied().unwrap_or(0);
            self.tx_calls.push((tx_crypto, fc1, mpdu.len()));
            Ok(())
        }

        fn on_install_ccmp_key(
            &mut self,
            slot: u8,
            key_idx: u8,
            peer_mac: Option<[u8; 6]>,
            _key: &[u8; 16],
        ) -> Result<(), ApError> {
            self.installed_keys.push((slot, key_idx, peer_mac));
            Ok(())
        }
    }

    let cfg = ApConfig::new_wpa2(AP_MAC, b"TestSoftAP", b"correcthorsebatterystaple", 6);
    let mut ap = ApMacCore::new(cfg).expect("ApMacCore::new");
    let mut sink = CaptureApSink {
        tx_calls: Vec::new(),
        installed_keys: Vec::new(),
        fail_next: false,
    };

    // Broadcast frame before any client should use GTK HW slot 2.
    let mut bcast_eth = [0u8; 60];
    bcast_eth[0..6].fill(0xFF);
    bcast_eth[6..12].copy_from_slice(&AP_MAC);
    bcast_eth[12..14].copy_from_slice(&[0x08, 0x06]);
    let mut mpdu_buf = [0u8; 1600];
    ap.transmit_eth_into(&bcast_eth, &mut mpdu_buf, &mut sink)
        .expect("broadcast tx");

    assert_eq!(sink.tx_calls.len(), 1);
    let initial_gtk_slot = match sink.tx_calls[0].0 {
        TxCrypto::Hardware { key_slot } if key_slot == 2 || key_slot == 3 => key_slot,
        other => panic!("expected HW GTK slot 2 or 3, got {other:?}"),
    };
    assert!(
        sink.installed_keys
            .iter()
            .any(|&(slot, key_idx, peer)| slot == initial_gtk_slot
                && key_idx == ap.gtk_key_id()
                && peer == Some(AP_MAC)),
        "expected initial GTK install in installed_keys: {:?}",
        sink.installed_keys
    );

    // Retry path on unicast/broadcast should preserve HW key_slot and set Retry bit (0x08).
    sink.tx_calls.clear();
    let client_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ptk_tk = [0x42u8; 16];
    let client_slot = ap
        .install_authorized_client_for_test(client_mac, ptk_tk, &mut sink)
        .expect("install client");
    assert!((5..=19).contains(&client_slot));
    assert!(
        sink.installed_keys
            .iter()
            .any(|&(slot, key_idx, peer)| slot == client_slot
                && key_idx == 0
                && peer == Some(client_mac)),
        "expected client PTK install in installed_keys: {:?}",
        sink.installed_keys
    );

    let mut ucast_eth = [0u8; 60];
    ucast_eth[0..6].copy_from_slice(&client_mac);
    ucast_eth[6..12].copy_from_slice(&AP_MAC);
    ucast_eth[12..14].copy_from_slice(&[0x08, 0x00]);
    sink.fail_next = true;
    ap.transmit_eth_into(&ucast_eth, &mut mpdu_buf, &mut sink)
        .expect("unicast retry tx");
    assert_eq!(sink.tx_calls.len(), 1);
    assert_eq!(
        sink.tx_calls[0].0,
        TxCrypto::Hardware {
            key_slot: client_slot
        }
    );
    assert_ne!(
        sink.tx_calls[0].1 & 0x08,
        0,
        "retried unicast frame must set 802.11 Retry bit (0x08), got fc1=0x{:02x}",
        sink.tx_calls[0].1
    );

    // Exercise GTK rotation and verify new HW GTK slot/key_id is installed and used.
    let old_gtk_key_id = ap.gtk_key_id();
    let installs_before_rekey = sink.installed_keys.len();
    sink.tx_calls.clear();
    ap.rotate_gtk(1_000, &mut sink);
    assert_ne!(ap.gtk_key_id(), old_gtk_key_id);
    assert!(
        sink.installed_keys.len() > installs_before_rekey,
        "rotate_gtk must install rotated GTK into hardware key table"
    );
    let expected_new_gtk_slot = if initial_gtk_slot == 2 { 3 } else { 2 };
    assert!(
        sink.installed_keys[installs_before_rekey..]
            .iter()
            .any(|&(slot, key_idx, peer)| slot == expected_new_gtk_slot
                && key_idx == ap.gtk_key_id()
                && peer == Some(AP_MAC)),
        "expected rotated GTK install in slot {expected_new_gtk_slot}, got {:?}",
        &sink.installed_keys[installs_before_rekey..]
    );
    sink.tx_calls.clear();
    ap.transmit_eth_into(&bcast_eth, &mut mpdu_buf, &mut sink)
        .expect("post-rekey broadcast tx");
    assert_eq!(sink.tx_calls.len(), 1);
    assert_eq!(
        sink.tx_calls[0].0,
        TxCrypto::Hardware {
            key_slot: expected_new_gtk_slot
        }
    );
}

#[test]
fn hw_ccmp_multi_vif_zero_per_packet_key_reexpansion() {
    let _guard = KEY_EXPANSION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let cfg = ApConfig::new_wpa2(AP_MAC, b"TestSoftAP", b"correcthorsebatterystaple", 6);
    let mut ap = ApMacCore::new(cfg).expect("ApMacCore::new");
    ap.set_hw_ccmp_tx(false);

    struct NoopApSink;
    impl ApTxSink for NoopApSink {
        fn send_mpdu(
            &mut self,
            _mpdu: &[u8],
            _rate: WifiPhyRate,
            _wait_ack: bool,
        ) -> Result<(), ApError> {
            Ok(())
        }
    }
    let mut sink = NoopApSink;
    let client_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
    let ptk_tk = [0x77u8; 16];
    let _ = ap
        .install_authorized_client_for_test(client_mac, ptk_tk, &mut sink)
        .expect("install client");

    let mut ucast_eth = [0u8; 64];
    ucast_eth[0..6].copy_from_slice(&client_mac);
    ucast_eth[6..12].copy_from_slice(&AP_MAC);
    ucast_eth[12..14].copy_from_slice(&[0x08, 0x00]);
    let mut mpdu_buf = [0u8; 1600];

    // Pre-build 25 encrypted client->AP MPDUs with unique seq/PN for RX decryption measurement.
    let mut rx_pt = [0u8; 24];
    rx_pt[..6].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
    rx_pt[6..8].copy_from_slice(&[0x08, 0x00]);
    let mut rx_mpdus = Vec::with_capacity(25);
    for i in 0..25u16 {
        let mut rx_hdr = [0u8; 24];
        rx_hdr[0] = 0x08;
        rx_hdr[1] = 0x41; // ToDS=1, Protected=1
        rx_hdr[4..10].copy_from_slice(&AP_MAC);
        rx_hdr[10..16].copy_from_slice(&client_mac);
        rx_hdr[16..22].copy_from_slice(&AP_MAC);
        rx_hdr[22..24].copy_from_slice(&((i + 1) << 4).to_le_bytes());
        let mut rx_mpdu = [0u8; 128];
        let rx_len = ccmp_encrypt_mpdu(&ptk_tk, 0, u64::from(i + 1), &rx_hdr, &rx_pt, &mut rx_mpdu)
            .expect("ccmp_encrypt_mpdu");
        rx_mpdus.push(rx_mpdu[..rx_len].to_vec());
    }

    let mut rx_eth_out = [0u8; 1600];
    let before = aes128_key_expansion_count();
    for (i, rx_mpdu) in rx_mpdus.iter().enumerate() {
        ap.transmit_eth_into(&ucast_eth, &mut mpdu_buf, &mut sink)
            .expect("sw tx");
        let dec_len = ap.handle_rx_mpdu(rx_mpdu, 1_000 + i as u64, &mut sink, &mut rx_eth_out);
        assert!(
            dec_len.is_some(),
            "SoftAP must decrypt pre-built client CCMP MPDU #{i}"
        );
    }
    let after = aes128_key_expansion_count();
    assert_eq!(
        after - before,
        0,
        "expected zero per-packet Aes128Key::new calls during SW CCMP TX and RX"
    );
}
