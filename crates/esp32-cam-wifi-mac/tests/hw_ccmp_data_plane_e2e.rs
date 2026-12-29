//! End-to-end hardware AES-CCMP TX/RX data-plane verification tests:
//! - STA 8-subframe chained A-MPDU TX with HW CCMP slot 4, monotonic PNs,
//!   oversize/malformed pre-validation (no seq/PN leak), bit-exact wire parity
//!   against reference SW CCMP, and partial BlockAck selective retry.
//! - STA multi-TID TX isolation (interleaved VO/VI frames do not steal TID-0
//!   sequence numbers).
//! - SoftAP `WifiController` / `ApNetDevice` HW CCMP unicast (slot 5) and
//!   broadcast (lazy GTK slot 2) TX with `TX_PLCP1_REG` verification and
//!   emulated LMAC hardware CCMP wire parity.
//! - SoftAP HW CCMP RX decap (`rx_state == 0`, `sig_len - 12`) via `IsrRawRxQueue`
//!   plus replay protection and overflow-client (`hw_key_slot == None`) SW fallback.
//! - SoftAP TX BlockAck retry preserving `TxCrypto::Hardware { key_slot }`.

use core::pin::Pin;
use esp32_cam_wifi_mac::ampdu_tx::AmpduChainPool;
use esp32_cam_wifi_mac::frames_80211::{eth_to_80211_data_tid, FrameError};
use esp32_cam_wifi_mac::irq::IsrRawRxQueue;
use esp32_cam_wifi_mac::lmac_mmio::{TxCrypto, VifId};
use esp32_cam_wifi_mac::phy_bridge::{
    host_mock_reset, host_mock_set_phy_enabled, host_mock_snapshot,
};
use esp32_cam_wifi_mac::regs;
use esp32_cam_wifi_mac::{
    ApConfig, ApError, ApMacCore, ApTxSink, Esp32Chip, LmacHal, MockWifiMmioBus, StaConnectConfig,
    StaError, StaMacCore, StaState, StaTxSink, WifiController, WifiPhyRate, WifiRxCtrl,
};
use esp32_cam_wpa2::crypto::aes::aes_wrap;
use esp32_cam_wpa2::crypto::ccm::{
    aes_ccm_ae, ccmp_build_aad, ccmp_build_nonce, ccmp_decrypt_mpdu, ccmp_encrypt_mpdu,
};
use esp32_cam_wpa2::crypto::hash::hmac_sha1_vector;
use esp32_cam_wpa2::ie::{gen_wpa_ie, WPA_CIPHER_CCMP, WPA_KEY_MGMT_PSK, WPA_PROTO_RSN};
use esp32_cam_wpa2::kdf::{pbkdf2_hmac_sha1, wpa_pmk_to_ptk, Ptk, WPA2_PBKDF2_ITERS};
use smoltcp::phy::{Device, RxToken, TxToken};
use smoltcp::time::Instant;

const STA_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const AP_BSSID: [u8; 6] = [0xD6, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const ROUTER_BSSID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER_MAC: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
const CLIENT_MAC: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
const STA_SSID: &[u8] = b"HwCcmpStaNet";
const AP_SSID: &[u8] = b"HwCcmpSoftAP";
const HEX_PSK: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const RAW_PMK: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
];
const AP_PASS: &[u8] = b"hwccmp-e2e-pass";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn read_hw_key_from_bus(bus: &MockWifiMmioBus, slot: u8) -> [u8; 16] {
    let base = regs::KEY_TABLE_BASE_REG + u32::from(slot) * regs::KEY_SLOT_STRIDE;
    let mut key = [0u8; 16];
    for word_idx in 0..4u32 {
        let w = bus.reg(base + 8 + word_idx * 4).to_le_bytes();
        let off = (word_idx as usize) * 4;
        key[off..off + 4].copy_from_slice(&w);
    }
    key
}

fn extract_ccmp_iv_pn(mpdu: &[u8], hdr_len: usize) -> (u8, u64) {
    let iv = &mpdu[hdr_len..hdr_len + 8];
    assert_eq!(iv[2], 0, "reserved IV byte 2 must be zero");
    assert_ne!(iv[3] & 0x20, 0, "ExtIV bit must be set");
    assert_eq!(iv[3] & 0x1F, 0, "reserved IV bits must be zero");
    let key_id = (iv[3] >> 6) & 0x03;
    let pn = u64::from(iv[0])
        | (u64::from(iv[1]) << 8)
        | (u64::from(iv[4]) << 16)
        | (u64::from(iv[5]) << 24)
        | (u64::from(iv[6]) << 32)
        | (u64::from(iv[7]) << 40);
    (key_id, pn)
}

/// Emulates ESP32 LMAC hardware AES-CCMP TX over a staged QoS MPDU using the
/// 16-byte TK programmed into `bus` at `key_slot`.
fn emulate_lmac_hw_ccmp_tx_from_bus(
    bus: &MockWifiMmioBus,
    key_slot: u8,
    hw_mpdu: &[u8],
    out_wire: &mut [u8],
) -> usize {
    assert!(hw_mpdu.len() >= 42, "HW CCMP QoS MPDU too short");
    assert_eq!(hw_mpdu[0] & 0x8C, 0x88, "expected QoS Data frame");
    assert_ne!(hw_mpdu[1] & 0x40, 0, "Protected bit must be set");
    let plain_len = hw_mpdu.len() - 42;
    let mic_off = 34 + plain_len;
    assert_eq!(
        &hw_mpdu[mic_off..],
        &[0u8; 8],
        "HW CCMP staged MPDU must end with 8 zero MIC placeholder bytes"
    );
    let tk = read_hw_key_from_bus(bus, key_slot);
    let (_kid, pn) = extract_ccmp_iv_pn(hw_mpdu, 26);
    let mut ta = [0u8; 6];
    ta.copy_from_slice(&hw_mpdu[10..16]);
    let priority = hw_mpdu[24] & 0x0F;
    let nonce = ccmp_build_nonce(&ta, pn, priority);
    let mut aad = [0u8; 30];
    let aad_len = ccmp_build_aad(&hw_mpdu[..26], &mut aad).expect("AAD build");

    out_wire[..34].copy_from_slice(&hw_mpdu[..34]);
    let (ct_out, tag_out) = out_wire[34..hw_mpdu.len()].split_at_mut(plain_len);
    aes_ccm_ae(
        &tk,
        &nonce,
        8,
        &hw_mpdu[34..mic_off],
        &aad[..aad_len],
        ct_out,
        tag_out,
    )
    .expect("emulated LMAC HW CCMP TX");
    hw_mpdu.len()
}

fn build_ht_rsn_beacon(bssid: [u8; 6], ssid: &[u8], ch: u8, rsn: &[u8]) -> ([u8; 160], usize) {
    let mut buf = [0u8; 160];
    buf[0] = 0x80;
    buf[4..10].fill(0xFF);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[32] = 0x64;
    buf[34] = 0x11;
    buf[35] = 0x04;
    let mut pos = 36;
    buf[pos] = 0x00;
    buf[pos + 1] = ssid.len() as u8;
    buf[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();
    buf[pos] = 0x03;
    buf[pos + 1] = 0x01;
    buf[pos + 2] = ch;
    pos += 3;
    buf[pos] = 45;
    buf[pos + 1] = 26;
    buf[pos + 2] = 0x2C;
    buf[pos + 5] = 0xFF; // HT MCS0..7
    pos += 28;
    buf[pos..pos + rsn.len()].copy_from_slice(rsn);
    pos += rsn.len();
    (buf, pos)
}

fn build_auth_resp(bssid: [u8; 6], sta: [u8; 6]) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[26] = 2;
    buf
}

fn build_assoc_resp(bssid: [u8; 6], sta: [u8; 6], aid: u16) -> [u8; 36] {
    let mut buf = [0u8; 36];
    buf[0] = 0x10;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[24] = 0x11;
    buf[25] = 0x04;
    buf[28..30].copy_from_slice(&(0xC000u16 | (aid & 0x3FFF)).to_le_bytes());
    buf[30] = 0x01;
    buf[31] = 0x02;
    buf[32] = 0x82;
    buf[33] = 0x84;
    buf
}

fn wrap_fromds_eapol(bssid: [u8; 6], sta: [u8; 6], seq: u16, eapol: &[u8]) -> ([u8; 256], usize) {
    let mut buf = [0u8; 256];
    buf[0] = 0x08;
    buf[1] = 0x02;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
    buf[32..32 + eapol.len()].copy_from_slice(eapol);
    (buf, 32 + eapol.len())
}

fn build_eapol_m1(anonce: &[u8; 32], replay: u64) -> ([u8; 99], usize) {
    let mut eapol = [0u8; 99];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(&replay.to_be_bytes());
    eapol[17..49].copy_from_slice(anonce);
    (eapol, 99)
}

fn build_eapol_m3(
    anonce: &[u8; 32],
    replay: u64,
    ap_rsn: &[u8],
    gtk: &[u8; 16],
    ptk: &Ptk,
) -> ([u8; 160], usize) {
    let mut plain = [0u8; 48];
    plain[..ap_rsn.len()].copy_from_slice(ap_rsn);
    let mut kde_off = ap_rsn.len();
    plain[kde_off] = 0xDD;
    plain[kde_off + 1] = 22;
    plain[kde_off + 2..kde_off + 5].copy_from_slice(&[0x00, 0x0F, 0xAC]);
    plain[kde_off + 5] = 0x01;
    plain[kde_off + 6] = 0x01;
    plain[kde_off + 8..kde_off + 24].copy_from_slice(gtk);
    kde_off += 24;
    plain[kde_off] = 0xDD;
    let mut wrapped = [0u8; 56];
    aes_wrap(&ptk.kek, &plain, &mut wrapped).expect("AES key wrap");

    let total = 99 + wrapped.len();
    let mut eapol = [0u8; 160];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&((total - 4) as u16).to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x13CAu16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(&replay.to_be_bytes());
    eapol[17..49].copy_from_slice(anonce);
    eapol[97..99].copy_from_slice(&(wrapped.len() as u16).to_be_bytes());
    eapol[99..total].copy_from_slice(&wrapped);

    let full_mic = hmac_sha1_vector(&ptk.kck, &[&eapol[..total]]);
    eapol[81..97].copy_from_slice(&full_mic[..16]);
    (eapol, total)
}

fn build_ipv4_eth_with_dscp(
    dst: [u8; 6],
    src: [u8; 6],
    dscp_tos: u8,
    payload_byte: u8,
    body_len: usize,
) -> Vec<u8> {
    let mut eth = vec![0u8; 14 + 20 + body_len];
    eth[0..6].copy_from_slice(&dst);
    eth[6..12].copy_from_slice(&src);
    eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    eth[14] = 0x45; // IPv4, IHL=5
    eth[15] = dscp_tos;
    for (i, b) in eth[34..].iter_mut().enumerate() {
        *b = payload_byte.wrapping_add(i as u8);
    }
    eth
}

fn read_tx_mpdu(ctrl: &WifiController<Esp32Chip, MockWifiMmioBus>) -> &[u8] {
    let frame_len = ctrl.tx_slot().desc().payload_len() as usize;
    assert!(frame_len >= 4, "TX DMA frame must include 4-byte FCS");
    let mpdu_len = frame_len - 4;
    let buf = ctrl
        .tx_slot()
        .try_buffer_slice()
        .expect("tx slot reclaimed");
    &buf[..mpdu_len]
}

fn connect_sta_controller(
    ctrl: &mut WifiController<Esp32Chip, MockWifiMmioBus>,
    now: &mut u64,
) -> Ptk {
    let mut rsn_ie = [0u8; 32];
    let rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_PSK,
        0,
        0,
        &mut rsn_ie,
    )
    .expect("RSN IE");
    let ap_rsn = &rsn_ie[..rsn_len];

    let sta_cfg = StaConnectConfig::from_slices(STA_SSID, HEX_PSK, None, -90).expect("STA config");
    ctrl.connect(sta_cfg, *now).expect("STA connect");
    let (bcn, bcn_len) = build_ht_rsn_beacon(ROUTER_BSSID, STA_SSID, 6, ap_rsn);
    for _ in 0..14 {
        *now += 115;
        if host_mock_snapshot().channel == 6 {
            ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -45).expect("bcn");
        }
        ctrl.poll(*now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);

    let auth_resp = build_auth_resp(ROUTER_BSSID, STA_MAC);
    ctrl.push_mock_rx_mpdu(&auth_resp, -45).expect("auth");
    *now += 5;
    ctrl.poll(*now).expect("auth poll");

    let assoc_resp = build_assoc_resp(ROUTER_BSSID, STA_MAC, 1);
    ctrl.push_mock_rx_mpdu(&assoc_resp, -45).expect("assoc");
    *now += 5;
    ctrl.poll(*now).expect("assoc poll");

    let anonce = [0xA5u8; 32];
    let (m1, m1_len) = build_eapol_m1(&anonce, 1);
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(ROUTER_BSSID, STA_MAC, 1, &m1[..m1_len]);
    ctrl.push_mock_rx_mpdu(&m1_mpdu[..m1_mpdu_len], -45)
        .expect("m1");
    *now += 5;
    ctrl.poll(*now).expect("m1 poll");

    let m2_mpdu = read_tx_mpdu(ctrl);
    let hdr_len = if (m2_mpdu[0] & 0x80) != 0 { 26 } else { 24 };
    let eapol_m2 = &m2_mpdu[hdr_len + 8..];
    let mut snonce = [0u8; 32];
    snonce.copy_from_slice(&eapol_m2[17..49]);
    let ptk = wpa_pmk_to_ptk(
        &RAW_PMK,
        b"Pairwise key expansion",
        &STA_MAC,
        &ROUTER_BSSID,
        &snonce,
        &anonce,
        false,
    );

    let gtk = [0x99u8; 16];
    let (m3, m3_len) = build_eapol_m3(&anonce, 2, ap_rsn, &gtk, &ptk);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(ROUTER_BSSID, STA_MAC, 2, &m3[..m3_len]);
    ctrl.push_mock_rx_mpdu(&m3_mpdu[..m3_mpdu_len], -45)
        .expect("m3");
    *now += 5;
    ctrl.poll(*now).expect("m3 poll");
    assert!(ctrl.is_connected(), "STA must finish 4-way handshake");
    ptk
}

#[test]
fn sta_hw_ccmp_8_subframe_ampdu_chain_wire_parity_and_partial_ba_retry() {
    struct StaHwSink<'a> {
        lmac: &'a mut LmacHal<Esp32Chip, MockWifiMmioBus>,
        last_tx_mpdu: Vec<u8>,
    }

    impl StaTxSink for StaHwSink<'_> {
        fn send_mpdu(
            &mut self,
            mpdu: &[u8],
            _rate: WifiPhyRate,
            _wait_ack: bool,
            _now_ms: u64,
        ) -> Result<(), StaError> {
            self.last_tx_mpdu.clear();
            self.last_tx_mpdu.extend_from_slice(mpdu);
            Ok(())
        }
        fn on_channel_switch(&mut self, _ch: u8) -> Result<(), StaError> {
            Ok(())
        }
        fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
            Ok(())
        }
        fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
            Ok(())
        }
        fn hw_random_u32(&mut self) -> Result<u32, StaError> {
            Ok(0xA55A_5AA5)
        }
        fn on_install_ccmp_key(
            &mut self,
            slot: u8,
            key_idx: u8,
            bssid: [u8; 6],
            key: &[u8; 16],
        ) -> Result<(), StaError> {
            self.lmac.install_sta_ccmp_key(slot, key_idx, bssid, key);
            Ok(())
        }
    }

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    let mut lmac = LmacHal::new(bus);
    lmac.init_mac(STA_MAC, 0x3FFE_0000).expect("init_mac");

    let mut rsn_ie = [0u8; 32];
    let rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_PSK,
        0,
        0,
        &mut rsn_ie,
    )
    .expect("RSN IE");
    let ap_rsn = &rsn_ie[..rsn_len];
    let (bcn, bcn_len) = build_ht_rsn_beacon(ROUTER_BSSID, STA_SSID, 1, ap_rsn);

    let mut sta = StaMacCore::new(STA_MAC);
    assert!(sta.hw_ccmp_tx(), "STA HW CCMP TX must default to true");

    let mut sink = StaHwSink {
        lmac: &mut lmac,
        last_tx_mpdu: Vec::new(),
    };
    let sta_cfg = StaConnectConfig::from_slices(STA_SSID, HEX_PSK, None, -90).expect("cfg");
    sta.start_connect(sta_cfg, 100, &mut sink).expect("connect");
    let mut scan_now = 110u64;
    for _ in 0..14 {
        sta.handle_rx_mpdu(&bcn[..bcn_len], -45, scan_now, &mut sink, |_| {})
            .expect("bcn");
        scan_now += 115;
        sta.poll_tick(scan_now, &mut sink).expect("scan tick");
        if sta.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(sta.state(), StaState::AuthWait);
    let auth_resp = build_auth_resp(ROUTER_BSSID, STA_MAC);
    sta.handle_rx_mpdu(&auth_resp, -45, scan_now + 10, &mut sink, |_| {})
        .expect("auth");
    let assoc_resp = build_assoc_resp(ROUTER_BSSID, STA_MAC, 1);
    sta.handle_rx_mpdu(&assoc_resp, -45, scan_now + 20, &mut sink, |_| {})
        .expect("assoc");

    let anonce = [0x5Au8; 32];
    let (m1, m1_len) = build_eapol_m1(&anonce, 1);
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(ROUTER_BSSID, STA_MAC, 1, &m1[..m1_len]);
    sta.handle_rx_mpdu(
        &m1_mpdu[..m1_mpdu_len],
        -45,
        scan_now + 30,
        &mut sink,
        |_| {},
    )
    .expect("m1");
    let m2_hdr_len = if (sink.last_tx_mpdu[0] & 0x80) != 0 {
        26
    } else {
        24
    };
    let mut snonce = [0u8; 32];
    snonce.copy_from_slice(&sink.last_tx_mpdu[m2_hdr_len + 8 + 17..m2_hdr_len + 8 + 49]);
    let ptk = wpa_pmk_to_ptk(
        &RAW_PMK,
        b"Pairwise key expansion",
        &STA_MAC,
        &ROUTER_BSSID,
        &snonce,
        &anonce,
        false,
    );

    let (m3, m3_len) = build_eapol_m3(&anonce, 2, ap_rsn, &[0x77u8; 16], &ptk);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(ROUTER_BSSID, STA_MAC, 2, &m3[..m3_len]);
    sta.handle_rx_mpdu(
        &m3_mpdu[..m3_mpdu_len],
        -45,
        scan_now + 40,
        &mut sink,
        |_| {},
    )
    .expect("m3");
    assert!(sta.is_connected());
    assert!(sta.hw_ccmp_tx(), "STA HW CCMP TX must remain enabled");
    assert_eq!(
        sink.lmac.bus().reg(regs::HW_CRYPTO_DISABLE_START),
        0x0003_0103
    );
    assert_eq!(read_hw_key_from_bus(sink.lmac.bus(), 4), ptk.tk);

    // Enable A-MPDU TX and activate an 8-subframe TID-0 TX BA window at HT rate.
    sta.set_ampdu_tx_enabled(true);
    let start_seq = sta.current_tid_seq_num(0);
    sta.tx_ba_mut().activate(0, start_seq, 8);
    assert!(sta.can_tx_ampdu(0));

    // Malformed (<14B) and oversize (> TX_BA_MAX_MPDU = 1592B) Ethernet frames
    // must NOT consume a TID-0 sequence number or CCMP PN.
    assert_eq!(
        sta.queue_eth_for_ampdu(&[0u8; 10], 300, &mut sink),
        Err(StaError::Frame(FrameError::InvalidPayload))
    );
    assert_eq!(sta.current_tid_seq_num(0), start_seq);

    let oversize_eth = build_ipv4_eth_with_dscp(PEER_MAC, STA_MAC, 0x00, 0xEE, 1525);
    assert_eq!(oversize_eth.len(), 1559); // 1559 - 14 + 50 = 1595 > 1592
    assert_eq!(
        sta.queue_eth_for_ampdu(&oversize_eth, 300, &mut sink),
        Ok(false)
    );
    assert_eq!(
        sta.current_tid_seq_num(0),
        start_seq,
        "oversize frame must not leak a TID-0 sequence number"
    );

    // Queue 8 valid TID-0 Ethernet frames into the A-MPDU TX BA window.
    let mut eth_frames: Vec<Vec<u8>> = Vec::with_capacity(8);
    for idx in 0u8..8 {
        let eth = build_ipv4_eth_with_dscp(
            PEER_MAC,
            STA_MAC,
            0x00,
            0x10 + idx,
            48 + usize::from(idx) * 19,
        );
        assert_eq!(
            sta.queue_eth_for_ampdu(&eth, 305 + u64::from(idx), &mut sink),
            Ok(true)
        );
        eth_frames.push(eth);
    }
    assert_eq!(sta.tx_ba().pending_count(), 8);
    assert_eq!(sta.current_tid_seq_num(0), (start_seq + 8) & 0x0FFF);

    // Extract the 8 staged HW-CCMP MPDUs, prepare an 8-subframe DMA chain, and submit.
    let mut slices: [&[u8]; 8] = [&[]; 8];
    let cnt = sta.tx_ba().pending_slices_into(&mut slices);
    assert_eq!(cnt, 8);

    let mut wire_hw = [0u8; 1600];
    let mut wire_sw = [0u8; 1600];
    let mut dec_buf = [0u8; 1600];
    let mut orig_pns = [0u64; 8];
    let mut orig_wires: Vec<Vec<u8>> = Vec::with_capacity(8);

    for i in 0..8 {
        let mpdu = slices[i];
        let seq = u16::from_le_bytes([mpdu[22], mpdu[23]]) >> 4;
        assert_eq!(
            seq,
            (start_seq + i as u16) & 0x0FFF,
            "subframe {i} seq contiguous"
        );
        let (kid, pn) = extract_ccmp_iv_pn(mpdu, 26);
        assert_eq!(kid, 0);
        assert_eq!(
            pn,
            (i as u64) + 1,
            "subframe {i} PN strictly monotonic starting at 1"
        );
        orig_pns[i] = pn;

        let hw_len = emulate_lmac_hw_ccmp_tx_from_bus(sink.lmac.bus(), 4, mpdu, &mut wire_hw);
        let sw_len = eth_to_80211_data_tid(
            &mut wire_sw,
            &eth_frames[i],
            ROUTER_BSSID,
            seq,
            0,
            Some((&ptk.tk, 0, pn)),
        )
        .expect("SW reference encrypt");
        assert_eq!(hw_len, sw_len);
        assert_eq!(
            &wire_hw[..hw_len],
            &wire_sw[..sw_len],
            "subframe {i} HW CCMP must match reference SW CCMP bit-for-bit"
        );
        orig_wires.push(wire_hw[..hw_len].to_vec());
    }

    // Submit the 8-subframe chain via `AmpduChainPool<8>` and verify LMAC registers.
    let mut pool = Box::new(AmpduChainPool::<8>::new());
    // JUSTIFICATION: `pool` stays heap-pinned until `mark_completed()` runs below.
    // SAFETY: `pool` is exclusively owned, never relocated, and marked completed before drop.
    let (desc_addr, first_mpdu_len, total_ampdu_len) =
        unsafe { pool.tx_prepare_chain(&slices, 0) }.expect("tx_prepare_chain");
    sink.lmac
        .submit_ampdu_chain_slot(
            regs::HwTxSlot::AcVo,
            desc_addr,
            first_mpdu_len,
            total_ampdu_len,
            WifiPhyRate::Mcs7Lgi,
            120,
            TxCrypto::Hardware { key_slot: 4 },
            VifId::Sta,
        )
        .expect("submit_ampdu_chain_slot");

    let plcp1 = sink
        .lmac
        .bus()
        .reg(regs::tx_plcp1_reg(regs::HwTxSlot::AcVo));
    let programmed_slot = (plcp1 & regs::TX_PLCP1_KEY_SLOT_MASK) >> regs::TX_PLCP1_KEY_SLOT_SHIFT;
    let crypto_vif = (plcp1 & regs::TX_PLCP1_CRYPTO_VIF_MASK) >> regs::TX_PLCP1_CRYPTO_VIF_SHIFT;
    assert_eq!(programmed_slot, 4, "A-MPDU TX_PLCP1 must select PTK slot 4");
    assert_eq!(crypto_vif, 0, "STA A-MPDU TX_PLCP1 must select VIF 0");
    assert_ne!(plcp1 & regs::TX_PLCP1_IS_HT, 0, "A-MPDU must set IS_HT");
    let htsig1 = sink
        .lmac
        .bus()
        .reg(regs::tx_htsig1_reg(regs::HwTxSlot::AcVo));
    assert_ne!(htsig1 & regs::TX_HTSIG1_AGGREGATION, 0);
    assert_eq!(((htsig1 >> 8) & 0xFFFF) as usize, total_ampdu_len);

    // Partial Compressed BlockAck: ACK subframes 0, 2, 4, 6; miss 1, 3, 5, 7.
    let acked = sta.tx_ba_mut().process_block_ack(start_seq, 0b0101_0101);
    assert_eq!(acked, 4);
    assert_eq!(sta.tx_ba().pending_count(), 4);
    sta.tx_ba_mut().set_pending_duration(0x0144);

    let mut retry_slices: [&[u8]; 8] = [&[]; 8];
    let retry_cnt = sta.tx_ba().pending_slices_into(&mut retry_slices);
    assert_eq!(retry_cnt, 4);
    for (r_idx, orig_idx) in [1usize, 3, 5, 7].iter().enumerate() {
        let retry_mpdu = retry_slices[r_idx];
        assert_ne!(
            retry_mpdu[1] & 0x08,
            0,
            "unacked subframe {orig_idx} must set FC.Retry=1"
        );
        let (_kid, retry_pn) = extract_ccmp_iv_pn(retry_mpdu, 26);
        assert_eq!(
            retry_pn, orig_pns[*orig_idx],
            "retry subframe must retain original PN without reusing a new PN"
        );
        let r_len = emulate_lmac_hw_ccmp_tx_from_bus(sink.lmac.bus(), 4, retry_mpdu, &mut wire_hw);
        assert_eq!(
            &wire_hw[34..r_len],
            &orig_wires[*orig_idx][34..],
            "retry subframe {orig_idx} ciphertext+MIC must stay bit-exact despite FC.Retry and Duration update"
        );
        let (pt_len, dec_kid, dec_pn) =
            ccmp_decrypt_mpdu(&ptk.tk, &wire_hw[..r_len], &mut dec_buf).expect("decrypt retry");
        assert_eq!(dec_kid, 0);
        assert_eq!(dec_pn, orig_pns[*orig_idx]);
        assert_eq!(&dec_buf[8..pt_len], &eth_frames[*orig_idx][14..]);
    }
}

#[test]
fn sta_interleaved_nonzero_tid_does_not_steal_tid0_ampdu_seq_space() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut boxed = Box::<WifiController<Esp32Chip, MockWifiMmioBus>>::new_uninit();
    let _ = WifiController::init_in_place(&mut boxed, bus);
    // JUSTIFICATION: `WifiController::init_in_place` initialized every field.
    // SAFETY: `boxed` is fully initialized and pinned on the heap for this test.
    let mut ctrl = unsafe { boxed.assume_init() };
    // JUSTIFICATION: Heap-allocated `ctrl` never moves after `init_pinned`.
    // SAFETY: `ctrl` stays pinned until dropped at function exit.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init_pinned");

    let mut now = 1_000u64;
    let ptk = connect_sta_controller(&mut ctrl, &mut now);

    // Send 4 frames: BE (TID 0), VO (DSCP EF 0xB8 -> TID 6), VI (DSCP 0xA0 -> TID 4), BE (TID 0).
    let frames = [
        (0x00u8, 0u8, 0x11u8),
        (0xB8u8, 6u8, 0x22u8),
        (0xA0u8, 4u8, 0x33u8),
        (0x00u8, 0u8, 0x44u8),
    ];
    let mut captured: Vec<(u8, u16, u64)> = Vec::new();
    let mut wire_hw = [0u8; 256];
    let mut wire_sw = [0u8; 256];

    for (idx, &(tos, expected_tid, marker)) in frames.iter().enumerate() {
        let eth = build_ipv4_eth_with_dscp(PEER_MAC, STA_MAC, tos, marker, 24);
        now += 10;
        {
            let (mut sta_dev, _ap_dev) = ctrl.split_devices();
            sta_dev
                .transmit(Instant::from_millis(now as i64))
                .expect("sta tx token")
                .consume(eth.len(), |b| b.copy_from_slice(&eth));
        }
        ctrl.poll(now).expect("sta tx poll");

        let plcp1 = ctrl
            .lmac()
            .bus()
            .reg(regs::tx_plcp1_reg(regs::HwTxSlot::AcVo));
        assert_eq!(
            (plcp1 & regs::TX_PLCP1_KEY_SLOT_MASK) >> regs::TX_PLCP1_KEY_SLOT_SHIFT,
            4,
            "STA TX frame {idx} must use HW CCMP key slot 4"
        );
        let mpdu = read_tx_mpdu(&ctrl);
        let tid = mpdu[24] & 0x07;
        let seq = u16::from_le_bytes([mpdu[22], mpdu[23]]) >> 4;
        let (_kid, pn) = extract_ccmp_iv_pn(mpdu, 26);
        assert_eq!(tid, expected_tid, "frame {idx} WMM TID mismatch");
        captured.push((tid, seq, pn));

        let hw_len = emulate_lmac_hw_ccmp_tx_from_bus(ctrl.lmac().bus(), 4, mpdu, &mut wire_hw);
        let sw_len = eth_to_80211_data_tid(
            &mut wire_sw,
            &eth,
            ROUTER_BSSID,
            seq,
            tid,
            Some((&ptk.tk, 0, pn)),
        )
        .expect("SW encrypt");
        assert_eq!(hw_len, sw_len);
        // `drive_sta_tx_from` programs NAV Duration/ID in bytes 2..4 (excluded from CCMP AAD).
        wire_sw[2..4].copy_from_slice(&wire_hw[2..4]);
        assert_eq!(&wire_hw[..hw_len], &wire_sw[..sw_len]);
    }

    // TID-0 sequence numbers must be contiguous with ZERO hole from interleaved VO/VI frames.
    assert_eq!(
        captured[3].1,
        (captured[0].1 + 1) & 0x0FFF,
        "interleaved VO/VI frames must not steal TID-0 sequence numbers: {captured:?}"
    );
    assert_eq!(captured[1].1, 0, "TID-6 must start at its own seq 0");
    assert_eq!(captured[2].1, 0, "TID-4 must start at its own seq 0");
    // Monotonic CCMP PNs across all 4 frames.
    assert_eq!(
        [captured[0].2, captured[1].2, captured[2].2, captured[3].2],
        [1, 2, 3, 4]
    );
}

fn build_ap_open_auth(ap_bssid: [u8; 6], client: [u8; 6], seq: u16) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&ap_bssid);
    buf[10..16].copy_from_slice(&client);
    buf[16..22].copy_from_slice(&ap_bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[26] = 0x01;
    buf
}

fn build_ap_assoc_req_rsn(
    ap_bssid: [u8; 6],
    client: [u8; 6],
    ssid: &[u8],
    rsn: &[u8],
    seq: u16,
) -> ([u8; 128], usize) {
    let mut buf = [0u8; 128];
    buf[0] = 0x00;
    buf[4..10].copy_from_slice(&ap_bssid);
    buf[10..16].copy_from_slice(&client);
    buf[16..22].copy_from_slice(&ap_bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24] = 0x11;
    buf[25] = 0x04;
    buf[26] = 0x05;
    let mut pos = 28;
    buf[pos] = 0x00;
    buf[pos + 1] = ssid.len() as u8;
    buf[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();
    buf[pos] = 0x01;
    buf[pos + 1] = 0x02;
    buf[pos + 2] = 0x82;
    buf[pos + 3] = 0x84;
    pos += 4;
    buf[pos..pos + rsn.len()].copy_from_slice(rsn);
    pos += rsn.len();
    (buf, pos)
}

fn build_tods_eapol(
    ap_bssid: [u8; 6],
    client: [u8; 6],
    seq: u16,
    eapol: &[u8],
) -> ([u8; 256], usize) {
    let mut buf = [0u8; 256];
    buf[0] = 0x08;
    buf[1] = 0x01;
    buf[4..10].copy_from_slice(&ap_bssid);
    buf[10..16].copy_from_slice(&client);
    buf[16..22].copy_from_slice(&ap_bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
    buf[32..32 + eapol.len()].copy_from_slice(eapol);
    (buf, 32 + eapol.len())
}

fn build_client_m2_and_ptk(
    ap_bssid: [u8; 6],
    client: [u8; 6],
    m1_mpdu: &[u8],
    ap_rsn: &[u8],
    pmk: &[u8; 32],
) -> (Ptk, [u8; 160], usize) {
    let hdr_len = if (m1_mpdu[0] & 0x80) != 0 { 26 } else { 24 };
    let m1 = &m1_mpdu[hdr_len + 8..];
    let mut anonce = [0u8; 32];
    anonce.copy_from_slice(&m1[17..49]);
    let replay = &m1[9..17];
    let snonce = [0x33u8; 32];
    let ptk = wpa_pmk_to_ptk(
        pmk,
        b"Pairwise key expansion",
        &client,
        &ap_bssid,
        &snonce,
        &anonce,
        false,
    );

    let total = 99 + ap_rsn.len();
    let mut eapol = [0u8; 160];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&((total - 4) as u16).to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x010Au16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(replay);
    eapol[17..49].copy_from_slice(&snonce);
    eapol[97..99].copy_from_slice(&(ap_rsn.len() as u16).to_be_bytes());
    eapol[99..total].copy_from_slice(ap_rsn);
    let mic = hmac_sha1_vector(&ptk.kck, &[&eapol[..total]]);
    eapol[81..97].copy_from_slice(&mic[..16]);
    (ptk, eapol, total)
}

fn build_client_m4(ptk: &Ptk, m3_mpdu: &[u8]) -> ([u8; 99], usize) {
    let hdr_len = if (m3_mpdu[0] & 0x80) != 0 { 26 } else { 24 };
    let m3 = &m3_mpdu[hdr_len + 8..];
    let mut eapol = [0u8; 99];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x030Au16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(&m3[9..17]);
    let mic = hmac_sha1_vector(&ptk.kck, &[&eapol[..99]]);
    eapol[81..97].copy_from_slice(&mic[..16]);
    (eapol, 99)
}

#[test]
fn softap_wifi_controller_hw_ccmp_tx_and_isr_rx_decap_e2e() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut boxed = Box::<WifiController<Esp32Chip, MockWifiMmioBus>>::new_uninit();
    let _ = WifiController::init_in_place(&mut boxed, bus);
    // JUSTIFICATION: `WifiController::init_in_place` initialized every field.
    // SAFETY: `boxed` stays pinned on the heap for this test.
    let mut ctrl = unsafe { boxed.assume_init() };
    // JUSTIFICATION: Heap-allocated `ctrl` never moves after `init_pinned`.
    // SAFETY: `ctrl` stays pinned until dropped at function exit.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init_pinned");

    let ap_cfg = ApConfig::new_wpa2(AP_BSSID, AP_SSID, AP_PASS, 6);
    ctrl.enter_ap_mode(ap_cfg).expect("enter_ap_mode");
    let mut now = 1_000u64;
    ctrl.poll(now).expect("initial beacon");

    let mut pmk = [0u8; 32];
    pbkdf2_hmac_sha1(AP_PASS, AP_SSID, WPA2_PBKDF2_ITERS, &mut pmk).expect("PMK");
    let mut rsn_ie = [0u8; 32];
    let rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_PSK,
        0,
        0,
        &mut rsn_ie,
    )
    .expect("RSN IE");
    let ap_rsn = &rsn_ie[..rsn_len];

    // Complete full SoftAP WPA2 4-way handshake for CLIENT_MAC.
    let auth = build_ap_open_auth(AP_BSSID, CLIENT_MAC, 1);
    ctrl.push_mock_rx_mpdu(&auth, -40).expect("auth");
    now += 5;
    ctrl.poll(now).expect("poll auth");

    let (assoc, assoc_len) = build_ap_assoc_req_rsn(AP_BSSID, CLIENT_MAC, AP_SSID, ap_rsn, 2);
    ctrl.push_mock_rx_mpdu(&assoc[..assoc_len], -40)
        .expect("assoc");
    now += 5;
    ctrl.poll(now).expect("poll assoc");

    let m1_mpdu = read_tx_mpdu(&ctrl).to_vec();
    let (ptk, m2_eapol, m2_len) =
        build_client_m2_and_ptk(AP_BSSID, CLIENT_MAC, &m1_mpdu, ap_rsn, &pmk);
    let (m2_mpdu, m2_mpdu_len) = build_tods_eapol(AP_BSSID, CLIENT_MAC, 3, &m2_eapol[..m2_len]);
    ctrl.push_mock_rx_mpdu(&m2_mpdu[..m2_mpdu_len], -40)
        .expect("m2");
    now += 5;
    ctrl.poll(now).expect("poll m2");

    let m3_mpdu = read_tx_mpdu(&ctrl).to_vec();
    let (m4_eapol, m4_len) = build_client_m4(&ptk, &m3_mpdu);
    let (m4_mpdu, m4_mpdu_len) = build_tods_eapol(AP_BSSID, CLIENT_MAC, 4, &m4_eapol[..m4_len]);
    ctrl.push_mock_rx_mpdu(&m4_mpdu[..m4_mpdu_len], -40)
        .expect("m4");
    now += 5;
    ctrl.poll(now).expect("poll m4");

    // SoftAP VIF 1 HW crypto register must be enabled and PTK slot 5 must match `ptk.tk`.
    assert_eq!(
        ctrl.lmac().bus().reg(regs::HW_CRYPTO_DISABLE_START + 4),
        0x0003_0103
    );
    assert_eq!(read_hw_key_from_bus(ctrl.lmac().bus(), 5), ptk.tk);

    // 1. SoftAP Unicast TX through `ApNetDevice` must program HW CCMP slot 5 (NOT SoftwareBypass!).
    let ucast_eth = build_ipv4_eth_with_dscp(CLIENT_MAC, AP_BSSID, 0x00, 0x71, 32);
    now += 10;
    {
        let (_sta_dev, mut ap_dev) = ctrl.split_devices();
        ap_dev
            .transmit(Instant::from_millis(now as i64))
            .expect("ap ucast tx token")
            .consume(ucast_eth.len(), |b| b.copy_from_slice(&ucast_eth));
    }
    ctrl.poll(now).expect("ap ucast tx poll");

    let plcp1_u = ctrl
        .lmac()
        .bus()
        .reg(regs::tx_plcp1_reg(regs::HwTxSlot::AcVo));
    let u_slot = (plcp1_u & regs::TX_PLCP1_KEY_SLOT_MASK) >> regs::TX_PLCP1_KEY_SLOT_SHIFT;
    let u_crypto_vif =
        (plcp1_u & regs::TX_PLCP1_CRYPTO_VIF_MASK) >> regs::TX_PLCP1_CRYPTO_VIF_SHIFT;
    let u_iface = (plcp1_u & regs::TX_PLCP1_INTERFACE_MASK) >> regs::TX_PLCP1_INTERFACE_SHIFT;
    assert_eq!(
        u_slot, 5,
        "SoftAP unicast TX must use HW PTK slot 5, got plcp1=0x{plcp1_u:08x}"
    );
    assert_eq!(u_crypto_vif, 1, "SoftAP unicast TX must set crypto VIF 1");
    assert_eq!(u_iface, 1, "SoftAP unicast TX must set interface_id 1");

    let mut hw_wire = [0u8; 256];
    let mut sw_wire = [0u8; 256];
    let u_mpdu = read_tx_mpdu(&ctrl);
    let (u_kid, u_pn) = extract_ccmp_iv_pn(u_mpdu, 26);
    assert_eq!(u_kid, 0);
    assert_eq!(u_pn, 1);
    let hw_u_len = emulate_lmac_hw_ccmp_tx_from_bus(ctrl.lmac().bus(), 5, u_mpdu, &mut hw_wire);
    let mut llc_plain = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    llc_plain.extend_from_slice(&ucast_eth[14..]);
    let sw_u_len =
        ccmp_encrypt_mpdu(&ptk.tk, 0, u_pn, &u_mpdu[..26], &llc_plain, &mut sw_wire).expect("sw");
    assert_eq!(&hw_wire[..hw_u_len], &sw_wire[..sw_u_len]);

    // 2. SoftAP Broadcast TX through `ApNetDevice` must lazily install GTK HW slot 2 and use it!
    let mut bcast_eth = [0u8; 42];
    bcast_eth[0..6].fill(0xFF);
    bcast_eth[6..12].copy_from_slice(&AP_BSSID);
    bcast_eth[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    bcast_eth[14..42].fill(0xAB);
    now += 10;
    {
        let (_sta_dev, mut ap_dev) = ctrl.split_devices();
        ap_dev
            .transmit(Instant::from_millis(now as i64))
            .expect("ap bcast tx token")
            .consume(bcast_eth.len(), |b| b.copy_from_slice(&bcast_eth));
    }
    ctrl.poll(now).expect("ap bcast tx poll");

    let plcp1_b = ctrl
        .lmac()
        .bus()
        .reg(regs::tx_plcp1_reg(regs::HwTxSlot::AcVo));
    let b_slot = (plcp1_b & regs::TX_PLCP1_KEY_SLOT_MASK) >> regs::TX_PLCP1_KEY_SLOT_SHIFT;
    let b_crypto_vif =
        (plcp1_b & regs::TX_PLCP1_CRYPTO_VIF_MASK) >> regs::TX_PLCP1_CRYPTO_VIF_SHIFT;
    assert!(
        b_slot == 2 || b_slot == 3,
        "SoftAP broadcast TX must use HW GTK slot 2 or 3, got slot={b_slot} plcp1=0x{plcp1_b:08x}"
    );
    assert_eq!(b_crypto_vif, 1, "SoftAP broadcast TX must set crypto VIF 1");
    let b_mpdu = read_tx_mpdu(&ctrl);
    let (b_kid, b_pn) = extract_ccmp_iv_pn(b_mpdu, 26);
    assert_eq!(b_pn, 1);
    let hw_b_len =
        emulate_lmac_hw_ccmp_tx_from_bus(ctrl.lmac().bus(), b_slot as u8, b_mpdu, &mut hw_wire);
    let gtk_key = read_hw_key_from_bus(ctrl.lmac().bus(), b_slot as u8);
    let mut b_plain = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x06];
    b_plain.extend_from_slice(&bcast_eth[14..]);
    let sw_b_len = ccmp_encrypt_mpdu(&gtk_key, b_kid, b_pn, &b_mpdu[..26], &b_plain, &mut sw_wire)
        .expect("sw gtk");
    assert_eq!(&hw_wire[..hw_b_len], &sw_wire[..sw_b_len]);

    // 3. SoftAP HW-decrypted RX (`rx_state == 0`, `sig_len = mpdu_no_mic_len + 12`) via `IsrRawRxQueue`.
    let isr_q = IsrRawRxQueue::<4>::new();
    let rx_payload = b"hello-softap-hw-rx!";
    let mut hw_decap_mpdu = [0u8; 128];
    hw_decap_mpdu[0] = 0x88; // QoS Data
    hw_decap_mpdu[1] = 0x41; // ToDS=1, Protected=1
    hw_decap_mpdu[4..10].copy_from_slice(&AP_BSSID);
    hw_decap_mpdu[10..16].copy_from_slice(&CLIENT_MAC);
    hw_decap_mpdu[16..22].copy_from_slice(&AP_BSSID);
    hw_decap_mpdu[22..24].copy_from_slice(&(10u16 << 4).to_le_bytes());
    hw_decap_mpdu[24] = 0x00; // TID 0
                              // CCMP IV: PN = 1, ExtIV = 1, key_id = 0.
    hw_decap_mpdu[26..34].copy_from_slice(&[0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]);
    hw_decap_mpdu[34..42].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
    let no_mic_len = 42 + rx_payload.len();
    hw_decap_mpdu[42..no_mic_len].copy_from_slice(rx_payload);
    // Append 12 trailing bytes simulating unstripped DMA buffer tail after HW strips 8B MIC + 4B FCS.
    hw_decap_mpdu[no_mic_len..no_mic_len + 12].fill(0xDD);
    let dma_len = no_mic_len + 12;

    let rx_ctrl = WifiRxCtrl {
        rssi: -38,
        rate: 0,
        sig_mode: 1,
        mcs: 7,
        cwb: false,
        aggregation: false,
        sgi: false,
        noise_floor: -95,
        ampdu_cnt: 0,
        channel: 6,
        secondary_channel: 0,
        timestamp_us: 0,
        ant: 0,
        sig_len: dma_len as u16,
        rx_state: 0,
    };
    assert!(isr_q.push(rx_ctrl, &hw_decap_mpdu[..dma_len]));
    now += 5;
    ctrl.poll_with_isr_rx(now, &isr_q, None)
        .expect("poll_with_isr_rx hw decap");

    {
        let (_sta_dev, mut ap_dev) = ctrl.split_devices();
        let (rx_tok, _tx_tok) = ap_dev
            .receive(Instant::from_millis(now as i64))
            .expect("SoftAP HW-decrypted Ethernet frame must be delivered");
        rx_tok.consume(|eth| {
            assert_eq!(&eth[0..6], &AP_BSSID);
            assert_eq!(&eth[6..12], &CLIENT_MAC);
            assert_eq!(&eth[12..14], &[0x08, 0x00]);
            assert_eq!(&eth[14..], rx_payload);
        });
    }

    // 4. Replaying the exact same PN=1 HW-decrypted frame (even with bumped seq) MUST be dropped.
    hw_decap_mpdu[22..24].copy_from_slice(&(11u16 << 4).to_le_bytes());
    assert!(isr_q.push(rx_ctrl, &hw_decap_mpdu[..dma_len]));
    now += 5;
    ctrl.poll_with_isr_rx(now, &isr_q, None)
        .expect("replay poll");
    {
        let (_sta_dev, mut ap_dev) = ctrl.split_devices();
        assert!(
            ap_dev.receive(Instant::from_millis(now as i64)).is_none(),
            "replayed PN=1 must be dropped on SoftAP HW-decrypted RX path"
        );
    }

    // 5. SW-passthrough RX (`rx_state == 0xF5`, `sig_len = full_ccmp_len + 4`) with PN=2 MUST decrypt in SW!
    let mut sw_rx_hdr = [0u8; 26];
    sw_rx_hdr[0] = 0x88;
    sw_rx_hdr[1] = 0x41;
    sw_rx_hdr[4..10].copy_from_slice(&AP_BSSID);
    sw_rx_hdr[10..16].copy_from_slice(&CLIENT_MAC);
    sw_rx_hdr[16..22].copy_from_slice(&AP_BSSID);
    sw_rx_hdr[22..24].copy_from_slice(&(12u16 << 4).to_le_bytes());
    sw_rx_hdr[24] = 0x00;
    let sw_rx_pt = b"\xAA\xAA\x03\x00\x00\x00\x08\x00sw-fallback-rx-pn2";
    let mut sw_rx_mpdu = [0u8; 128];
    let sw_rx_len =
        ccmp_encrypt_mpdu(&ptk.tk, 0, 2, &sw_rx_hdr, sw_rx_pt, &mut sw_rx_mpdu).expect("sw enc");
    sw_rx_mpdu[sw_rx_len..sw_rx_len + 4].fill(0xEE); // 4B FCS placeholder
    let mut sw_ctrl = rx_ctrl;
    sw_ctrl.sig_len = (sw_rx_len + 4) as u16;
    sw_ctrl.rx_state = 0xF5;
    assert!(isr_q.push(sw_ctrl, &sw_rx_mpdu[..sw_rx_len + 4]));
    now += 5;
    ctrl.poll_with_isr_rx(now, &isr_q, None)
        .expect("poll_with_isr_rx sw passthrough");
    {
        let (_sta_dev, mut ap_dev) = ctrl.split_devices();
        let (rx_tok, _tx_tok) = ap_dev
            .receive(Instant::from_millis(now as i64))
            .expect("SW-passthrough RX frame must decrypt and deliver");
        rx_tok.consume(|eth| {
            assert_eq!(&eth[14..], b"sw-fallback-rx-pn2");
        });
    }
}

#[test]
fn softap_overflow_client_rejects_hw_decap_and_ba_retry_preserves_hw_crypto() {
    struct CaptureSink {
        calls: Vec<(TxCrypto, u8, usize)>,
        allow_key_install: bool,
    }

    impl ApTxSink for CaptureSink {
        fn send_mpdu(
            &mut self,
            mpdu: &[u8],
            rate: WifiPhyRate,
            wait_ack: bool,
        ) -> Result<(), ApError> {
            self.send_mpdu_with_crypto(mpdu, rate, wait_ack, TxCrypto::SoftwareBypass)
        }

        fn send_mpdu_with_crypto(
            &mut self,
            mpdu: &[u8],
            _rate: WifiPhyRate,
            _wait_ack: bool,
            tx_crypto: TxCrypto,
        ) -> Result<(), ApError> {
            self.calls
                .push((tx_crypto, mpdu.get(1).copied().unwrap_or(0), mpdu.len()));
            Ok(())
        }

        fn on_install_ccmp_key(
            &mut self,
            _slot: u8,
            _key_idx: u8,
            _peer_mac: Option<[u8; 6]>,
            _key: &[u8; 16],
        ) -> Result<(), ApError> {
            if self.allow_key_install {
                Ok(())
            } else {
                Err(ApError::BufferTooSmall)
            }
        }
    }

    let cfg = ApConfig::new_wpa2(AP_BSSID, AP_SSID, AP_PASS, 6);
    let mut ap = ApMacCore::new(cfg).expect("ApMacCore::new");
    let mut sink = CaptureSink {
        calls: Vec::new(),
        allow_key_install: true,
    };

    // 1. Install client A in HW slot 5, verify TX BlockAck retry preserves `TxCrypto::Hardware { key_slot: 5 }`.
    let tk_a = [0x44u8; 16];
    let slot_a = ap
        .install_authorized_client_for_test(CLIENT_MAC, tk_a, &mut sink)
        .expect("slot A");
    assert_eq!(slot_a, 5);

    // Activate SoftAP TX BA for CLIENT_MAC via initiate_tx_ba.
    ap.initiate_tx_ba(CLIENT_MAC, 0, &mut sink)
        .expect("initiate_tx_ba");
    ap.tx_ba_mut().activate(0, 10, 4);
    let mut queued_mpdu = [0u8; 64];
    queued_mpdu[0] = 0x88;
    queued_mpdu[1] = 0x42; // FromDS=1, Protected=1
    queued_mpdu[4..10].copy_from_slice(&CLIENT_MAC);
    queued_mpdu[10..16].copy_from_slice(&AP_BSSID);
    queued_mpdu[16..22].copy_from_slice(&AP_BSSID);
    queued_mpdu[22..24].copy_from_slice(&(10u16 << 4).to_le_bytes());
    ap.tx_ba_mut().queue_frame(10, &queued_mpdu).expect("queue");

    sink.calls.clear();
    // Build a 28-byte IEEE 802.11 Compressed BlockAck (Type=Control, Subtype=0x9).
    let mut ba_buf = [0u8; 28];
    ba_buf[0] = 0x94; // Type=1 (Control), Subtype=9 (BlockAck)
    ba_buf[4..10].copy_from_slice(&AP_BSSID);
    ba_buf[10..16].copy_from_slice(&CLIENT_MAC);
    let ba_ctrl: u16 = 0x0004; // Compressed bitmap, TID=0
    ba_buf[16..18].copy_from_slice(&ba_ctrl.to_le_bytes());
    let ba_ssc: u16 = 10 << 4; // SSN=10, frag=0
    ba_buf[18..20].copy_from_slice(&ba_ssc.to_le_bytes());
    ba_buf[20..28].copy_from_slice(&0u64.to_le_bytes()); // bitmap=0 (seq 10 missed)
    let mut eth_out = [0u8; 128];
    let _ = ap.handle_rx_mpdu_ext(&ba_buf, false, 2_000, &mut sink, &mut eth_out);
    assert_eq!(sink.calls.len(), 1, "BA miss must retransmit seq 10");
    assert_eq!(
        sink.calls[0].0,
        TxCrypto::Hardware { key_slot: slot_a },
        "SoftAP BA retry must preserve HW CCMP key_slot"
    );
    assert_ne!(
        sink.calls[0].1 & 0x08,
        0,
        "SoftAP BA retry must set FC.Retry=1"
    );

    // 2. Fill remaining 14 HW slots (slots 6..=19), then install overflow client (hw_key_slot == None).
    for i in 1u8..15 {
        let dummy = [0x02, 0xEE, 0x00, 0x00, 0x00, i];
        assert!(ap.alloc_hw_key_slot_for_test(dummy).is_some());
    }
    let overflow_mac = [0x02, 0xFE, 0xDC, 0xBA, 0x98, 0x76];
    let overflow_tk = [0x66u8; 16];
    let overflow_slot = ap.install_authorized_client_for_test(overflow_mac, overflow_tk, &mut sink);
    assert_eq!(
        overflow_slot, None,
        "16th client must fall back to SW crypto"
    );

    // Passing unencrypted payload with `hw_ccmp_decrypted = true` for overflow client MUST be rejected!
    let mut forged_hw = [0u8; 64];
    forged_hw[0] = 0x88;
    forged_hw[1] = 0x41; // ToDS=1, Protected=1
    forged_hw[4..10].copy_from_slice(&AP_BSSID);
    forged_hw[10..16].copy_from_slice(&overflow_mac);
    forged_hw[16..22].copy_from_slice(&AP_BSSID);
    forged_hw[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());
    forged_hw[26..34].copy_from_slice(&[0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]);
    forged_hw[34..42].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
    forged_hw[42..50].copy_from_slice(b"forged!!");
    assert_eq!(
        ap.handle_rx_mpdu_ext(&forged_hw[..50], true, 2_100, &mut sink, &mut eth_out),
        None,
        "overflow client without HW key slot must never accept hw_ccmp_decrypted plaintext"
    );

    // Properly SW-encrypted frame from overflow client MUST still authenticate and deliver!
    let mut sw_hdr = [0u8; 26];
    sw_hdr.copy_from_slice(&forged_hw[..26]);
    let mut sw_enc = [0u8; 96];
    let sw_len = ccmp_encrypt_mpdu(
        &overflow_tk,
        0,
        1,
        &sw_hdr,
        b"\xAA\xAA\x03\x00\x00\x00\x08\x00valid-sw",
        &mut sw_enc,
    )
    .expect("sw enc");
    let delivered = ap
        .handle_rx_mpdu_ext(&sw_enc[..sw_len], true, 2_200, &mut sink, &mut eth_out)
        .expect("SW-encrypted overflow client frame must succeed");
    assert_eq!(&eth_out[14..delivered], b"valid-sw");
}
