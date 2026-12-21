//! End-to-end concurrent AP+STA dual-VIF integration tests for `esp32-cam-wifi-mac`.

use core::pin::Pin;
use esp32_cam_wifi_mac::frames_80211::parse_80211_header;
use esp32_cam_wifi_mac::phy_bridge::host_mock_reset;
use esp32_cam_wifi_mac::phy_bridge::host_mock_set_phy_enabled;
use esp32_cam_wifi_mac::phy_bridge::host_mock_snapshot;
use esp32_cam_wifi_mac::regs;
use esp32_cam_wifi_mac::ApConfig;
use esp32_cam_wifi_mac::ApNetDevice;
use esp32_cam_wifi_mac::MockWifiMmioBus;
use esp32_cam_wifi_mac::StaConnectConfig;
use esp32_cam_wifi_mac::StaNetDevice;
use esp32_cam_wifi_mac::StaState;
use esp32_cam_wifi_mac::{Esp32Chip, WifiController};
use esp32_cam_wpa2::crypto::aes::aes_wrap;
use esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu;
use esp32_cam_wpa2::crypto::hash::hmac_sha1_vector;
use esp32_cam_wpa2::ie::gen_wpa_ie;
use esp32_cam_wpa2::ie::WPA_CIPHER_CCMP;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_PSK;
use esp32_cam_wpa2::ie::WPA_PROTO_RSN;
use esp32_cam_wpa2::kdf::wpa_pmk_to_ptk;
use esp32_cam_wpa2::kdf::Ptk;
use esp32_cam_wpa2::kdf::{pbkdf2_hmac_sha1, WPA2_PBKDF2_ITERS};
use smoltcp::phy::Device;
use smoltcp::phy::RxToken;
use smoltcp::phy::TxToken;
use smoltcp::time::Instant;

const STA_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const AP_BSSID: [u8; 6] = [0xD6, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const ROUTER_BSSID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const AP_CLIENT_MAC: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
const STA_PEER_MAC: [u8; 6] = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];
const STA_SSID: &[u8] = b"RouterNet";
const AP_SSID: &[u8] = b"EspSoftAP";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn build_rsn_beacon(bssid: [u8; 6], ssid: &[u8], ch: u8, rsn: &[u8]) -> ([u8; 128], usize) {
    let mut buf = [0u8; 128];
    buf[0] = 0x80;
    buf[1] = 0x00;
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
    buf[pos..pos + rsn.len()].copy_from_slice(rsn);
    pos += rsn.len();
    (buf, pos)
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
    let total = 32 + eapol.len();
    buf[32..total].copy_from_slice(eapol);
    (buf, total)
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
    gtk_id: u8,
    ptk: &Ptk,
) -> ([u8; 160], usize) {
    let mut plain = [0u8; 48];
    plain[..ap_rsn.len()].copy_from_slice(ap_rsn);
    let mut kde_off = ap_rsn.len();
    plain[kde_off] = 0xDD;
    plain[kde_off + 1] = 22;
    plain[kde_off + 2..kde_off + 5].copy_from_slice(&[0x00, 0x0F, 0xAC]);
    plain[kde_off + 5] = 0x01;
    plain[kde_off + 6] = gtk_id & 0x03;
    plain[kde_off + 7] = 0x00;
    plain[kde_off + 8..kde_off + 24].copy_from_slice(gtk);
    kde_off += 24;
    plain[kde_off] = 0xDD;
    let mut wrapped = [0u8; 56];
    let res = aes_wrap(&ptk.kek, &plain, &mut wrapped);
    assert!(res.is_ok(), "AES key wrap should succeed: {res:?}");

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

fn wrap_fromds_ccmp(
    addrs: ([u8; 6], [u8; 6], [u8; 6]),
    seq: u16,
    key: &[u8; 16],
    key_id: u8,
    pn: u64,
    eth_payload: &[u8],
) -> ([u8; 256], usize) {
    let (da, bssid, sa) = addrs;
    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x42;
    hdr[4..10].copy_from_slice(&da);
    hdr[10..16].copy_from_slice(&bssid);
    hdr[16..22].copy_from_slice(&sa);
    hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let mut llc = [0u8; 128];
    llc[0..8].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
    let pt_len = 8 + eth_payload.len();
    llc[8..pt_len].copy_from_slice(eth_payload);

    let mut out = [0u8; 256];
    let len_res = ccmp_encrypt_mpdu(key, key_id, pn, &hdr, &llc[..pt_len], &mut out);
    assert!(
        len_res.is_ok(),
        "AP CCMP encrypt should succeed: {len_res:?}"
    );
    let len = len_res.unwrap_or(0);
    (out, len)
}

fn build_auth_resp(bssid: [u8; 6], sta: [u8; 6]) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[26] = 0x02;
    buf
}

fn build_assoc_resp(bssid: [u8; 6], sta: [u8; 6], aid: u16) -> [u8; 36] {
    let mut buf = [0u8; 36];
    buf[0] = 0x10;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[24] = 0x01;
    buf[28..30].copy_from_slice(&(0xC000 | (aid & 0x3FFF)).to_le_bytes());
    buf[30] = 0x01;
    buf[31] = 0x02;
    buf[32] = 0x82;
    buf[33] = 0x84;
    buf
}

fn build_ap_auth_req(ap_bssid: [u8; 6], client: [u8; 6]) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&ap_bssid);
    buf[10..16].copy_from_slice(&client);
    buf[16..22].copy_from_slice(&ap_bssid);
    buf[26] = 0x01; // seq 1
    buf
}

fn build_ap_assoc_req(ap_bssid: [u8; 6], client: [u8; 6], ssid: &[u8]) -> ([u8; 64], usize) {
    let mut buf = [0u8; 64];
    buf[0] = 0x00; // AssocReq
    buf[4..10].copy_from_slice(&ap_bssid);
    buf[10..16].copy_from_slice(&client);
    buf[16..22].copy_from_slice(&ap_bssid);
    buf[24] = 0x01;
    buf[26] = 0x05; // listen interval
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
    (buf, pos)
}

fn build_open_data_mpdu(
    fc1: u8,
    addr1: [u8; 6],
    addr2: [u8; 6],
    addr3: [u8; 6],
    seq: u16,
    eth_type: u16,
    payload: &[u8],
) -> ([u8; 128], usize) {
    let mut buf = [0u8; 128];
    buf[0] = 0x08;
    buf[1] = fc1;
    buf[4..10].copy_from_slice(&addr1);
    buf[10..16].copy_from_slice(&addr2);
    buf[16..22].copy_from_slice(&addr3);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
    buf[30..32].copy_from_slice(&eth_type.to_be_bytes());
    let total = 32 + payload.len();
    buf[32..total].copy_from_slice(payload);
    (buf, total)
}

fn build_eth_frame(
    dst: [u8; 6],
    src: [u8; 6],
    eth_type: u16,
    payload: &[u8],
) -> ([u8; 128], usize) {
    let mut buf = [0u8; 128];
    buf[0..6].copy_from_slice(&dst);
    buf[6..12].copy_from_slice(&src);
    buf[12..14].copy_from_slice(&eth_type.to_be_bytes());
    let total = 14 + payload.len();
    buf[14..total].copy_from_slice(payload);
    (buf, total)
}

fn read_tx_mpdu(ctrl: &WifiController<Esp32Chip, MockWifiMmioBus>) -> &[u8] {
    let frame_len = ctrl.tx_slot().desc().payload_len() as usize;
    assert!(frame_len >= 4, "TX DMA frame must include 4-byte FCS");
    let mpdu_len = frame_len - 4;
    let buf = ctrl.tx_slot().try_buffer_slice();
    assert!(buf.is_some(), "tx slot reclaimed");
    &buf.unwrap_or(&[])[..mpdu_len]
}

#[test]
fn ap_sta_dual_smoltcp_devices_route_independently_after_sta_assoc() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .expect("host mock lock not poisoned");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    bus.auto_tx_status = 0;

    let mut boxed = Box::<WifiController<Esp32Chip, MockWifiMmioBus>>::new_uninit();
    let _ = WifiController::init_in_place(&mut boxed, bus);
    // SAFETY: `boxed` is fully initialized and stays at a fixed heap address.
    let mut ctrl = unsafe { boxed.assume_init() };
    // SAFETY: `ctrl` heap allocation is never moved for the duration of this test.
    let mac = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("controller init should pass");
    assert_eq!(mac, STA_MAC);

    // 1. Start concurrent AP+STA mode (VIF 1 = SoftAP on channel 6).
    let ap_cfg = ApConfig::new(AP_BSSID, AP_SSID, 6);
    let mut now = 1_000u64;
    ctrl.enter_ap_sta_mode(ap_cfg, now)
        .expect("enter_ap_sta_mode should pass");

    // Verify BSSID slot 1 is programmed with AP_BSSID and enabled.
    let slot1_low = ctrl.lmac().bus().reg(regs::bssid_filter_low_reg(1));
    let slot1_high = ctrl.lmac().bus().reg(regs::bssid_filter_high_reg(1));
    assert_eq!(
        slot1_low,
        u32::from_le_bytes([AP_BSSID[0], AP_BSSID[1], AP_BSSID[2], AP_BSSID[3]])
    );
    assert_eq!(
        slot1_high & 0xFFFF,
        u32::from(AP_BSSID[4]) | (u32::from(AP_BSSID[5]) << 8)
    );
    assert_ne!(
        ctrl.lmac().bus().reg(regs::bssid_mask_high_ctrl_reg(1)) & regs::BSSID_BIT_ENABLE,
        0
    );

    // Associate a SoftAP client on VIF 1.
    let ap_auth = build_ap_auth_req(AP_BSSID, AP_CLIENT_MAC);
    ctrl.push_mock_rx_mpdu(&ap_auth, -45).expect("push ap auth");
    ctrl.poll(now).expect("poll ap auth");
    let (ap_assoc, ap_assoc_len) = build_ap_assoc_req(AP_BSSID, AP_CLIENT_MAC, AP_SSID);
    now += 5;
    ctrl.push_mock_rx_mpdu(&ap_assoc[..ap_assoc_len], -45)
        .expect("push ap assoc");
    ctrl.poll(now).expect("poll ap assoc");
    assert_eq!(ctrl.ap_associated_clients(), 1);

    // 2. Associate STA (VIF 0) with external WPA2-PSK router on channel 6.
    let pass = b"supersecretpsk";
    let mut pmk = [0u8; 32];
    pbkdf2_hmac_sha1(pass, STA_SSID, WPA2_PBKDF2_ITERS, &mut pmk).expect("PMK derive");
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
    .expect("RSN IE build");
    let ap_rsn = &rsn_ie[..rsn_len];

    let sta_cfg =
        StaConnectConfig::from_slices(STA_SSID, pass, None, -90).expect("valid STA config");
    now += 10;
    ctrl.connect(sta_cfg, now)
        .expect("STA connect should start");
    let (bcn, bcn_len) = build_rsn_beacon(ROUTER_BSSID, STA_SSID, 6, ap_rsn);
    for _ in 0..14 {
        now += 115;
        if host_mock_snapshot().channel == 6 {
            ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -50)
                .expect("push router beacon");
        }
        ctrl.poll(now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);

    let auth_resp = build_auth_resp(ROUTER_BSSID, STA_MAC);
    now += 10;
    ctrl.push_mock_rx_mpdu(&auth_resp, -50)
        .expect("push auth resp");
    ctrl.poll(now).expect("poll auth resp");
    assert_eq!(ctrl.state(), StaState::AssocWait);

    let assoc_resp = build_assoc_resp(ROUTER_BSSID, STA_MAC, 1);
    now += 10;
    ctrl.push_mock_rx_mpdu(&assoc_resp, -50)
        .expect("push assoc resp");
    ctrl.poll(now).expect("poll assoc resp");
    assert_eq!(ctrl.state(), StaState::FourWayWait);

    let anonce = [0xA1u8; 32];
    let (m1, m1_len) = build_eapol_m1(&anonce, 1);
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(ROUTER_BSSID, STA_MAC, 10, &m1[..m1_len]);
    now += 10;
    ctrl.push_mock_rx_mpdu(&m1_mpdu[..m1_mpdu_len], -50)
        .expect("push M1");
    ctrl.poll(now).expect("poll M1");

    let m2_raw = read_tx_mpdu(&ctrl);
    let mut snonce = [0u8; 32];
    snonce.copy_from_slice(&m2_raw[32 + 17..32 + 49]);
    let ptk = wpa_pmk_to_ptk(
        &pmk,
        b"Pairwise key expansion",
        &STA_MAC,
        &ROUTER_BSSID,
        &snonce,
        &anonce,
        false,
    );
    let gtk = [0x77u8; 16];
    let (m3, m3_len) = build_eapol_m3(&anonce, 2, ap_rsn, &gtk, 1, &ptk);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(ROUTER_BSSID, STA_MAC, 11, &m3[..m3_len]);
    now += 10;
    ctrl.push_mock_rx_mpdu(&m3_mpdu[..m3_mpdu_len], -50)
        .expect("push M3");
    ctrl.poll(now).expect("poll M3");
    assert_eq!(ctrl.state(), StaState::Connected);

    // Both BSSID slots (0 = STA router, 1 = SoftAP) must remain programmed & enabled.
    assert_eq!(
        ctrl.lmac().bus().reg(regs::bssid_filter_low_reg(0)),
        u32::from_le_bytes([
            ROUTER_BSSID[0],
            ROUTER_BSSID[1],
            ROUTER_BSSID[2],
            ROUTER_BSSID[3]
        ])
    );
    assert_ne!(
        ctrl.lmac().bus().reg(regs::bssid_mask_high_ctrl_reg(0)) & regs::BSSID_BIT_ENABLE,
        0
    );
    assert_eq!(
        ctrl.lmac().bus().reg(regs::bssid_filter_low_reg(1)),
        u32::from_le_bytes([AP_BSSID[0], AP_BSSID[1], AP_BSSID[2], AP_BSSID[3]])
    );
    assert_ne!(
        ctrl.lmac().bus().reg(regs::bssid_mask_high_ctrl_reg(1)) & regs::BSSID_BIT_ENABLE,
        0
    );

    // 3. Split into independent StaNetDevice and ApNetDevice and verify TX routing.
    {
        let (mut sta_dev, _ap_dev): (
            StaNetDevice<'_, Esp32Chip, MockWifiMmioBus>,
            ApNetDevice<'_, Esp32Chip, MockWifiMmioBus>,
        ) = ctrl.split_devices();

        let (sta_eth, sta_eth_len) = build_eth_frame(STA_PEER_MAC, STA_MAC, 0x0800, b"sta-tx");
        let sta_tok = sta_dev
            .transmit(Instant::from_millis(now as i64))
            .expect("STA TX token available");
        sta_tok.consume(sta_eth_len, |buf| {
            buf.copy_from_slice(&sta_eth[..sta_eth_len])
        });
    }
    let sta_mpdu = read_tx_mpdu(&ctrl);
    let sta_hdr = parse_80211_header(sta_mpdu).expect("parse STA TX MPDU");
    assert_eq!(sta_hdr.frame_type as u8, 2, "STA TX must be Data frame");
    assert_eq!(sta_mpdu[1] & 0x03, 0x01, "STA TX must set ToDS=1");
    assert_eq!(sta_hdr.addr1, ROUTER_BSSID);
    assert_eq!(sta_hdr.addr2, STA_MAC);
    assert_eq!(sta_hdr.addr3, STA_PEER_MAC);
    let sta_plcp1 = ctrl.lmac().bus().reg(regs::TX_PLCP1_REG);
    assert_eq!(
        (sta_plcp1 & regs::TX_PLCP1_INTERFACE_MASK) >> regs::TX_PLCP1_INTERFACE_SHIFT,
        0,
        "STA TX must use interface_id = 0"
    );

    {
        let (_sta_dev, mut ap_dev) = ctrl.split_devices();
        let (ap_eth, ap_eth_len) = build_eth_frame(AP_CLIENT_MAC, AP_BSSID, 0x0800, b"ap-tx!");
        let ap_tok = ap_dev
            .transmit(Instant::from_millis(now as i64))
            .expect("AP TX token available");
        ap_tok.consume(ap_eth_len, |buf| buf.copy_from_slice(&ap_eth[..ap_eth_len]));
    }
    let ap_mpdu = read_tx_mpdu(&ctrl);
    let ap_hdr = parse_80211_header(ap_mpdu).expect("parse AP TX MPDU");
    assert_eq!(ap_hdr.frame_type as u8, 2, "AP TX must be Data frame");
    assert_eq!(ap_mpdu[1] & 0x03, 0x02, "AP TX must set FromDS=1");
    assert_eq!(ap_hdr.addr1, AP_CLIENT_MAC);
    assert_eq!(ap_hdr.addr2, AP_BSSID);
    assert_eq!(ap_hdr.addr3, AP_BSSID);
    let ap_plcp1 = ctrl.lmac().bus().reg(regs::TX_PLCP1_REG);
    assert_eq!(
        (ap_plcp1 & regs::TX_PLCP1_INTERFACE_MASK) >> regs::TX_PLCP1_INTERFACE_SHIFT,
        1,
        "AP TX must use interface_id = 1"
    );

    // 4. Verify independent RX delivery after STA association.
    let (ap_rx_mpdu, ap_rx_len) = build_open_data_mpdu(
        0x01, // ToDS=1
        AP_BSSID,
        AP_CLIENT_MAC,
        AP_BSSID,
        10,
        0x0800,
        b"to-ap",
    );
    let (sta_rx_mpdu, sta_rx_len) = wrap_fromds_ccmp(
        (STA_MAC, ROUTER_BSSID, STA_PEER_MAC),
        11,
        &ptk.tk,
        0,
        1,
        b"to-sta",
    );
    now += 10;
    ctrl.push_mock_rx_mpdu(&ap_rx_mpdu[..ap_rx_len], -45)
        .expect("push AP RX");
    ctrl.push_mock_rx_mpdu(&sta_rx_mpdu[..sta_rx_len], -50)
        .expect("push STA RX");
    ctrl.poll(now).expect("poll dual RX");

    let (mut sta_dev, mut ap_dev) = ctrl.split_devices();
    let (sta_rx, _sta_tx) = sta_dev
        .receive(Instant::from_millis(now as i64))
        .expect("STA RX queue must have frame");
    sta_rx.consume(|buf| {
        assert_eq!(&buf[14..], b"to-sta");
    });
    assert!(
        sta_dev.receive(Instant::from_millis(now as i64)).is_none(),
        "STA RX queue must not receive AP frame"
    );

    let (ap_rx, _ap_tx) = ap_dev
        .receive(Instant::from_millis(now as i64))
        .expect("AP RX queue must have frame");
    ap_rx.consume(|buf| {
        assert_eq!(&buf[14..], b"to-ap");
    });
    assert!(
        ap_dev.receive(Instant::from_millis(now as i64)).is_none(),
        "AP RX queue must not receive STA frame"
    );
}

#[test]
fn ap_sta_80211h_csa_moves_sta_and_softap_with_two_csa_beacons() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("host mock lock");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    bus.auto_tx_status = 0;

    let mut boxed = Box::<WifiController<Esp32Chip, MockWifiMmioBus>>::new_uninit();
    let _ = WifiController::init_in_place(&mut boxed, bus);
    // SAFETY: `boxed` is fully initialized and stays at a fixed heap address.
    let mut ctrl_box = unsafe { boxed.assume_init() };
    let ctrl = &mut *ctrl_box;
    // SAFETY: `ctrl` heap allocation is never moved for the duration of this test.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init");
    ctrl.enter_ap_sta_mode(ApConfig::new(AP_BSSID, AP_SSID, 1), 10)
        .expect("enter_ap_sta_mode on ch 1");

    let cfg = StaConnectConfig::from_slices(STA_SSID, b"", None, -90).expect("open cfg");
    ctrl.connect(cfg, 10).expect("start STA connect");

    let (bcn, bcn_len) = build_rsn_beacon(ROUTER_BSSID, STA_SSID, 1, &[]);
    // Note: build_rsn_beacon sets privacy=1; clear privacy bit for open beacon.
    let mut open_bcn = bcn;
    open_bcn[34] &= !0x10;
    ctrl.push_mock_rx_mpdu(&open_bcn[..bcn_len], -45)
        .expect("push router beacon");
    let mut now = 20u64;
    for _ in 0..20 {
        now += 150;
        ctrl.poll(now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);
    let mut auth_resp = [0u8; 30];
    auth_resp[0] = 0xB0;
    auth_resp[4..10].copy_from_slice(&STA_MAC);
    auth_resp[10..16].copy_from_slice(&ROUTER_BSSID);
    auth_resp[16..22].copy_from_slice(&ROUTER_BSSID);
    auth_resp[26] = 0x02;
    ctrl.push_mock_rx_mpdu(&auth_resp, -45).expect("auth resp");
    now += 10;
    ctrl.poll(now).expect("poll auth");

    let mut assoc_resp = [0u8; 30];
    assoc_resp[0] = 0x10;
    assoc_resp[4..10].copy_from_slice(&STA_MAC);
    assoc_resp[10..16].copy_from_slice(&ROUTER_BSSID);
    assoc_resp[16..22].copy_from_slice(&ROUTER_BSSID);
    assoc_resp[24] = 0x01;
    assoc_resp[28..30].copy_from_slice(&(1u16 | 0xC000).to_le_bytes());
    ctrl.push_mock_rx_mpdu(&assoc_resp, -45)
        .expect("assoc resp");
    now += 10;
    ctrl.poll(now).expect("poll assoc");
    assert_eq!(ctrl.state(), StaState::Connected);
    assert_eq!(ctrl.channel(), 1);

    // Router sends 802.11h Spectrum Management CSA Action frame (new_ch = 11, count = 2).
    let mut csa_action = [0u8; 35];
    csa_action[0] = 0xD0; // Mgmt Action
    csa_action[4..10].copy_from_slice(&STA_MAC);
    csa_action[10..16].copy_from_slice(&ROUTER_BSSID);
    csa_action[16..22].copy_from_slice(&ROUTER_BSSID);
    csa_action[24] = 0; // Category: Spectrum Management
    csa_action[25] = 4; // Action: Channel Switch Announcement
    csa_action[26] = 37; // Tag 37: CSA IE
    csa_action[27] = 3; // len = 3
    csa_action[28] = 1; // mode = 1 (quiet TX)
    csa_action[29] = 11; // new_ch = 11
    csa_action[30] = 2; // count = 2
    ctrl.push_mock_rx_mpdu(&csa_action[..35], -45)
        .expect("push CSA action");
    now += 10;
    ctrl.poll(now).expect("poll CSA action");

    // SoftAP must send 2 CSA beacons (count=2, then count=1) before switching to channel 11.
    let mut csa_counts = Vec::new();
    for _ in 0..2 {
        now += 100;
        ctrl.poll(now).expect("poll SoftAP beacon");
        let bcn_tx = read_tx_mpdu(ctrl);
        let hdr = parse_80211_header(bcn_tx).expect("parse SoftAP beacon");
        assert_eq!(hdr.addr2, AP_BSSID);
        if let Some(csa) = esp32_cam_wifi_mac::roam_11kvr::find_csa_ie_in_beacon(bcn_tx) {
            assert_eq!(csa.new_channel, 11);
            csa_counts.push(csa.count);
        }
    }
    assert_eq!(
        csa_counts,
        vec![2, 1],
        "SoftAP must send 2 CSA beacons before switching"
    );

    // After 2 CSA beacons, both STA and SoftAP must be on channel 11.
    assert_eq!(ctrl.channel(), 11);
    assert_eq!(host_mock_snapshot().channel, 11);
    ctrl.shutdown();
}

#[test]
fn softap_setup_mode_grants_wifi_pta_coex_across_entry_scan_and_exit() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("host mock lock");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut boxed = Box::<WifiController<Esp32Chip, MockWifiMmioBus>>::new_uninit();
    let _ = WifiController::init_in_place(&mut boxed, bus);
    // SAFETY: `boxed` is fully initialized and stays at a fixed heap address.
    let mut ctrl_box = unsafe { boxed.assume_init() };
    let ctrl = &mut *ctrl_box;
    // SAFETY: `ctrl` heap allocation is never moved for the duration of this test.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init");

    ctrl.enter_ap_mode(ApConfig::for_setup_mac(STA_MAC, 1))
        .expect("enter_ap_mode");
    assert_eq!(
        ctrl.coex().state(),
        esp32_cam_wifi_mac::coex::CoexState::Connect,
        "SoftAP mode must assert Wi-Fi PTA grant so Beacons/ProbeResp do not hit TxHardwareError"
    );
    assert_ne!(
        ctrl.lmac().bus().reg(regs::COEX_PTA_SLOT_REG) & regs::COEX_PTA_SLOT_WIFI_FORCE,
        0,
        "COEX_PTA_SLOT_WIFI_FORCE must be asserted in SoftAP mode"
    );

    let mut discovered = [esp32_cam_wifi_mac::DiscoveredNetwork::empty();
        esp32_cam_wifi_mac::MAX_DISCOVERED_NETWORKS];
    let mut clock_ms = 1_000u64;
    let _ = ctrl
        .scan_nearby_networks(
            5,
            || {
                clock_ms += 6;
                clock_ms
            },
            || {},
            b"KlipperCam-Setup-D4EC",
            &mut discovered,
        )
        .expect("scan while SoftAP active");

    assert_eq!(
        ctrl.coex().state(),
        esp32_cam_wifi_mac::coex::CoexState::Connect,
        "Post-scan restore must keep CoexState::Connect while SoftAP remains active"
    );
    assert_ne!(
        ctrl.lmac().bus().reg(regs::COEX_PTA_SLOT_REG) & regs::COEX_PTA_SLOT_WIFI_FORCE,
        0,
        "COEX_PTA_SLOT_WIFI_FORCE must remain asserted after /scan refresh in SoftAP mode"
    );

    ctrl.exit_ap_mode();
    assert_eq!(
        ctrl.coex().state(),
        esp32_cam_wifi_mac::coex::CoexState::Idle,
        "Exiting SoftAP with STA disconnected must return CoexState to Idle"
    );
    ctrl.shutdown();
}

#[test]
fn softap_programs_and_clears_vif1_sta_mac_alongside_bssid_filter() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("host mock lock");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut boxed = Box::<WifiController<Esp32Chip, MockWifiMmioBus>>::new_uninit();
    let _ = WifiController::init_in_place(&mut boxed, bus);
    // SAFETY: `boxed` is fully initialized and stays at a fixed heap address.
    let mut ctrl_box = unsafe { boxed.assume_init() };
    let ctrl = &mut *ctrl_box;
    // SAFETY: `ctrl` heap allocation is never moved for the duration of this test.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init");

    ctrl.enter_ap_mode(ApConfig::for_setup_mac(AP_BSSID, 1))
        .expect("enter_ap_mode");

    let expected_low = u32::from_le_bytes([AP_BSSID[0], AP_BSSID[1], AP_BSSID[2], AP_BSSID[3]]);
    let expected_high = u32::from(AP_BSSID[4]) | (u32::from(AP_BSSID[5]) << 8);
    assert_eq!(
        ctrl.lmac().bus().reg(regs::sta_mac_low_reg(1)),
        expected_low,
        "VIF 1 STA_MAC[1] low word must match AP_BSSID for unicast Auth/Assoc Auto-ACK and TX ACK match"
    );
    assert_eq!(
        ctrl.lmac().bus().reg(regs::sta_mac_high_reg(1)) & 0xFFFF,
        expected_high,
        "VIF 1 STA_MAC[1] high word must match AP_BSSID"
    );
    assert_eq!(
        ctrl.lmac().bus().reg(regs::sta_mac_mask_low_reg(1)),
        0xFFFF_FFFF
    );
    assert_ne!(
        ctrl.lmac().bus().reg(regs::sta_mac_mask_high_ctrl_reg(1)) & regs::STA_MAC_BIT_ENABLE,
        0,
        "VIF 1 STA_MAC_BIT_ENABLE must be asserted while SoftAP is active"
    );
    assert_eq!(
        ctrl.lmac().bus().reg(regs::rx_policy_reg(1)) & regs::RX_POLICY_PROMISC_BYPASS,
        0,
        "VIF 1 RX_POLICY must clear promiscuous bypass matching wifi_set_rx_policy(AP)"
    );

    ctrl.exit_ap_mode();
    assert_eq!(
        ctrl.lmac().bus().reg(regs::sta_mac_mask_high_ctrl_reg(1)) & regs::STA_MAC_BIT_ENABLE,
        0,
        "Exiting SoftAP must disable VIF 1 STA_MAC[1]"
    );
    assert_eq!(
        ctrl.lmac().bus().reg(regs::bssid_mask_high_ctrl_reg(1)) & regs::BSSID_BIT_ENABLE,
        0,
        "Exiting SoftAP must disable VIF 1 BSSID_FILTER[1]"
    );
    ctrl.shutdown();
}

#[test]
fn softap_defaults_to_ht20_in_beacon_and_probe_response_on_20mhz_phy() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("host mock lock");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut boxed = Box::<WifiController<Esp32Chip, MockWifiMmioBus>>::new_uninit();
    let _ = WifiController::init_in_place(&mut boxed, bus);
    // SAFETY: `boxed` is fully initialized and stays at a fixed heap address.
    let mut ctrl_box = unsafe { boxed.assume_init() };
    let ctrl = &mut *ctrl_box;
    // SAFETY: `ctrl` heap allocation is never moved for the duration of this test.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init");

    ctrl.enter_ap_mode(ApConfig::for_setup_mac(STA_MAC, 1))
        .expect("enter_ap_mode");
    ctrl.poll(100).expect("emit initial SoftAP beacon");
    let bcn = read_tx_mpdu(ctrl);
    let bcn_info = esp32_cam_wifi_mac::frames_80211::parse_beacon_or_probe_resp(bcn, -40)
        .expect("parse SoftAP beacon");
    assert!(bcn_info.ht_capable);
    assert!(
        !bcn_info.ht_40mhz,
        "20 MHz SoftAP must not advertise HT40+ channel width in Beacons"
    );
    assert_eq!(format!("{:?}", bcn_info.ht_sec_offset), "None");

    let mut probe_req = [0u8; 64];
    let probe_len =
        esp32_cam_wifi_mac::frames_80211::build_probe_req(&mut probe_req, AP_CLIENT_MAC, None, 1)
            .expect("build wildcard probe req");
    ctrl.push_mock_rx_mpdu(&probe_req[..probe_len], -45)
        .expect("push probe req");
    ctrl.poll(150).expect("emit SoftAP probe response");
    let prb_resp = read_tx_mpdu(ctrl);
    let prb_info = esp32_cam_wifi_mac::frames_80211::parse_beacon_or_probe_resp(prb_resp, -40)
        .expect("parse SoftAP probe response");
    assert!(prb_info.ht_capable);
    assert!(
        !prb_info.ht_40mhz,
        "20 MHz SoftAP must not advertise HT40+ channel width in Probe Responses"
    );
    assert_eq!(format!("{:?}", prb_info.ht_sec_offset), "None");
    ctrl.shutdown();
}
