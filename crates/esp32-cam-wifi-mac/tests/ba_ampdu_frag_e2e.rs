//! End-to-end tests for 802.11n BlockAck RX reorder, 64-PN CCMP replay window, BAR/DELBA, and HW BA registers.

use core::pin::Pin;
use esp32_cam_wifi_mac::frames_80211::build_delba;
use esp32_cam_wifi_mac::frames_80211::parse_delba;
use esp32_cam_wifi_mac::phy_bridge::host_mock_reset;
use esp32_cam_wifi_mac::phy_bridge::host_mock_set_phy_enabled;
use esp32_cam_wifi_mac::phy_bridge::host_mock_snapshot;
use esp32_cam_wifi_mac::regs;
use esp32_cam_wifi_mac::DriverError;
use esp32_cam_wifi_mac::Esp32Chip;
use esp32_cam_wifi_mac::Esp32StaWifiDriver;
use esp32_cam_wifi_mac::LmacHal;
use esp32_cam_wifi_mac::MockWifiMmioBus;
use esp32_cam_wifi_mac::StaConnectConfig;
use esp32_cam_wifi_mac::StaError;
use esp32_cam_wifi_mac::StaState;
use esp32_cam_wifi_mac::WifiMmioBus;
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
use smoltcp::time::Instant;

const STA_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const BSSID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const SA: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
const SSID: &[u8] = b"BaTestNet";
const PASS: &[u8] = b"supersecretpsk";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
    // HT Capabilities (Tag 45, len 26) so `cand.ht_capable` is true.
    buf[pos] = 45;
    buf[pos + 1] = 26;
    buf[pos + 2] = 0x2C;
    buf[pos + 5] = 0xFF; // MCS0..7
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

fn build_assoc_resp(bssid: [u8; 6], sta: [u8; 6], aid: u16) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0x10;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[24] = 0x11;
    buf[25] = 0x04;
    buf[28..30].copy_from_slice(&(0xC000u16 | (aid & 0x3FFF)).to_le_bytes());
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
    let res = aes_wrap(&ptk.kek, &plain, &mut wrapped);
    assert!(res.is_ok(), "AES key wrap: {res:?}");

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

fn make_qos_ccmp_frame(
    tk: &[u8; 16],
    tid: u8,
    seq: u16,
    pn: u64,
    marker: u8,
) -> ([u8; 128], usize) {
    let mut hdr = [0u8; 26];
    hdr[0] = 0x88;
    hdr[1] = 0x42;
    hdr[4..10].copy_from_slice(&STA_MAC);
    hdr[10..16].copy_from_slice(&BSSID);
    hdr[16..22].copy_from_slice(&SA);
    hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    hdr[24] = tid & 0x0F;

    let pt = [
        0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, marker, seq as u8, 0xCA, 0xFE,
    ];
    let mut enc = [0u8; 128];
    let n_res = ccmp_encrypt_mpdu(tk, 0, pn, &hdr, &pt, &mut enc);
    assert!(n_res.is_ok(), "ccmp encrypt: {n_res:?}");
    let n = n_res.unwrap_or(0);
    (enc, n)
}

fn make_addba_req(tid: u8, win_size: u16, ssn: u16) -> [u8; 33] {
    let mut req = [0u8; 33];
    req[0] = 0xD0;
    req[4..10].copy_from_slice(&STA_MAC);
    req[10..16].copy_from_slice(&BSSID);
    req[16..22].copy_from_slice(&BSSID);
    req[24] = 3;
    req[25] = 0;
    req[26] = 1;
    let ba_param = ((win_size & 0x03FF) << 6) | (u16::from(tid & 0x0F) << 2) | 0x0002;
    req[27..29].copy_from_slice(&ba_param.to_le_bytes());
    req[31..33].copy_from_slice(&((ssn & 0x0FFF) << 4).to_le_bytes());
    req
}

fn make_bar(tid: u8, ssn: u16) -> [u8; 20] {
    let mut bar = [0u8; 20];
    bar[0] = 0x84;
    bar[4..10].copy_from_slice(&STA_MAC);
    bar[10..16].copy_from_slice(&BSSID);
    let bar_ctrl = u16::from(tid & 0x0F) << 12;
    bar[16..18].copy_from_slice(&bar_ctrl.to_le_bytes());
    bar[18..20].copy_from_slice(&((ssn & 0x0FFF) << 4).to_le_bytes());
    bar
}

#[test]
fn test_hw_rx_ba_scoreboard_registers() {
    let bus = MockWifiMmioBus::new();
    let mut lmac = LmacHal::new(bus);
    lmac.configure_hw_rx_ba_session(1, BSSID, 3, 100, 8, true)
        .expect("enable slot 1");

    let off = regs::MAC_RX_BA_SLOT_STRIDE;
    let ta_lo = lmac.bus().read_reg(regs::MAC_RX_BA_TA_LO_BASE_REG - off);
    let ta_hi = lmac
        .bus()
        .read_reg(regs::MAC_RX_BA_TA_HI_VIF_BASE_REG - off);
    let win_ssn = lmac.bus().read_reg(regs::MAC_RX_BA_WIN_SSN_BASE_REG - off);
    let ctrl = lmac.bus().read_reg(regs::MAC_RX_BA_CTRL_BASE_REG - off);
    assert_eq!(
        ta_lo,
        u32::from_le_bytes([BSSID[0], BSSID[1], BSSID[2], BSSID[3]])
    );
    assert_eq!(ta_hi, u32::from(BSSID[4]) | (u32::from(BSSID[5]) << 8));
    assert_eq!(win_ssn, (8u32 << 13) | 100u32);
    assert_eq!(ctrl, (3u32 << 12) | 0xC000_0005);

    lmac.configure_hw_rx_ba_session(1, BSSID, 3, 100, 8, false)
        .expect("disable slot 1");
    assert_eq!(lmac.bus().read_reg(regs::MAC_RX_BA_CTRL_BASE_REG - off), 0);
}

#[test]
fn test_review_focus_1_ba_reorder_and_ccmp_replay_e2e() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut pmk = [0u8; 32];
    pbkdf2_hmac_sha1(PASS, SSID, WPA2_PBKDF2_ITERS, &mut pmk).expect("pbkdf2");

    let mut rsn_buf = [0u8; 64];
    let rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_PSK,
        0,
        0,
        &mut rsn_buf,
    )
    .expect("rsn ie");
    let ap_rsn = &rsn_buf[..rsn_len];

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    let mut driver = Box::pin(Esp32StaWifiDriver::new(bus));
    // SAFETY: `driver` is heap-pinned for the duration of this test.
    let driver_ref = unsafe { driver.as_mut().get_unchecked_mut() };
    // SAFETY: `driver_ref` points to the heap-pinned `driver` and is never moved.
    let _ = unsafe { Pin::new_unchecked(&mut *driver_ref) }
        .init_pinned(Some(STA_MAC))
        .expect("init");
    let cfg = StaConnectConfig::from_slices(SSID, PASS, None, -90).expect("cfg");
    driver_ref.connect(cfg, 100).expect("connect");

    let (bcn, bcn_len) = build_ht_rsn_beacon(BSSID, SSID, 6, ap_rsn);
    let mut now = 100u64;
    for _ in 0..14 {
        now += 115;
        if host_mock_snapshot().channel == 6 {
            driver_ref
                .push_mock_rx_mpdu(&bcn[..bcn_len], -50)
                .expect("push bcn");
        }
        driver_ref.poll(now).expect("scan poll");
        if driver_ref.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(driver_ref.state(), StaState::AuthWait);

    now += 10;
    driver_ref
        .push_mock_rx_mpdu(&build_auth_resp(BSSID, STA_MAC), -50)
        .expect("auth resp");
    driver_ref.poll(now).expect("poll auth");
    assert_eq!(driver_ref.state(), StaState::AssocWait);

    now += 10;
    driver_ref
        .push_mock_rx_mpdu(&build_assoc_resp(BSSID, STA_MAC, 1), -50)
        .expect("assoc resp");
    driver_ref.poll(now).expect("poll assoc");
    assert_eq!(driver_ref.state(), StaState::FourWayWait);

    let anonce = [0xA1u8; 32];
    let (m1, m1_len) = build_eapol_m1(&anonce, 1);
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(BSSID, STA_MAC, 10, &m1[..m1_len]);
    now += 10;
    driver_ref
        .push_mock_rx_mpdu(&m1_mpdu[..m1_mpdu_len], -50)
        .expect("push M1");
    driver_ref.poll(now).expect("poll M1");

    let m2_len = driver_ref.tx_slot().desc().payload_len() as usize - 4;
    let m2_buf = driver_ref.tx_slot().try_buffer_slice();
    assert!(m2_buf.is_some(), "tx slot reclaimed");
    let m2_mpdu = m2_buf.unwrap_or(&[])[..m2_len].to_vec();
    let snonce: [u8; 32] = m2_mpdu[24 + 8 + 17..24 + 8 + 49]
        .try_into()
        .expect("snonce");
    let ptk = wpa_pmk_to_ptk(
        &pmk,
        b"Pairwise key expansion",
        &STA_MAC,
        &BSSID,
        &snonce,
        &anonce,
        false,
    );
    let gtk = [0x99u8; 16];
    let (m3, m3_len) = build_eapol_m3(&anonce, 2, ap_rsn, &gtk, &ptk);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(BSSID, STA_MAC, 11, &m3[..m3_len]);
    now += 10;
    driver_ref
        .push_mock_rx_mpdu(&m3_mpdu[..m3_mpdu_len], -50)
        .expect("push M3");
    driver_ref.poll(now).expect("poll M3");
    assert_eq!(driver_ref.state(), StaState::Connected);

    // 1. Negotiate ADDBA (win_size = 8, ssn = 100)
    now += 10;
    let addba = make_addba_req(0, 8, 100);
    driver_ref.push_mock_rx_mpdu(&addba, -45).expect("addba");
    driver_ref.poll(now).expect("poll addba");

    let mut delivered = [0u8; 8];
    let mut d_cnt = 0usize;
    let drain = |drv: &mut Esp32StaWifiDriver<Esp32Chip, MockWifiMmioBus>,
                 del: &mut [u8; 8],
                 cnt: &mut usize,
                 t: u64| {
        while let Some((rx_tok, _)) = drv.receive(Instant::from_millis(t as i64)) {
            rx_tok.consume(|buf| {
                del[*cnt] = buf[14];
                *cnt += 1;
            });
        }
    };

    // 2. Seq 100 (PN 10) delivers immediately
    let (f100, n100) = make_qos_ccmp_frame(&ptk.tk, 0, 100, 10, 0xA0);
    now += 5;
    driver_ref
        .push_mock_rx_mpdu(&f100[..n100], -45)
        .expect("f100");
    driver_ref.poll(now).expect("poll f100");
    drain(driver_ref, &mut delivered, &mut d_cnt, now);
    assert_eq!(&delivered[..d_cnt], &[0xA0]);

    // 3. Seq 102 (PN 12) buffers until Seq 101 arrives
    let (f102, n102) = make_qos_ccmp_frame(&ptk.tk, 0, 102, 12, 0xA2);
    now += 5;
    driver_ref
        .push_mock_rx_mpdu(&f102[..n102], -45)
        .expect("f102");
    driver_ref.poll(now).expect("poll f102");
    drain(driver_ref, &mut delivered, &mut d_cnt, now);
    assert_eq!(d_cnt, 1);

    // 4. Retransmitted Seq 101 (PN 11) passes CcmpReplayWindow64; delivers 101 then 102 in order
    let (f101, n101) = make_qos_ccmp_frame(&ptk.tk, 0, 101, 11, 0xA1);
    now += 5;
    driver_ref
        .push_mock_rx_mpdu(&f101[..n101], -45)
        .expect("f101");
    driver_ref.poll(now).expect("poll f101");
    drain(driver_ref, &mut delivered, &mut d_cnt, now);
    assert_eq!(&delivered[..d_cnt], &[0xA0, 0xA1, 0xA2]);

    // Duplicate PN 11 must fail with ReplayDetected
    now += 1;
    assert_eq!(
        driver_ref.push_mock_rx_mpdu(&f101[..n101], -45),
        Err(DriverError::Sta(StaError::ReplayDetected))
    );

    // 5. Seq 105 (PN 13), BAR(ssn=104), then 100ms stall flushes aged gap cleanly
    let (f105, n105) = make_qos_ccmp_frame(&ptk.tk, 0, 105, 13, 0xA5);
    now += 10;
    driver_ref
        .push_mock_rx_mpdu(&f105[..n105], -45)
        .expect("f105");
    driver_ref.poll(now).expect("poll f105");

    now += 5;
    let bar = make_bar(0, 104);
    driver_ref.push_mock_rx_mpdu(&bar, -45).expect("bar");
    driver_ref.poll(now).expect("poll bar");

    now += 110;
    driver_ref.poll(now).expect("poll 100ms stall");
    drain(driver_ref, &mut delivered, &mut d_cnt, now);
    assert_eq!(&delivered[..d_cnt], &[0xA0, 0xA1, 0xA2, 0xA5]);

    // 6. DELBA roundtrip & teardown
    let mut delba_buf = [0u8; 64];
    let dlen =
        build_delba(&mut delba_buf, STA_MAC, BSSID, BSSID, 0, false, 37, 1).expect("build delba");
    assert_eq!(
        parse_delba(&delba_buf[..dlen]).expect("parse delba"),
        (0, false, 37)
    );
    now += 5;
    driver_ref
        .push_mock_rx_mpdu(&delba_buf[..dlen], -45)
        .expect("delba");
    driver_ref.poll(now).expect("poll delba");
}
