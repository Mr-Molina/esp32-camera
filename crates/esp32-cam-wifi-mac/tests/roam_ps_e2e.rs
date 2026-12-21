//! End-to-end tests for STA Modem Sleep (PowerSaveMode::Minimum/Maximum, DTIM, PS-Poll, U-APSD)
//! and roaming/SoftAP power-save lifecycles.

use core::pin::Pin;
use esp32_cam_wifi_mac::frames_80211::parse_80211_header;
use esp32_cam_wifi_mac::frames_80211::PowerSaveMode;
use esp32_cam_wifi_mac::phy_bridge::host_mock_reset;
use esp32_cam_wifi_mac::phy_bridge::host_mock_set_phy_enabled;
use esp32_cam_wifi_mac::phy_bridge::host_mock_snapshot;
use esp32_cam_wifi_mac::regs;
use esp32_cam_wifi_mac::MockWifiMmioBus;
use esp32_cam_wifi_mac::StaConnectConfig;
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
const AP_BSSID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER_MAC: [u8; 6] = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];
const SSID: &[u8] = b"SleepNet";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn set_mock_tsf_us(ctrl: &mut WifiController<Esp32Chip, MockWifiMmioBus>, tsf_us: u64) {
    ctrl.lmac_mut()
        .bus_mut()
        .set_reg(regs::TSF_LO_REG, tsf_us as u32);
    ctrl.lmac_mut()
        .bus_mut()
        .set_reg(regs::TSF_HI_REG, (tsf_us >> 32) as u32);
}

fn read_tx_mpdu(ctrl: &WifiController<Esp32Chip, MockWifiMmioBus>) -> &[u8] {
    let frame_len = ctrl.tx_slot().desc().payload_len() as usize;
    assert!(frame_len >= 4, "TX DMA frame must include 4-byte FCS");
    let mpdu_len = frame_len - 4;
    let buf = ctrl.tx_slot().try_buffer_slice();
    assert!(buf.is_some(), "tx slot reclaimed");
    &buf.unwrap_or(&[])[..mpdu_len]
}

fn build_beacon_with_tim(
    bssid: [u8; 6],
    ssid: &[u8],
    ch: u8,
    rsn: &[u8],
    tsf_us: u64,
    beacon_interval_tu: u16,
    tim: Option<(u8, u8, bool, u16)>,
) -> ([u8; 160], usize) {
    let mut buf = [0u8; 160];
    buf[0] = 0x80;
    buf[1] = 0x00;
    buf[4..10].fill(0xFF);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[24..32].copy_from_slice(&tsf_us.to_le_bytes());
    buf[32..34].copy_from_slice(&beacon_interval_tu.to_le_bytes());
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
    if let Some((dtim_count, dtim_period, bcast, aid_if_set)) = tim {
        buf[pos] = 0x05;
        buf[pos + 1] = 0x04;
        buf[pos + 2] = dtim_count;
        buf[pos + 3] = dtim_period;
        buf[pos + 4] = if bcast { 0x01 } else { 0x00 };
        buf[pos + 5] = if aid_if_set > 0 && aid_if_set < 8 {
            1u8 << aid_if_set
        } else {
            0x00
        };
        pos += 6;
    }
    (buf, pos)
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

fn build_assoc_resp(bssid: [u8; 6], sta: [u8; 6], aid: u16) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0x10;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[24] = 0x11;
    buf[25] = 0x04;
    buf[28..30].copy_from_slice(&(aid | 0xC000).to_le_bytes());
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

fn wrap_fromds_ccmp_more_data(
    addrs: ([u8; 6], [u8; 6], [u8; 6]),
    seq: u16,
    more_data: bool,
    key: &[u8; 16],
    key_id: u8,
    pn: u64,
    ip_payload: &[u8],
) -> ([u8; 256], usize) {
    let (da, bssid, sa) = addrs;
    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x42 | if more_data { 0x20 } else { 0x00 };
    hdr[4..10].copy_from_slice(&da);
    hdr[10..16].copy_from_slice(&bssid);
    hdr[16..22].copy_from_slice(&sa);
    hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let mut llc = [0u8; 128];
    llc[0..8].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
    let pt_len = 8 + ip_payload.len();
    llc[8..pt_len].copy_from_slice(ip_payload);

    let mut out = [0u8; 256];
    let len_res = ccmp_encrypt_mpdu(key, key_id, pn, &hdr, &llc[..pt_len], &mut out);
    assert!(len_res.is_ok(), "CCMP encrypt: {len_res:?}");
    let len = len_res.unwrap_or(0);
    (out, len)
}

fn associate_wpa2_sta(
    ctrl: &mut WifiController<Esp32Chip, MockWifiMmioBus>,
    now: &mut u64,
) -> (Ptk, [u8; 16], [u8; 32], usize) {
    let mut pmk = [0u8; 32];
    let pmk_res = pbkdf2_hmac_sha1(b"supersecretpsk", SSID, WPA2_PBKDF2_ITERS, &mut pmk);
    assert!(pmk_res.is_ok(), "PMK: {pmk_res:?}");

    let mut ap_rsn = [0u8; 32];
    let ap_rsn_res = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_PSK,
        0,
        0,
        &mut ap_rsn,
    );
    assert!(ap_rsn_res.is_ok(), "RSN IE: {ap_rsn_res:?}");
    let ap_rsn_len = ap_rsn_res.unwrap_or(0);

    let cfg = match StaConnectConfig::from_slices(SSID, b"supersecretpsk", None, -90) {
        Ok(cfg) => cfg,
        Err(e) => {
            let msg = format!("cfg: {e:?}");
            assert!(msg.is_empty(), "{msg}");
            loop {
                std::thread::yield_now();
            }
        }
    };
    let conn_res = ctrl.connect(cfg, *now);
    assert!(conn_res.is_ok(), "start connect: {conn_res:?}");

    let (bcn, bcn_len) =
        build_beacon_with_tim(AP_BSSID, SSID, 1, &ap_rsn[..ap_rsn_len], 0, 100, None);
    for step in 0..15 {
        if step == 0 {
            let bcn_res = ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -50);
            assert!(bcn_res.is_ok(), "beacon: {bcn_res:?}");
        }
        *now += 150;
        let scan_res = ctrl.poll(*now);
        assert!(scan_res.is_ok(), "scan poll: {scan_res:?}");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);

    let auth_rx_res = ctrl.push_mock_rx_mpdu(&build_auth_resp(AP_BSSID, STA_MAC), -50);
    assert!(auth_rx_res.is_ok(), "auth resp: {auth_rx_res:?}");
    let auth_poll_res = ctrl.poll(*now);
    assert!(auth_poll_res.is_ok(), "poll auth: {auth_poll_res:?}");
    assert_eq!(ctrl.state(), StaState::AssocWait);

    let assoc_rx_res = ctrl.push_mock_rx_mpdu(&build_assoc_resp(AP_BSSID, STA_MAC, 1), -50);
    assert!(assoc_rx_res.is_ok(), "assoc resp: {assoc_rx_res:?}");
    let assoc_poll_res = ctrl.poll(*now);
    assert!(assoc_poll_res.is_ok(), "poll assoc: {assoc_poll_res:?}");
    assert_eq!(ctrl.state(), StaState::FourWayWait);

    let anonce = [0xAAu8; 32];
    let (m1, m1_len) = build_eapol_m1(&anonce, 1);
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 1, &m1[..m1_len]);
    let m1_rx_res = ctrl.push_mock_rx_mpdu(&m1_mpdu[..m1_mpdu_len], -50);
    assert!(m1_rx_res.is_ok(), "M1: {m1_rx_res:?}");
    *now += 10;
    let m1_poll_res = ctrl.poll(*now);
    assert!(m1_poll_res.is_ok(), "poll M1: {m1_poll_res:?}");

    let m2_mpdu = read_tx_mpdu(ctrl);
    let m2_parsed = match parse_80211_header(m2_mpdu) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("parse M2: {e:?}");
            assert!(msg.is_empty(), "{msg}");
            loop {
                std::thread::yield_now();
            }
        }
    };
    let snonce_res: Result<[u8; 32], _> = m2_parsed.payload[25..57].try_into();
    assert!(snonce_res.is_ok(), "snonce: {snonce_res:?}");
    let snonce = snonce_res.unwrap_or([0u8; 32]);
    let ptk = wpa_pmk_to_ptk(
        &pmk,
        b"Pairwise key expansion",
        &STA_MAC,
        &AP_BSSID,
        &snonce,
        &anonce,
        false,
    );

    let gtk = [0x55u8; 16];
    let (m3, m3_len) = build_eapol_m3(&anonce, 2, &ap_rsn[..ap_rsn_len], &gtk, 1, &ptk);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 2, &m3[..m3_len]);
    let m3_rx_res = ctrl.push_mock_rx_mpdu(&m3_mpdu[..m3_mpdu_len], -50);
    assert!(m3_rx_res.is_ok(), "M3: {m3_rx_res:?}");
    *now += 10;
    let m3_poll_res = ctrl.poll(*now);
    assert!(m3_poll_res.is_ok(), "poll M3: {m3_poll_res:?}");
    assert_eq!(ctrl.state(), StaState::Connected);

    (ptk, gtk, ap_rsn, ap_rsn_len)
}

#[test]
fn modem_sleep_minimum_null_data_pm1_tbtt_wake_dtim_bcast_and_ps_poll() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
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

    let mut now = 1_000u64;
    let (ptk, gtk, ap_rsn, ap_rsn_len) = associate_wpa2_sta(ctrl, &mut now);
    set_mock_tsf_us(ctrl, 10_000);

    // Enable Minimum power save mode.
    ctrl.set_power_save_mode(PowerSaveMode::Minimum);
    // Advance past active traffic hold so STA enters sleep.
    now += 100;
    ctrl.poll(now).expect("poll enter sleep");

    // Assert STA transmitted Null-Data (PM=1) before disabling RX.
    let null_pm1 = read_tx_mpdu(ctrl);
    assert_eq!(null_pm1[0], 0x48, "expected Null-Data subtype");
    assert_eq!(null_pm1[1] & 0x10, 0x10, "expected PM=1 bit set");
    assert!(
        !host_mock_snapshot().rx_enabled,
        "phy_disable_rx() must be called after Null-Data(PM=1) ACK"
    );

    let armed_tbtt = ctrl
        .lmac()
        .tbtt_target_tsf_us()
        .expect("TBTT wake timer must be armed");
    assert!(
        armed_tbtt > 10_000,
        "armed TBTT wake target must be in the future"
    );

    // Advance TSF to armed wake time (2 ms before TBTT) and poll -> RX re-enabled.
    set_mock_tsf_us(ctrl, armed_tbtt);
    now += 100;
    ctrl.poll(now).expect("poll tbtt wakeup");
    assert!(
        host_mock_snapshot().rx_enabled,
        "phy_enable_rx() must be called on TBTT wakeup"
    );

    // 1. DTIM broadcast burst: beacon with dtim_count=0, dtim_period=2, bcast=true.
    let beacon_tsf = armed_tbtt + 2_000;
    set_mock_tsf_us(ctrl, beacon_tsf);
    let (dtim_bcn, dtim_bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        SSID,
        1,
        &ap_rsn[..ap_rsn_len],
        beacon_tsf,
        100,
        Some((0, 2, true, 0)),
    );
    ctrl.push_mock_rx_mpdu(&dtim_bcn[..dtim_bcn_len], -50)
        .expect("dtim beacon");
    now += 2;
    ctrl.poll(now).expect("poll dtim beacon");
    assert!(
        host_mock_snapshot().rx_enabled,
        "STA must stay awake for DTIM multicast burst"
    );

    // Multicast frame 1 with More Data = 1 -> stay awake.
    let (mcast1, mcast1_len) = wrap_fromds_ccmp_more_data(
        ([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], AP_BSSID, PEER_MAC),
        10,
        true,
        &gtk,
        1,
        1,
        b"MCAST1",
    );
    ctrl.push_mock_rx_mpdu(&mcast1[..mcast1_len], -50)
        .expect("mcast1");
    now += 1;
    ctrl.poll(now).expect("poll mcast1");
    assert!(
        host_mock_snapshot().rx_enabled,
        "STA must stay awake while More Data == 1 on DTIM multicast"
    );

    // Multicast frame 2 with More Data = 0 -> return to sleep.
    let (mcast2, mcast2_len) = wrap_fromds_ccmp_more_data(
        ([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], AP_BSSID, PEER_MAC),
        11,
        false,
        &gtk,
        1,
        2,
        b"MCAST2",
    );
    ctrl.push_mock_rx_mpdu(&mcast2[..mcast2_len], -50)
        .expect("mcast2");
    now += 1;
    ctrl.poll(now).expect("poll mcast2");
    assert!(
        !host_mock_snapshot().rx_enabled,
        "STA must return to sleep after DTIM More Data == 0"
    );

    // 2. Next TBTT wakeup -> TIM unicast buffered for AID 1 -> PS-Poll loop until More Data == 0.
    let next_wake = ctrl.lmac().tbtt_target_tsf_us().expect("next TBTT armed");
    set_mock_tsf_us(ctrl, next_wake);
    now += 100;
    ctrl.poll(now).expect("poll wake 2");
    assert!(host_mock_snapshot().rx_enabled);

    let bcn2_tsf = next_wake + 2_000;
    set_mock_tsf_us(ctrl, bcn2_tsf);
    let (ucast_bcn, ucast_bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        SSID,
        1,
        &ap_rsn[..ap_rsn_len],
        bcn2_tsf,
        100,
        Some((1, 2, false, 1)),
    );
    ctrl.push_mock_rx_mpdu(&ucast_bcn[..ucast_bcn_len], -50)
        .expect("unicast tim beacon");
    now += 2;
    ctrl.poll(now).expect("poll unicast tim");

    let ps_poll_1 = read_tx_mpdu(ctrl);
    assert_eq!(ps_poll_1[0], 0xA4, "expected PS-Poll control frame");
    assert_eq!(ps_poll_1[1] & 0x10, 0x10, "PS-Poll must have PM=1");

    // Unicast frame 1 with More Data = 1 -> STA sends second PS-Poll.
    let (uc1, uc1_len) = wrap_fromds_ccmp_more_data(
        (STA_MAC, AP_BSSID, PEER_MAC),
        20,
        true,
        &ptk.tk,
        0,
        1,
        b"UCAST1",
    );
    ctrl.push_mock_rx_mpdu(&uc1[..uc1_len], -50).expect("uc1");
    now += 1;
    ctrl.poll(now).expect("poll uc1");
    assert!(host_mock_snapshot().rx_enabled);
    let ps_poll_2 = read_tx_mpdu(ctrl);
    assert_eq!(
        ps_poll_2[0], 0xA4,
        "STA must loop PS-Poll when More Data == 1"
    );

    // Unicast frame 2 with More Data = 0 -> STA returns to sleep.
    let (uc2, uc2_len) = wrap_fromds_ccmp_more_data(
        (STA_MAC, AP_BSSID, PEER_MAC),
        21,
        false,
        &ptk.tk,
        0,
        2,
        b"UCAST2",
    );
    ctrl.push_mock_rx_mpdu(&uc2[..uc2_len], -50).expect("uc2");
    now += 1;
    ctrl.poll(now).expect("poll uc2");
    assert!(
        !host_mock_snapshot().rx_enabled,
        "STA must return to sleep after unicast More Data == 0"
    );

    // Drain RX frames on StaNetDevice to confirm delivery.
    let mut rx_count = 0usize;
    {
        let (mut dev, _ap_dev) = ctrl.split_devices();
        while let Some((rx, _tx)) = dev.receive(Instant::from_millis(now as i64)) {
            rx.consume(|buf| {
                assert!(!buf.is_empty());
                rx_count += 1;
            });
        }
    }
    assert_eq!(rx_count, 4, "expected 2 multicast + 2 unicast frames");

    // 3. Outgoing TX while sleeping wakes PHY and sends Null-Data(PM=0).
    {
        let (mut dev, _ap_dev) = ctrl.split_devices();
        let tx_tok = dev
            .transmit(Instant::from_millis(now as i64))
            .expect("tx token");
        tx_tok.consume(42, |buf| {
            buf[0..6].copy_from_slice(&PEER_MAC);
            buf[6..12].copy_from_slice(&STA_MAC);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
        });
    }
    now += 1;
    ctrl.poll(now).expect("poll tx wakeup");
    assert!(
        host_mock_snapshot().rx_enabled,
        "TX while sleeping must wake PHY"
    );

    ctrl.shutdown();
}

#[test]
fn modem_sleep_maximum_listen_interval_and_uapsd_trigger() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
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

    let mut now = 1_000u64;
    let (ptk, _gtk, ap_rsn, ap_rsn_len) = associate_wpa2_sta(ctrl, &mut now);
    set_mock_tsf_us(ctrl, 0);

    // Configure Maximum power save with listen_interval = 3 and U-APSD AC_VO (mask 0x01).
    ctrl.set_power_save_mode(PowerSaveMode::Maximum);
    ctrl.set_ps_listen_interval(3);
    ctrl.set_uapsd_ac_mask(0x01);

    now += 100;
    ctrl.poll(now).expect("poll max sleep");
    let null_pm1 = read_tx_mpdu(ctrl);
    assert_eq!(null_pm1[0], 0x48);
    assert_eq!(null_pm1[1] & 0x10, 0x10);
    assert!(!host_mock_snapshot().rx_enabled);

    // Wake target in Maximum mode with listen_interval=3 should be ~3 * 102_400 - 2_000 = 305_200 us.
    let armed_tbtt = ctrl.lmac().tbtt_target_tsf_us().expect("armed TBTT");
    assert_eq!(armed_tbtt, 3 * 102_400 - 2_000);

    set_mock_tsf_us(ctrl, armed_tbtt);
    now += 300;
    ctrl.poll(now).expect("poll wake");
    assert!(host_mock_snapshot().rx_enabled);

    // Beacon with unicast buffered -> U-APSD enabled -> QoS Null-Data (PM=1, subtype 0xC8) trigger!
    let bcn_tsf = armed_tbtt + 2_000;
    set_mock_tsf_us(ctrl, bcn_tsf);
    let (bcn, bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        SSID,
        1,
        &ap_rsn[..ap_rsn_len],
        bcn_tsf,
        100,
        Some((0, 3, false, 1)),
    );
    ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -50)
        .expect("beacon");
    now += 2;
    ctrl.poll(now).expect("poll uapsd trigger");

    let trigger = read_tx_mpdu(ctrl);
    assert_eq!(
        trigger[0], 0xC8,
        "U-APSD trigger must be QoS Null-Data (FC0=0xC8)"
    );
    assert_eq!(trigger[1] & 0x10, 0x10, "U-APSD trigger must have PM=1");
    assert_eq!(
        trigger[24] & 0x0F,
        6,
        "AC_VO U-APSD trigger must carry TID 6"
    );

    // Deliver unicast frame with More Data = 0 -> return to sleep.
    let (uc, uc_len) = wrap_fromds_ccmp_more_data(
        (STA_MAC, AP_BSSID, PEER_MAC),
        30,
        false,
        &ptk.tk,
        0,
        1,
        b"UAPSD_DATA",
    );
    ctrl.push_mock_rx_mpdu(&uc[..uc_len], -50).expect("uc");
    now += 1;
    ctrl.poll(now).expect("poll uc");
    assert!(!host_mock_snapshot().rx_enabled);

    ctrl.shutdown();
}

const PHONE_MAC: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
const SOFTAP_PASS: &[u8] = b"supersecretpsk";

fn build_ap_open_auth(bssid: [u8; 6], sta: [u8; 6], seq: u16) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&bssid);
    buf[10..16].copy_from_slice(&sta);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[26..28].copy_from_slice(&1u16.to_le_bytes());
    buf
}

fn build_ap_assoc_req_rsn(
    bssid: [u8; 6],
    sta: [u8; 6],
    ssid: &[u8],
    rsn_ie: &[u8],
    seq: u16,
) -> ([u8; 160], usize) {
    let mut buf = [0u8; 160];
    buf[0] = 0x00;
    buf[4..10].copy_from_slice(&bssid);
    buf[10..16].copy_from_slice(&sta);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..26].copy_from_slice(&0x0411u16.to_le_bytes());
    buf[26..28].copy_from_slice(&10u16.to_le_bytes());
    let mut pos = 28;
    assert!(ssid.len() <= 32, "SSID exceeds 32-byte 802.11 maximum");
    assert!(
        pos + 2 + ssid.len() + rsn_ie.len() <= buf.len(),
        "assoc req frame exceeds buffer"
    );
    buf[pos] = 0x00;
    buf[pos + 1] = ssid.len() as u8;
    buf[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();
    buf[pos..pos + rsn_ie.len()].copy_from_slice(rsn_ie);
    pos += rsn_ie.len();
    (buf, pos)
}

fn build_tods_eapol(bssid: [u8; 6], sta: [u8; 6], seq: u16, eapol: &[u8]) -> ([u8; 256], usize) {
    let mut buf = [0u8; 256];
    buf[0] = 0x08;
    buf[1] = 0x01;
    buf[4..10].copy_from_slice(&bssid);
    buf[10..16].copy_from_slice(&sta);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
    assert!(
        32 + eapol.len() <= buf.len(),
        "EAPOL frame exceeds 256-byte buffer"
    );
    let total = 32 + eapol.len();
    buf[32..total].copy_from_slice(eapol);
    (buf, total)
}

fn build_null_data_pm(bssid: [u8; 6], sta: [u8; 6], seq: u16, pm: bool) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[0] = 0x48;
    buf[1] = 0x01 | if pm { 0x10 } else { 0x00 };
    buf[4..10].copy_from_slice(&bssid);
    buf[10..16].copy_from_slice(&sta);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf
}

fn build_ccmp_null_data_pm(
    bssid: [u8; 6],
    sta: [u8; 6],
    seq: u16,
    pm: bool,
    tk: &[u8; 16],
    pn: u64,
) -> ([u8; 64], usize) {
    let mut hdr = build_null_data_pm(bssid, sta, seq, pm);
    hdr[1] |= 0x40;
    let mut out = [0u8; 64];
    let len_res = ccmp_encrypt_mpdu(tk, 0, pn, &hdr, &[], &mut out);
    assert!(len_res.is_ok(), "CCMP encrypt null data: {len_res:?}");
    let len = len_res.unwrap_or(0);
    (out, len)
}

fn build_eth_frame_bytes(
    da: [u8; 6],
    sa: [u8; 6],
    ethertype: u16,
    payload: &[u8],
) -> ([u8; 128], usize) {
    let mut eth = [0u8; 128];
    eth[0..6].copy_from_slice(&da);
    eth[6..12].copy_from_slice(&sa);
    eth[12..14].copy_from_slice(&ethertype.to_be_bytes());
    let total = 14 + payload.len();
    eth[14..total].copy_from_slice(payload);
    (eth, total)
}

fn build_phone_eapol_m2_and_ptk(
    bssid: [u8; 6],
    sta: [u8; 6],
    m1_mpdu: &[u8],
    sta_rsn: &[u8],
) -> (Ptk, [u8; 160], usize) {
    let m1_eapol = &m1_mpdu[32..];
    let mut replay = [0u8; 8];
    replay.copy_from_slice(&m1_eapol[9..17]);
    let mut anonce = [0u8; 32];
    anonce.copy_from_slice(&m1_eapol[17..49]);
    let snonce = [0x33u8; 32];

    let mut pmk = [0u8; 32];
    let pmk_res = pbkdf2_hmac_sha1(SOFTAP_PASS, SSID, WPA2_PBKDF2_ITERS, &mut pmk);
    assert!(pmk_res.is_ok(), "PMK: {pmk_res:?}");
    let ptk = wpa_pmk_to_ptk(
        &pmk,
        b"Pairwise key expansion",
        &bssid,
        &sta,
        &anonce,
        &snonce,
        false,
    );

    let total = 99 + sta_rsn.len();
    let mut eapol = [0u8; 160];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&((total - 4) as u16).to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x010Au16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(&replay);
    eapol[17..49].copy_from_slice(&snonce);
    eapol[97..99].copy_from_slice(&(sta_rsn.len() as u16).to_be_bytes());
    eapol[99..total].copy_from_slice(sta_rsn);
    let mic = hmac_sha1_vector(&ptk.kck, &[&eapol[..total]]);
    eapol[81..97].copy_from_slice(&mic[..16]);
    (ptk, eapol, total)
}

fn build_phone_eapol_m4(ptk: &Ptk, m3_mpdu: &[u8]) -> ([u8; 99], usize) {
    let m3_eapol = &m3_mpdu[32..];
    let mut eapol = [0u8; 99];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x030Au16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(&m3_eapol[9..17]);
    let mic = hmac_sha1_vector(&ptk.kck, &[&eapol[..99]]);
    eapol[81..97].copy_from_slice(&mic[..16]);
    (eapol, 99)
}

fn find_tim_ie_bytes(beacon_mpdu: &[u8]) -> Option<&[u8]> {
    let mut pos = 36usize;
    while pos + 2 <= beacon_mpdu.len() {
        let id = beacon_mpdu[pos];
        let len = beacon_mpdu[pos + 1] as usize;
        let end = pos + 2 + len;
        if end > beacon_mpdu.len() {
            return None;
        }
        if id == 5 {
            return Some(&beacon_mpdu[pos..end]);
        }
        pos = end;
    }
    None
}

#[test]
fn softap_client_power_save_e2e() {
    let _lock = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;

    let mut ctrl_storage = Box::new(WifiController::new(bus));
    let ctrl = &mut *ctrl_storage;
    // SAFETY: `ctrl` lives inside `ctrl_storage` on the heap for the entire test and is not moved.
    let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init");

    let ap_cfg = esp32_cam_wifi_mac::ApConfig::new_wpa2(AP_BSSID, SSID, SOFTAP_PASS, 1);
    ctrl.enter_ap_mode(ap_cfg).expect("enter_ap_mode");
    let mut now = 1_000u64;
    ctrl.poll(now).expect("initial beacon");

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

    // Associate phone STA (AID = 1) and complete WPA2 4-way handshake.
    let auth = build_ap_open_auth(AP_BSSID, PHONE_MAC, 1);
    ctrl.push_mock_rx_mpdu(&auth, -40).expect("push auth");
    now += 5;
    ctrl.poll(now).expect("poll auth");

    let (assoc, assoc_len) = build_ap_assoc_req_rsn(AP_BSSID, PHONE_MAC, SSID, ap_rsn, 2);
    ctrl.push_mock_rx_mpdu(&assoc[..assoc_len], -40)
        .expect("push assoc");
    now += 5;
    ctrl.poll(now).expect("poll assoc");

    let m1_mpdu = read_tx_mpdu(ctrl).to_vec();
    let (ptk, m2_eapol, m2_len) =
        build_phone_eapol_m2_and_ptk(AP_BSSID, PHONE_MAC, &m1_mpdu, ap_rsn);
    let (m2_mpdu, m2_mpdu_len) = build_tods_eapol(AP_BSSID, PHONE_MAC, 3, &m2_eapol[..m2_len]);
    ctrl.push_mock_rx_mpdu(&m2_mpdu[..m2_mpdu_len], -40)
        .expect("push m2");
    now += 5;
    ctrl.poll(now).expect("poll m2");

    let m3_mpdu = read_tx_mpdu(ctrl).to_vec();
    let (m4_eapol, m4_len) = build_phone_eapol_m4(&ptk, &m3_mpdu);
    let (m4_mpdu, m4_mpdu_len) = build_tods_eapol(AP_BSSID, PHONE_MAC, 4, &m4_eapol[..m4_len]);
    ctrl.push_mock_rx_mpdu(&m4_mpdu[..m4_mpdu_len], -40)
        .expect("push m4");
    now += 5;
    ctrl.poll(now).expect("poll m4");

    // Phone enters power-save sleep via CCMP-encrypted Null-Data (PM=1).
    let (null_pm1, null_pm1_len) =
        build_ccmp_null_data_pm(AP_BSSID, PHONE_MAC, 5, true, &ptk.tk, 1);
    ctrl.push_mock_rx_mpdu(&null_pm1[..null_pm1_len], -40)
        .expect("push null pm=1");
    now += 5;
    ctrl.poll(now).expect("poll null pm=1");

    // Queue 2 unicast frames + 1 ARP broadcast on ApNetDevice; zero frames may TX while sleeping.
    let writes_before = ctrl.lmac().bus().write_count;
    {
        let (_sta_dev, mut ap_dev) = ctrl.split_devices();
        let (eth1, eth1_len) = build_eth_frame_bytes(PHONE_MAC, AP_BSSID, 0x0800, b"uni-1");
        ap_dev
            .transmit(Instant::from_millis(now as i64))
            .expect("tx tok 1")
            .consume(eth1_len, |b| b.copy_from_slice(&eth1[..eth1_len]));

        let (eth2, eth2_len) = build_eth_frame_bytes(PHONE_MAC, AP_BSSID, 0x0800, b"uni-2");
        ap_dev
            .transmit(Instant::from_millis(now as i64))
            .expect("tx tok 2")
            .consume(eth2_len, |b| b.copy_from_slice(&eth2[..eth2_len]));

        let (arp, arp_len) = build_eth_frame_bytes([0xFF; 6], AP_BSSID, 0x0806, b"arp-bcast");
        ap_dev
            .transmit(Instant::from_millis(now as i64))
            .expect("tx tok 3")
            .consume(arp_len, |b| b.copy_from_slice(&arp[..arp_len]));
    }
    assert_eq!(
        ctrl.lmac().bus().write_count,
        writes_before,
        "zero frames may transmit while phone is sleeping"
    );

    // Next non-DTIM beacon must set TIM AID-1 bit (PVB = 0x02).
    now += 100;
    ctrl.poll(now).expect("non-DTIM beacon");
    let bcn = read_tx_mpdu(ctrl);
    assert_eq!(bcn[0], 0x80, "expected Beacon frame");
    let tim_ie = find_tim_ie_bytes(bcn).expect("TIM IE must be present in beacon");
    assert_ne!(tim_ie[2], 0, "expected non-DTIM beacon (dtim_count > 0)");
    assert_eq!(
        tim_ie[4] & 0x01,
        0,
        "non-DTIM beacon must not set bcast bit"
    );
    assert_eq!(tim_ie[5], 0x02, "TIM PVB must set AID 1 bit (0x02)");

    // Under `compact` (`AP_PS_QUEUE_CAP == 1`), one unicast frame is buffered
    // (`More Data = 0`); otherwise two frames are buffered (`More Data = 1` then `0`).
    let mut ps_poll = [0u8; 16];
    let ps_len =
        esp32_cam_wifi_mac::frames_80211::build_ps_poll(&mut ps_poll, AP_BSSID, PHONE_MAC, 1)
            .expect("build ps-poll");
    ctrl.push_mock_rx_mpdu(&ps_poll[..ps_len], -40)
        .expect("push ps-poll 1");
    now += 5;
    ctrl.poll(now).expect("poll ps-poll 1");
    let tx1 = read_tx_mpdu(ctrl);
    let hdr1 = parse_80211_header(tx1).expect("parse tx1");
    assert_eq!(hdr1.addr1, PHONE_MAC);
    if cfg!(feature = "compact") {
        assert!(
            !hdr1.more_data,
            "compact 1-slot PS-Poll frame must have More Data = 0"
        );
    } else {
        assert!(
            hdr1.more_data,
            "first PS-Poll frame must have More Data = 1"
        );

        // Second PS-Poll releases frame 2 with More Data = 0.
        ctrl.push_mock_rx_mpdu(&ps_poll[..ps_len], -40)
            .expect("push ps-poll 2");
        now += 5;
        ctrl.poll(now).expect("poll ps-poll 2");
        let tx2 = read_tx_mpdu(ctrl);
        let hdr2 = parse_80211_header(tx2).expect("parse tx2");
        assert_eq!(hdr2.addr1, PHONE_MAC);
        assert!(
            !hdr2.more_data,
            "second PS-Poll frame must have More Data = 0"
        );
    }

    // DTIM (dtim_count == 0) releases the ARP broadcast right after the beacon.
    now += 100;
    ctrl.poll(now).expect("DTIM beacon + ARP broadcast");
    let tx3 = read_tx_mpdu(ctrl);
    let hdr3 = parse_80211_header(tx3).expect("parse tx3");
    assert_eq!(
        hdr3.addr1, [0xFF; 6],
        "DTIM must release queued ARP broadcast"
    );
    assert!(
        !hdr3.more_data,
        "last DTIM broadcast frame must have More Data = 0"
    );

    ctrl.shutdown();
}

#[test]
fn softap_client_power_save_dtim_beacon_and_arp_sequence() {
    struct RecordingSink {
        frames: Vec<Vec<u8>>,
    }
    impl esp32_cam_wifi_mac::ApTxSink for RecordingSink {
        fn send_mpdu(
            &mut self,
            mpdu: &[u8],
            _rate: esp32_cam_wifi_mac::WifiPhyRate,
            _wait_ack: bool,
        ) -> Result<(), esp32_cam_wifi_mac::ApError> {
            self.frames.push(mpdu.to_vec());
            Ok(())
        }
    }

    let cfg = esp32_cam_wifi_mac::ApConfig::new_wpa2(AP_BSSID, SSID, SOFTAP_PASS, 1);
    let mut ap = esp32_cam_wifi_mac::ApMacCore::new(cfg).expect("ApMacCore::new");
    let mut sink = RecordingSink { frames: Vec::new() };
    ap.poll_tick(0, &mut sink);
    let tk = [0x11u8; 16];
    let _ = ap.install_authorized_client_for_test(PHONE_MAC, tk, &mut sink);

    let mut discard = [0u8; 128];
    let (null_pm1, null_pm1_len) = build_ccmp_null_data_pm(AP_BSSID, PHONE_MAC, 1, true, &tk, 1);
    let _ = ap.handle_rx_mpdu(&null_pm1[..null_pm1_len], 20, &mut sink, &mut discard);

    let (arp, arp_len) = build_eth_frame_bytes([0xFF; 6], AP_BSSID, 0x0806, b"arp-bcast");
    sink.frames.clear();
    ap.transmit_eth(&arp[..arp_len], &mut sink)
        .expect("queue arp");
    assert!(sink.frames.is_empty(), "ARP must be buffered until DTIM");

    // Non-DTIM beacon (dtim_count = 1).
    ap.poll_tick(100, &mut sink);
    assert_eq!(sink.frames.len(), 1, "only non-DTIM beacon sent");
    let tim1 = find_tim_ie_bytes(&sink.frames[0]).expect("TIM IE");
    assert_ne!(tim1[2], 0, "expected non-DTIM count");
    assert_eq!(tim1[4] & 0x01, 0);

    // DTIM beacon (dtim_count = 0) followed immediately by ARP broadcast.
    sink.frames.clear();
    ap.poll_tick(200, &mut sink);
    assert_eq!(sink.frames.len(), 2, "DTIM beacon + ARP broadcast expected");
    let tim2 = find_tim_ie_bytes(&sink.frames[0]).expect("DTIM TIM IE");
    assert_eq!(tim2[2], 0, "expected DTIM beacon (dtim_count == 0)");
    assert_ne!(tim2[4] & 0x01, 0, "DTIM beacon must set bitmap_ctrl & 0x01");
    let hdr_arp = parse_80211_header(&sink.frames[1]).expect("parse ARP");
    assert_eq!(hdr_arp.addr1, [0xFF; 6]);
}

#[test]
fn roam_80211d_country_ie_jp_adopts_ch_1_to_14() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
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

    ctrl.set_country_policy(esp32_cam_wifi_mac::CountryPolicy::Auto80211d);

    let cfg = StaConnectConfig::from_slices(b"JpNet", b"password123", None, -90).expect("cfg");
    ctrl.connect(cfg, 10).expect("start scan");

    // Beacon on channel 1 carrying 802.11d Country IE ("JP ", ch 1..=14, 20 dBm).
    let rsn = [0u8; 0];
    let (mut beacon1, mut len1) =
        build_beacon_with_tim(AP_BSSID, b"OtherNet", 1, &rsn, 1000, 100, None);
    beacon1[len1..len1 + 8].copy_from_slice(&[7, 6, b'J', b'P', b' ', 1, 14, 20]);
    len1 += 8;
    ctrl.push_mock_rx_mpdu(&beacon1[..len1], -50)
        .expect("push JP beacon");
    ctrl.poll(20).expect("poll JP beacon");

    assert_eq!(ctrl.country(), esp32_cam_wifi_mac::sta_fsm::CountryCode::Jp);
    assert_eq!(ctrl.country().max_channel(), 14);
    ctrl.shutdown();
}

#[test]
fn roam_80211v_btm_and_80211r_ft_seamless_roam() {
    use esp32_cam_wifi_mac::roam_11kvr::{
        build_ftie, build_ftie_with_mic, build_mdie, compute_ftie_mic, parse_ft_auth_req,
        parse_reassoc_req, verify_ftie_mic, FtieMicInputs,
    };
    use esp32_cam_wpa2::crypto::aes::omac1_aes_128;
    use esp32_cam_wpa2::ft::{derive_pmk_r0, derive_pmk_r1, derive_ptk_ft};
    use esp32_cam_wpa2::ie::{WPA_KEY_MGMT_FT_PSK, WPA_KEY_MGMT_FT_SAE};

    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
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

    // Verify FT-SAE (AKM :9) and FT-PSK (AKM :4) key hierarchy derivation.
    let mut pmk = [0u8; 32];
    pbkdf2_hmac_sha1(b"password123", b"FtNet", WPA2_PBKDF2_ITERS, &mut pmk).expect("PMK");
    let mdid = [0x12, 0x34];
    let r0kh_id = b"R0KH-TEST";
    let ap2_bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x66];
    let (pmk_r0, pmk_r0_name) =
        derive_pmk_r0(&pmk, b"FtNet", mdid, r0kh_id, STA_MAC).expect("pmk_r0");
    let (pmk_r1, _pmk_r1_name) =
        derive_pmk_r1(&pmk_r0, &pmk_r0_name, ap2_bssid, STA_MAC).expect("pmk_r1");

    // Connect STA to AP1 with FT-PSK RSN IE + MDIE.
    let mut rsn_ft_psk = [0u8; 32];
    let rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_FT_PSK,
        0,
        0,
        &mut rsn_ft_psk,
    )
    .expect("gen_wpa_ie FT-PSK");
    assert!(esp32_cam_wifi_mac::sta_fsm::StaAuthThreshold::Wpa2Psk
        .allows_rsn(WPA_KEY_MGMT_FT_PSK, WPA_CIPHER_CCMP));
    assert!(esp32_cam_wifi_mac::sta_fsm::StaAuthThreshold::Wpa3Sae
        .allows_rsn(WPA_KEY_MGMT_FT_SAE, WPA_CIPHER_CCMP));

    let cfg = StaConnectConfig::from_slices(b"FtNet", b"password123", None, -90).expect("cfg");
    ctrl.connect(cfg, 10).expect("connect");

    // Feed beacon with FT-PSK RSN + MDIE.
    let (mut bcn, mut bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        b"FtNet",
        1,
        &rsn_ft_psk[..rsn_len],
        1000,
        100,
        None,
    );
    bcn_len += build_mdie(&mut bcn[bcn_len..], mdid, 0x01);
    ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -45)
        .expect("push AP1 beacon");

    // Advance scan and complete initial association + 4-way handshake (FT-PSK uses kver=3 + SHA-256 KDF).
    let mut now = 20u64;
    for _ in 0..20 {
        now += 150;
        ctrl.poll(now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);
    ctrl.push_mock_rx_mpdu(&build_auth_resp(AP_BSSID, STA_MAC), -45)
        .expect("auth resp");
    now += 10;
    ctrl.poll(now).expect("poll auth");
    assert_eq!(ctrl.state(), StaState::AssocWait);
    ctrl.push_mock_rx_mpdu(&build_assoc_resp(AP_BSSID, STA_MAC, 1), -45)
        .expect("assoc resp");
    now += 10;
    ctrl.poll(now).expect("poll assoc");
    assert_eq!(ctrl.state(), StaState::FourWayWait);

    let anonce = [0xAAu8; 32];
    let (mut m1, m1_len) = build_eapol_m1(&anonce, 1);
    m1[5..7].copy_from_slice(&0x008Bu16.to_be_bytes()); // kver = 3 (AES-128-CMAC)
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 1, &m1[..m1_len]);
    ctrl.push_mock_rx_mpdu(&m1_mpdu[..m1_mpdu_len], -45)
        .expect("M1");
    now += 10;
    ctrl.poll(now).expect("poll M1");
    let m2_mpdu = read_tx_mpdu(ctrl);
    let m2_eapol = &m2_mpdu[32..];
    let snonce: [u8; 32] = m2_eapol[17..49].try_into().expect("snonce");
    let ptk = wpa_pmk_to_ptk(
        &pmk,
        b"Pairwise key expansion",
        &STA_MAC,
        &AP_BSSID,
        &snonce,
        &anonce,
        true,
    );
    let ap1_gtk = [0x55u8; 16];
    let (mut m3, m3_len) = build_eapol_m3(&anonce, 2, &rsn_ft_psk[..rsn_len], &ap1_gtk, 1, &ptk);
    m3[5..7].copy_from_slice(&0x13CBu16.to_be_bytes()); // kver = 3
    m3[81..97].fill(0);
    let m3_cmac = omac1_aes_128(&ptk.kck, &m3[..m3_len]);
    m3[81..97].copy_from_slice(&m3_cmac);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 2, &m3[..m3_len]);
    ctrl.push_mock_rx_mpdu(&m3_mpdu[..m3_mpdu_len], -45)
        .expect("M3");
    now += 10;
    ctrl.poll(now).expect("poll M3");
    assert_eq!(ctrl.state(), StaState::Connected);

    // Seed FT R0KH-ID for mobility domain, then inject 802.11v BTM Request -> AP2 (ch 6).
    ctrl.set_ft_r0kh_id(r0kh_id).expect("set_ft_r0kh_id");
    let mut btm_req = [0u8; 64];
    btm_req[0] = 0xD0;
    btm_req[4..10].copy_from_slice(&STA_MAC);
    btm_req[10..16].copy_from_slice(&AP_BSSID);
    btm_req[16..22].copy_from_slice(&AP_BSSID);
    btm_req[24] = 10; // WNM Category
    btm_req[25] = 7; // BTM Request
    btm_req[26] = 1; // dialog_token
    btm_req[27] = 0x05; // Preferred Candidate List + Disassoc Imminent
    btm_req[28..30].copy_from_slice(&100u16.to_le_bytes());
    btm_req[30] = 10;
    btm_req[31] = 52;
    btm_req[32] = 13;
    btm_req[33..39].copy_from_slice(&ap2_bssid);
    btm_req[43] = 81;
    btm_req[44] = 6;
    btm_req[45] = 7;
    ctrl.push_mock_rx_mpdu(&btm_req[..46], -50)
        .expect("push BTM req");
    now += 10;
    ctrl.poll(now).expect("poll BTM req");

    // STA must transmit FT Auth Req (alg = 2, seq = 1) to AP2!
    let ft_auth_tx = read_tx_mpdu(ctrl);
    let ft_req = parse_ft_auth_req(ft_auth_tx).expect("STA must send Auth alg=2 FT Auth Req");
    assert_eq!(ft_req.bssid, ap2_bssid);
    assert_eq!(ft_req.mdid, mdid);
    let ft_snonce = ft_req.snonce;

    // AP2 responds with Auth alg = 2, seq = 2, status = 0, MDIE + FTIE (ANonce + R1KH-ID).
    let ap2_anonce = [0xBBu8; 32];
    let expected_ptk_ft =
        derive_ptk_ft(&pmk_r1, &ft_snonce, &ap2_anonce, ap2_bssid, STA_MAC).expect("ptk_ft");

    let mut ft_auth_resp = [0u8; 192];
    ft_auth_resp[0] = 0xB0;
    ft_auth_resp[4..10].copy_from_slice(&STA_MAC);
    ft_auth_resp[10..16].copy_from_slice(&ap2_bssid);
    ft_auth_resp[16..22].copy_from_slice(&ap2_bssid);
    ft_auth_resp[24..26].copy_from_slice(&2u16.to_le_bytes());
    ft_auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());
    ft_auth_resp[28..30].copy_from_slice(&0u16.to_le_bytes());
    let mut pos = 30;
    pos += build_mdie(&mut ft_auth_resp[pos..], mdid, 0x01);
    pos += build_ftie(
        &mut ft_auth_resp[pos..],
        &ap2_anonce,
        &ft_snonce,
        Some(&ap2_bssid),
        Some(r0kh_id),
    );
    ctrl.push_mock_rx_mpdu(&ft_auth_resp[..pos], -40)
        .expect("push FT auth resp");
    now += 10;
    ctrl.poll(now).expect("poll FT auth resp");
    assert_eq!(ctrl.state(), StaState::ReassocWait);

    // SEC-004: PTK must NOT be overwritten before ReassocResp FTE MIC is verified!
    assert_eq!(ctrl.sta_tk_for_test(), Some(ptk.tk));

    // SEC-004: STA ReassocReq (subtype 0x20) must carry a valid transaction_seq=5 FTE MIC.
    let reassoc_tx = read_tx_mpdu(ctrl).to_vec();
    let reassoc = parse_reassoc_req(&reassoc_tx).expect("STA must send ReassocReq");
    assert_eq!(reassoc.current_ap, AP_BSSID);
    let mut ie_off = 0usize;
    let mut req_rsne = &[][..];
    let mut req_mdie = &[][..];
    let mut req_ftie = &[][..];
    while ie_off + 2 <= reassoc.ies.len() {
        let id = reassoc.ies[ie_off];
        let l = usize::from(reassoc.ies[ie_off + 1]);
        let tlv = &reassoc.ies[ie_off..ie_off + 2 + l];
        match id {
            48 => req_rsne = tlv,
            54 => req_mdie = tlv,
            55 => req_ftie = tlv,
            _ => {}
        }
        ie_off += 2 + l;
    }
    assert!(
        verify_ftie_mic(
            &expected_ptk_ft.kck,
            &FtieMicInputs {
                sta_addr: STA_MAC,
                ap_addr: ap2_bssid,
                transaction_seq: 5,
                rsne: req_rsne,
                mdie: req_mdie,
                ftie: req_ftie,
                ric: &[],
            }
        ),
        "FT ReassocReq must carry valid transaction_seq=5 FTE MIC"
    );

    // AP2 responds with ReassocResp (subtype 0x30, status = 0, AID = 2) carrying
    // RSNE + MDIE + FTIE (with GTK subelement 2) + transaction_seq=6 FTE MIC.
    let ap2_gtk = [0x66u8; 16];
    let mut wrapped_ap2_gtk = [0u8; 24];
    aes_wrap(&expected_ptk_ft.kek, &ap2_gtk, &mut wrapped_ap2_gtk).expect("wrap ap2 gtk");

    let mut reassoc_resp = [0u8; 256];
    reassoc_resp[0] = 0x30;
    reassoc_resp[4..10].copy_from_slice(&STA_MAC);
    reassoc_resp[10..16].copy_from_slice(&ap2_bssid);
    reassoc_resp[16..22].copy_from_slice(&ap2_bssid);
    reassoc_resp[24..26].copy_from_slice(&0x0411u16.to_le_bytes());
    reassoc_resp[26..28].copy_from_slice(&0u16.to_le_bytes());
    reassoc_resp[28..30].copy_from_slice(&(2u16 | 0xC000).to_le_bytes());
    let mut rpos = 30usize;
    let rsne_off = rpos;
    reassoc_resp[rpos..rpos + rsn_len].copy_from_slice(&rsn_ft_psk[..rsn_len]);
    rpos += rsn_len;
    let mdie_off = rpos;
    rpos += build_mdie(&mut reassoc_resp[rpos..], mdid, 0x01);
    let ftie_off = rpos;
    let base_ftie_len = build_ftie_with_mic(
        &mut reassoc_resp[rpos..],
        3u16 << 8,
        &[0u8; 16],
        &ap2_anonce,
        &ft_snonce,
        Some(&ap2_bssid),
        Some(r0kh_id),
    );
    let mut sub_end = ftie_off + base_ftie_len;
    // FTIE subelement 2 (GTK: key_id = 2, key_len = 16, rsc = 0, 24B wrapped GTK)
    reassoc_resp[sub_end] = 2;
    reassoc_resp[sub_end + 1] = 35;
    reassoc_resp[sub_end + 2..sub_end + 4].copy_from_slice(&2u16.to_le_bytes());
    reassoc_resp[sub_end + 4] = 16;
    reassoc_resp[sub_end + 5..sub_end + 13].copy_from_slice(&0u64.to_le_bytes());
    reassoc_resp[sub_end + 13..sub_end + 37].copy_from_slice(&wrapped_ap2_gtk);
    sub_end += 37;
    reassoc_resp[ftie_off + 1] = (sub_end - ftie_off - 2) as u8;

    let resp_mic = compute_ftie_mic(
        &expected_ptk_ft.kck,
        &FtieMicInputs {
            sta_addr: STA_MAC,
            ap_addr: ap2_bssid,
            transaction_seq: 6,
            rsne: &reassoc_resp[rsne_off..mdie_off],
            mdie: &reassoc_resp[mdie_off..ftie_off],
            ftie: &reassoc_resp[ftie_off..sub_end],
            ric: &[],
        },
    )
    .expect("compute seq=6 FTE MIC");
    reassoc_resp[ftie_off + 4..ftie_off + 20].copy_from_slice(&resp_mic);

    ctrl.push_mock_rx_mpdu(&reassoc_resp[..sub_end], -40)
        .expect("push ReassocResp");
    now += 10;
    ctrl.poll(now).expect("poll ReassocResp");

    // Seamless transition straight to Connected on AP2 without 4-way handshake!
    assert_eq!(ctrl.state(), StaState::Connected);
    assert_eq!(ctrl.bssid(), Some(ap2_bssid));
    assert_eq!(ctrl.sta_tk_for_test(), Some(expected_ptk_ft.tk));

    // LOGIC-002a: Old AP1 GTK (key_id=1) must be cleared; AP2 FTIE GTK (key_id=2) must work.
    let (old_bcast, old_bcast_len) = wrap_fromds_ccmp_more_data(
        ([0xFF; 6], ap2_bssid, PEER_MAC),
        40,
        false,
        &ap1_gtk,
        1,
        1,
        b"STALE_GTK",
    );
    assert!(
        ctrl.push_mock_rx_mpdu(&old_bcast[..old_bcast_len], -40)
            .is_err(),
        "stale AP1 GTK must fail decryption with MissingKey"
    );
    now += 2;
    ctrl.poll(now).expect("poll stale gtk");
    {
        let (mut dev, _ap_dev) = ctrl.split_devices();
        assert!(
            dev.receive(Instant::from_millis(now as i64)).is_none(),
            "stale AP1 GTK must be cleared on FT roam"
        );
    }

    let (new_bcast, new_bcast_len) = wrap_fromds_ccmp_more_data(
        ([0xFF; 6], ap2_bssid, PEER_MAC),
        41,
        false,
        &ap2_gtk,
        2,
        1,
        b"AP2_FT_GTK",
    );
    ctrl.push_mock_rx_mpdu(&new_bcast[..new_bcast_len], -40)
        .expect("push ap2 gtk bcast");
    now += 2;
    ctrl.poll(now).expect("poll ap2 gtk");
    {
        let (mut dev, _ap_dev) = ctrl.split_devices();
        let (rx, _tx) = dev
            .receive(Instant::from_millis(now as i64))
            .expect("AP2 FTIE GTK broadcast must decapsulate");
        rx.consume(|buf| assert_eq!(&buf[14..], b"AP2_FT_GTK"));
    }

    // LOGIC-002b: WpaStaStateMachine must be synchronized to AP2 BSSID + FT KCK/KEK/TK
    // so a post-roam CCMP-protected Group Key Handshake (G1) from AP2 succeeds.
    let rotated_gtk = [0x77u8; 16];
    let mut g1_plain = [0u8; 24];
    g1_plain[0] = 0xDD;
    g1_plain[1] = 22;
    g1_plain[2..6].copy_from_slice(&[0x00, 0x0F, 0xAC, 0x01]);
    g1_plain[6] = 1; // key_id = 1
    g1_plain[7] = 0;
    g1_plain[8..24].copy_from_slice(&rotated_gtk);
    let mut g1_wrapped = [0u8; 32];
    aes_wrap(&expected_ptk_ft.kek, &g1_plain, &mut g1_wrapped).expect("wrap rotated gtk");

    let g1_total = 99 + g1_wrapped.len();
    let mut g1_eapol = [0u8; 160];
    g1_eapol[0] = 0x02;
    g1_eapol[1] = 0x03;
    g1_eapol[2..4].copy_from_slice(&((g1_total - 4) as u16).to_be_bytes());
    g1_eapol[4] = 0x02;
    g1_eapol[5..7].copy_from_slice(&0x1383u16.to_be_bytes()); // kver=3 | Ack | MIC | Secure | Enc
    g1_eapol[9..17].copy_from_slice(&10u64.to_be_bytes());
    g1_eapol[97..99].copy_from_slice(&(g1_wrapped.len() as u16).to_be_bytes());
    g1_eapol[99..g1_total].copy_from_slice(&g1_wrapped);
    let g1_mic = omac1_aes_128(&expected_ptk_ft.kck, &g1_eapol[..g1_total]);
    g1_eapol[81..97].copy_from_slice(&g1_mic);

    let mut g1_hdr = [0u8; 24];
    g1_hdr[0] = 0x08;
    g1_hdr[1] = 0x42; // FromDS | Protected
    g1_hdr[4..10].copy_from_slice(&STA_MAC);
    g1_hdr[10..16].copy_from_slice(&ap2_bssid);
    g1_hdr[16..22].copy_from_slice(&ap2_bssid);
    g1_hdr[22..24].copy_from_slice(&(50u16 << 4).to_le_bytes());
    let mut g1_llc = [0u8; 160];
    g1_llc[0..8].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
    g1_llc[8..8 + g1_total].copy_from_slice(&g1_eapol[..g1_total]);
    let mut g1_mpdu = [0u8; 256];
    let g1_mpdu_len = ccmp_encrypt_mpdu(
        &expected_ptk_ft.tk,
        0,
        1,
        &g1_hdr,
        &g1_llc[..8 + g1_total],
        &mut g1_mpdu,
    )
    .expect("encrypt G1");
    ctrl.push_mock_rx_mpdu(&g1_mpdu[..g1_mpdu_len], -40)
        .expect("push G1");
    now += 5;
    ctrl.poll(now).expect("poll G1 on AP2");
    assert_eq!(ctrl.state(), StaState::Connected);

    let (rot_bcast, rot_bcast_len) = wrap_fromds_ccmp_more_data(
        ([0xFF; 6], ap2_bssid, PEER_MAC),
        51,
        false,
        &rotated_gtk,
        1,
        1,
        b"ROTATED_OK",
    );
    ctrl.push_mock_rx_mpdu(&rot_bcast[..rot_bcast_len], -40)
        .expect("push rotated gtk bcast");
    now += 2;
    ctrl.poll(now).expect("poll rotated gtk");
    {
        let (mut dev, _ap_dev) = ctrl.split_devices();
        let (rx, _tx) = dev
            .receive(Instant::from_millis(now as i64))
            .expect("rotated GTK from AP2 group rekey must decapsulate");
        rx.consume(|buf| assert_eq!(&buf[14..], b"ROTATED_OK"));
    }

    ctrl.shutdown();
}

#[test]
fn roam_80211r_ft_rejects_unauthenticated_reassoc_resp() {
    use esp32_cam_wifi_mac::roam_11kvr::{build_ftie, build_mdie, parse_ft_auth_req};
    use esp32_cam_wpa2::crypto::aes::omac1_aes_128;
    use esp32_cam_wpa2::ie::WPA_KEY_MGMT_FT_PSK;

    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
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

    let mut pmk = [0u8; 32];
    pbkdf2_hmac_sha1(b"password123", b"FtNet", WPA2_PBKDF2_ITERS, &mut pmk).expect("PMK");
    let mdid = [0x12, 0x34];
    let r0kh_id = b"R0KH-TEST";
    let ap2_bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x66];

    let mut rsn_ft_psk = [0u8; 32];
    let rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_FT_PSK,
        0,
        0,
        &mut rsn_ft_psk,
    )
    .expect("RSN IE");

    let cfg = StaConnectConfig::from_slices(b"FtNet", b"password123", None, -90).expect("cfg");
    ctrl.connect(cfg, 10).expect("connect");

    let (mut bcn, mut bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        b"FtNet",
        1,
        &rsn_ft_psk[..rsn_len],
        1000,
        100,
        None,
    );
    bcn_len += build_mdie(&mut bcn[bcn_len..], mdid, 0x01);
    ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -45)
        .expect("push AP1 beacon");

    let mut now = 20u64;
    for _ in 0..20 {
        now += 150;
        ctrl.poll(now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    ctrl.push_mock_rx_mpdu(&build_auth_resp(AP_BSSID, STA_MAC), -45)
        .expect("auth resp");
    now += 10;
    ctrl.poll(now).expect("poll auth");
    ctrl.push_mock_rx_mpdu(&build_assoc_resp(AP_BSSID, STA_MAC, 1), -45)
        .expect("assoc resp");
    now += 10;
    ctrl.poll(now).expect("poll assoc");

    let anonce = [0xAAu8; 32];
    let (mut m1, m1_len) = build_eapol_m1(&anonce, 1);
    m1[5..7].copy_from_slice(&0x008Bu16.to_be_bytes());
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 1, &m1[..m1_len]);
    ctrl.push_mock_rx_mpdu(&m1_mpdu[..m1_mpdu_len], -45)
        .expect("M1");
    now += 10;
    ctrl.poll(now).expect("poll M1");
    let m2_mpdu = read_tx_mpdu(ctrl);
    let snonce: [u8; 32] = m2_mpdu[32 + 17..32 + 49].try_into().expect("snonce");
    let ptk = wpa_pmk_to_ptk(
        &pmk,
        b"Pairwise key expansion",
        &STA_MAC,
        &AP_BSSID,
        &snonce,
        &anonce,
        true,
    );
    let gtk = [0x55u8; 16];
    let (mut m3, m3_len) = build_eapol_m3(&anonce, 2, &rsn_ft_psk[..rsn_len], &gtk, 1, &ptk);
    m3[5..7].copy_from_slice(&0x13CBu16.to_be_bytes());
    m3[81..97].fill(0);
    let m3_cmac = omac1_aes_128(&ptk.kck, &m3[..m3_len]);
    m3[81..97].copy_from_slice(&m3_cmac);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 2, &m3[..m3_len]);
    ctrl.push_mock_rx_mpdu(&m3_mpdu[..m3_mpdu_len], -45)
        .expect("M3");
    now += 10;
    ctrl.poll(now).expect("poll M3");
    assert_eq!(ctrl.state(), StaState::Connected);

    ctrl.set_ft_r0kh_id(r0kh_id).expect("set_ft_r0kh_id");
    let mut btm_req = [0u8; 46];
    btm_req[0] = 0xD0;
    btm_req[4..10].copy_from_slice(&STA_MAC);
    btm_req[10..16].copy_from_slice(&AP_BSSID);
    btm_req[16..22].copy_from_slice(&AP_BSSID);
    btm_req[24] = 10;
    btm_req[25] = 7;
    btm_req[26] = 1;
    btm_req[27] = 0x05;
    btm_req[28..30].copy_from_slice(&100u16.to_le_bytes());
    btm_req[30] = 10;
    btm_req[31] = 52;
    btm_req[32] = 13;
    btm_req[33..39].copy_from_slice(&ap2_bssid);
    btm_req[43] = 81;
    btm_req[44] = 6;
    btm_req[45] = 7;
    ctrl.push_mock_rx_mpdu(&btm_req, -50).expect("push BTM req");
    now += 10;
    ctrl.poll(now).expect("poll BTM req");

    let ft_req = parse_ft_auth_req(read_tx_mpdu(ctrl)).expect("FT Auth Req");
    let ap2_anonce = [0xBBu8; 32];
    let mut ft_auth_resp = [0u8; 192];
    ft_auth_resp[0] = 0xB0;
    ft_auth_resp[4..10].copy_from_slice(&STA_MAC);
    ft_auth_resp[10..16].copy_from_slice(&ap2_bssid);
    ft_auth_resp[16..22].copy_from_slice(&ap2_bssid);
    ft_auth_resp[24..26].copy_from_slice(&2u16.to_le_bytes());
    ft_auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());
    let mut pos = 30;
    pos += build_mdie(&mut ft_auth_resp[pos..], mdid, 0x01);
    pos += build_ftie(
        &mut ft_auth_resp[pos..],
        &ap2_anonce,
        &ft_req.snonce,
        Some(&ap2_bssid),
        Some(r0kh_id),
    );
    ctrl.push_mock_rx_mpdu(&ft_auth_resp[..pos], -40)
        .expect("push FT auth resp");
    now += 10;
    ctrl.poll(now).expect("poll FT auth resp");
    assert_eq!(ctrl.state(), StaState::ReassocWait);

    // Spoofed ReassocResp without MDIE/FTIE/MIC MUST be rejected and trigger Disconnected!
    let mut spoofed_resp = [0u8; 30];
    spoofed_resp[0] = 0x30;
    spoofed_resp[4..10].copy_from_slice(&STA_MAC);
    spoofed_resp[10..16].copy_from_slice(&ap2_bssid);
    spoofed_resp[16..22].copy_from_slice(&ap2_bssid);
    spoofed_resp[28..30].copy_from_slice(&(2u16 | 0xC000).to_le_bytes());
    ctrl.push_mock_rx_mpdu(&spoofed_resp, -40)
        .expect("push spoofed ReassocResp");
    now += 10;
    ctrl.poll(now).expect("poll spoofed ReassocResp");
    assert_eq!(ctrl.state(), StaState::Disconnected);
    assert_eq!(ctrl.sta_tk_for_test(), None);

    ctrl.shutdown();
}
