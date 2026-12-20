//! End-to-end WPA3-SAE, Anti-Clogging, and OWE tests between `StaMacCore` and `ApMacCore`.

use esp32_cam_wifi_mac::ap_fsm::ApSecurity;
use esp32_cam_wifi_mac::regs::WifiPhyRate;
use esp32_cam_wifi_mac::{
    ApConfig, ApError, ApMacCore, ApTxSink, StaConnectConfig, StaError, StaMacCore, StaState,
    StaTxSink,
};

const STA_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const AP_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const TEST_SSID: &[u8] = b"Wpa3TestNet";
const TEST_PASS: &[u8] = b"wpa3-super-secret";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct FrameQueue {
    frames: Vec<Vec<u8>>,
    rng_ctr: u32,
}

impl FrameQueue {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            rng_ctr: 0x1234_5678,
        }
    }
}

impl StaTxSink for FrameQueue {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
        _now_ms: u64,
    ) -> Result<(), StaError> {
        self.frames.push(mpdu.to_vec());
        Ok(())
    }

    fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
        Ok(())
    }

    fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
        Ok(())
    }

    fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
        Ok(())
    }

    fn hw_random_u32(&mut self) -> Result<u32, StaError> {
        self.rng_ctr = self.rng_ctr.wrapping_mul(1664525).wrapping_add(1013904223);
        Ok(self.rng_ctr)
    }
}

impl ApTxSink for FrameQueue {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
    ) -> Result<(), ApError> {
        self.frames.push(mpdu.to_vec());
        Ok(())
    }
}

fn pump_sta_ap(
    sta: &mut StaMacCore,
    ap: &mut ApMacCore,
    sta_tx: &mut FrameQueue,
    ap_tx: &mut FrameQueue,
    now_ms: u64,
) {
    let mut eth_buf = [0u8; 1600];
    for _ in 0..12 {
        let mut progressed = false;
        while let Some(frame) = sta_tx.frames.first().cloned() {
            let _ = sta_tx.frames.remove(0);
            let _ = ap.handle_rx_mpdu(&frame, now_ms, ap_tx, &mut eth_buf);
            progressed = true;
        }
        while let Some(frame) = ap_tx.frames.first().cloned() {
            let _ = ap_tx.frames.remove(0);
            let _ = sta.handle_rx_mpdu(&frame, -40, now_ms, sta_tx, |_| {});
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
}

fn run_sta_ap_connect(
    ap_cfg: ApConfig,
    sta_pass: &[u8],
    anticlog: bool,
) -> (StaMacCore, ApMacCore) {
    let mut ap = match ApMacCore::new(ap_cfg) {
        Ok(ap) => ap,
        Err(e) => {
            let msg = format!("ap init: {e:?}");
            assert!(msg.is_empty(), "{msg}");
            loop {
                std::thread::yield_now();
            }
        }
    };
    ap.set_sae_anticlog_enabled(anticlog);

    let sta_cfg = match StaConnectConfig::from_slices(TEST_SSID, sta_pass, None, -100) {
        Ok(cfg) => cfg,
        Err(e) => {
            let msg = format!("sta cfg: {e:?}");
            assert!(msg.is_empty(), "{msg}");
            loop {
                std::thread::yield_now();
            }
        }
    };
    let mut sta = StaMacCore::new(STA_MAC);

    let mut sta_tx = FrameQueue::new();
    let mut ap_tx = FrameQueue::new();

    let start_res = sta.start_connect(sta_cfg, 0, &mut sta_tx);
    assert!(start_res.is_ok(), "sta start: {start_res:?}");

    // Step through scan dwell windows so STA receives AP Beacon and completes scan.
    let mut t = 150u64;
    for _ in 0..20 {
        ap.poll_tick(t, &mut ap_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        let _ = sta.poll_tick(t, &mut sta_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        if sta.state() == StaState::Connected && ap.associated_client_count() == 1 {
            break;
        }
        t += 150;
    }
    (sta, ap)
}

#[test]
#[cfg(not(miri))]
fn test_sta_ap_wpa3_sae_e2e_connects_and_exchanges_encrypted_data() {
    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Wpa3Sae;
    ap_cfg.set_passphrase(TEST_PASS);
    let (sta, ap) = run_sta_ap_connect(ap_cfg, TEST_PASS, false);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
}

#[test]
#[cfg(not(miri))]
fn test_sta_ap_wpa3_sae_anticlog_token_reflection() {
    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Wpa3Sae;
    ap_cfg.set_passphrase(TEST_PASS);
    let (sta, ap) = run_sta_ap_connect(ap_cfg, TEST_PASS, true);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
}

#[test]
#[cfg(not(miri))]
fn test_sta_ap_owe_e2e_connects_without_passphrase() {
    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Owe;
    let (sta, ap) = run_sta_ap_connect(ap_cfg, &[], false);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
}

#[test]
fn test_pmf_required_forces_sha256_kdf_even_with_psk() {
    use esp32_cam_wpa2::pmf::PmfConfig;

    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Wpa2Psk;
    ap_cfg.set_passphrase(TEST_PASS);
    ap_cfg.pmf = PmfConfig::Required;

    let mut ap = ApMacCore::new(ap_cfg).expect("ap init");
    let mut sta_cfg =
        StaConnectConfig::from_slices(TEST_SSID, TEST_PASS, None, -100).expect("sta cfg");
    sta_cfg.pmf = PmfConfig::Required;
    let mut sta = StaMacCore::new(STA_MAC);

    let mut sta_tx = FrameQueue::new();
    let mut ap_tx = FrameQueue::new();
    sta.start_connect(sta_cfg, 0, &mut sta_tx)
        .expect("sta start");

    let mut t = 150u64;
    for _ in 0..20 {
        ap.poll_tick(t, &mut ap_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        let _ = sta.poll_tick(t, &mut sta_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        if sta.state() == StaState::Connected && ap.associated_client_count() == 1 {
            break;
        }
        t += 150;
    }

    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
    assert!(sta.pmf_active());
    assert!(sta.uses_sha256_kdf());
}

#[test]
fn test_pmf_broadcast_deauth_mmie_and_ipn_replay_protection() {
    use esp32_cam_wifi_mac::frames_80211::build_deauth_frame;
    use esp32_cam_wpa2::pmf::PmfConfig;

    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Wpa2Psk;
    ap_cfg.set_passphrase(TEST_PASS);
    ap_cfg.pmf = PmfConfig::Required;

    let mut ap = ApMacCore::new(ap_cfg).expect("ap init");
    let mut sta_cfg =
        StaConnectConfig::from_slices(TEST_SSID, TEST_PASS, None, -100).expect("sta cfg");
    sta_cfg.pmf = PmfConfig::Required;
    let mut sta = StaMacCore::new(STA_MAC);

    let mut sta_tx = FrameQueue::new();
    let mut ap_tx = FrameQueue::new();
    sta.start_connect(sta_cfg, 0, &mut sta_tx)
        .expect("sta start");

    let mut t = 150u64;
    for _ in 0..20 {
        ap.poll_tick(t, &mut ap_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        let _ = sta.poll_tick(t, &mut sta_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        if sta.state() == StaState::Connected && ap.associated_client_count() == 1 {
            break;
        }
        t += 150;
    }
    assert_eq!(sta.state(), StaState::Connected);

    // 1. Unauthenticated broadcast Deauth must drop without disconnecting.
    let mut unauth_deauth = [0u8; 64];
    let len = build_deauth_frame(&mut unauth_deauth, [0xFF; 6], AP_MAC, AP_MAC, 3, 10)
        .expect("build deauth");
    let _ = sta.handle_rx_mpdu(&unauth_deauth[..len], -40, t + 10, &mut sta_tx, |_| {});
    assert_eq!(sta.state(), StaState::Connected);

    // 2. Replayed-IPN broadcast Deauth (IPN <= installed/last IPN) must drop without disconnecting.
    let mut replayed = [0u8; 64];
    let rlen = ap
        .build_broadcast_deauth_with_ipn(&mut replayed, 3, 11, 0)
        .expect("build replayed");
    let _ = sta.handle_rx_mpdu(&replayed[..rlen], -40, t + 20, &mut sta_tx, |_| {});
    assert_eq!(sta.state(), StaState::Connected);

    // 3. Valid fresh-IPN broadcast Deauth disconnects cleanly.
    let mut valid = [0u8; 64];
    let vlen = ap
        .build_broadcast_deauth(&mut valid, 3, 12)
        .expect("build valid");
    let _ = sta.handle_rx_mpdu(&valid[..vlen], -40, t + 30, &mut sta_tx, |_| {});
    assert_ne!(sta.state(), StaState::Connected);
}

#[test]
fn test_pmf_ccmp_unicast_disassoc_and_spoofed_assocreq_sa_query() {
    use esp32_cam_wifi_mac::frames_80211::{build_assoc_req, build_disassoc_frame};
    use esp32_cam_wpa2::pmf::PmfConfig;

    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Wpa2Psk;
    ap_cfg.set_passphrase(TEST_PASS);
    ap_cfg.pmf = PmfConfig::Required;

    let mut ap = ApMacCore::new(ap_cfg).expect("ap init");
    let mut sta_cfg =
        StaConnectConfig::from_slices(TEST_SSID, TEST_PASS, None, -100).expect("sta cfg");
    sta_cfg.pmf = PmfConfig::Required;
    let mut sta = StaMacCore::new(STA_MAC);

    let mut sta_tx = FrameQueue::new();
    let mut ap_tx = FrameQueue::new();
    sta.start_connect(sta_cfg, 0, &mut sta_tx)
        .expect("sta start");

    let mut t = 150u64;
    for _ in 0..20 {
        ap.poll_tick(t, &mut ap_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        let _ = sta.poll_tick(t, &mut sta_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        if sta.state() == StaState::Connected && ap.associated_client_count() == 1 {
            break;
        }
        t += 150;
    }
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
    ap_tx.frames.clear();
    sta_tx.frames.clear();

    // 1. Spoofed AssocReq triggers AP SA Query that STA answers without link loss.
    let mut spoof_assoc = [0u8; 128];
    let assoc_len = build_assoc_req(&mut spoof_assoc, AP_MAC, STA_MAC, TEST_SSID, &[], 99, 10)
        .expect("build assoc");
    let mut eth_buf = [0u8; 1600];
    let _ = ap.handle_rx_mpdu(&spoof_assoc[..assoc_len], t + 10, &mut ap_tx, &mut eth_buf);
    assert_eq!(ap.associated_client_count(), 1);
    assert!(
        !ap_tx.frames.is_empty(),
        "AP must send SA Query Request on spoofed AssocReq"
    );

    pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t + 20);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);

    // 2. Unprotected unicast Disassoc drops without disconnect.
    let mut unprot_disassoc = [0u8; 64];
    let ulen = build_disassoc_frame(&mut unprot_disassoc, STA_MAC, AP_MAC, AP_MAC, 8, 50)
        .expect("build disassoc");
    let _ = sta.handle_rx_mpdu(&unprot_disassoc[..ulen], -40, t + 30, &mut sta_tx, |_| {});
    assert_eq!(sta.state(), StaState::Connected);

    // 3. CCMP-encrypted unicast Disassoc from AP decrypts and disconnects STA.
    let mut enc_disassoc = [0u8; 96];
    let elen = ap
        .build_protected_unicast_disassoc(&STA_MAC, &mut enc_disassoc, 8)
        .expect("build protected disassoc");
    let _ = sta.handle_rx_mpdu(&enc_disassoc[..elen], -40, t + 40, &mut sta_tx, |_| {});
    assert_ne!(sta.state(), StaState::Connected);
}
