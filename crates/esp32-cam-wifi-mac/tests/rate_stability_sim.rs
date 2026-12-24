//! Closed-loop Wi-Fi HT/A-MPDU rate-controller stability simulation (P-2).
//!
//! Exercises `RateController` over multi-hundred-frame deterministic channel
//! profiles so asymmetric EWMA ratchets and MCS0 lock-ins fail in CI before
//! flashing hardware.

use esp32_cam_wifi_mac::rate_ctrl::RateController;
use esp32_cam_wifi_mac::regs::WifiPhyRate;

const HT_SUPPORTED_MASK: u16 = 0x03FF;
#[cfg(miri)]
const SIM_FRAMES: u32 = 120;
#[cfg(not(miri))]
const SIM_FRAMES: u32 = 1_200;

struct XorShift32(u32);

impl XorShift32 {
    const fn new(seed: u32) -> Self {
        Self(seed)
    }

    fn next_pct(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x % 100
    }
}

fn new_ht_controller() -> RateController {
    let mut rc = RateController::new();
    rc.set_ht_capable(true, 0xFF);
    rc
}

fn drive_frame(rc: &mut RateController, failed: bool) {
    let rate = rc.current_data_rate_clamped(HT_SUPPORTED_MASK);
    if failed {
        rc.record_minstrel_sample(rate, false);
        rc.step_down_if_ewma_low_for_active(rate, HT_SUPPORTED_MASK);
        rc.on_tx_failure();
    } else {
        rc.record_minstrel_sample(rate, true);
        rc.on_tx_success_with_probe(HT_SUPPORTED_MASK);
    }
}

#[test]
fn sim_clean_link_climbs_to_mcs6_or_higher() {
    let mut rc = new_ht_controller();
    for _ in 0..100 {
        rc.on_tx_failure();
    }
    assert_eq!(
        rc.current_data_rate_clamped(HT_SUPPORTED_MASK),
        WifiPhyRate::Mcs0Lgi
    );

    for _ in 0..SIM_FRAMES {
        drive_frame(&mut rc, false);
    }
    let final_rate = rc.current_data_rate_clamped(HT_SUPPORTED_MASK);
    assert!(
        final_rate.to_plcp().mbps_x2 >= WifiPhyRate::Mcs6Lgi.to_plcp().mbps_x2,
        "clean link must climb to >= Mcs6Lgi, got {final_rate:?}"
    );
}

#[test]
fn sim_busy_45pct_rate_independent_no_ba_avoids_mcs0_lock_in() {
    let mut rc = new_ht_controller();
    let mut rng = XorShift32::new(0x5EED_2400);

    // Warm up to a healthy HT rate first.
    for _ in 0..80 {
        drive_frame(&mut rc, false);
    }

    let mut min_rate_x2 = u16::MAX;
    for _ in 0..SIM_FRAMES {
        let roll = rng.next_pct();
        let rate = rc.current_data_rate_clamped(HT_SUPPORTED_MASK);
        if roll < 45 {
            // Rate-independent 45% no_ba burst on busy 2.4 GHz: per P-1/df23ec2,
            // do not penalize EWMA or treat burst retry as fallback collapse.
            rc.dampen_success_streak();
        } else if roll < 57 {
            // 12% genuine single-frame retry loss.
            drive_frame(&mut rc, true);
        } else {
            // Positive BA ACK / primary frame success.
            rc.record_minstrel_sample(rate, true);
            rc.on_tx_success_with_probe(HT_SUPPORTED_MASK);
        }
        let now_x2 = rc
            .current_data_rate_clamped(HT_SUPPORTED_MASK)
            .to_plcp()
            .mbps_x2;
        if now_x2 < min_rate_x2 {
            min_rate_x2 = now_x2;
        }
    }

    let end_rate = rc.current_data_rate_clamped(HT_SUPPORTED_MASK);
    assert!(
        min_rate_x2 >= WifiPhyRate::Mcs3Lgi.to_plcp().mbps_x2,
        "busy 45% no_ba link must not collapse below Mcs3Lgi (min={min_rate_x2}, end={end_rate:?})"
    );
    assert!(
        end_rate.to_plcp().mbps_x2 >= WifiPhyRate::Mcs3Lgi.to_plcp().mbps_x2,
        "end rate must stay >= Mcs3Lgi, got {end_rate:?}"
    );
}

#[test]
fn sim_low_snr_collapse_steps_down_then_recovers() {
    let mut rc = new_ht_controller();
    let mut rng = XorShift32::new(0xBAD5_1A01);

    for _ in 0..80 {
        drive_frame(&mut rc, false);
    }
    let peak = rc.current_data_rate_clamped(HT_SUPPORTED_MASK);
    assert!(
        peak.to_plcp().mbps_x2 >= WifiPhyRate::Mcs5Lgi.to_plcp().mbps_x2,
        "expected peak >= Mcs5Lgi, got {peak:?}"
    );

    // Phase 1: genuine low-SNR outage (80% real loss) must step down promptly.
    for _ in 0..120 {
        let failed = rng.next_pct() < 80;
        drive_frame(&mut rc, failed);
    }
    let collapsed = rc.current_data_rate_clamped(HT_SUPPORTED_MASK);
    assert!(
        collapsed.to_plcp().mbps_x2 <= WifiPhyRate::Mcs2Lgi.to_plcp().mbps_x2,
        "genuine 80% SNR loss must step down to <= Mcs2Lgi, got {collapsed:?}"
    );

    // Phase 2: link recovers (5% transient loss) and must climb back >= Mcs4Lgi.
    for _ in 0..SIM_FRAMES {
        let failed = rng.next_pct() < 5;
        drive_frame(&mut rc, failed);
    }
    let recovered = rc.current_data_rate_clamped(HT_SUPPORTED_MASK);
    assert!(
        recovered.to_plcp().mbps_x2 >= WifiPhyRate::Mcs4Lgi.to_plcp().mbps_x2,
        "recovered link (5% loss) must climb to >= Mcs4Lgi, got {recovered:?}"
    );
}

#[test]
fn sim_softap_symmetric_ewma_recovers_after_burst_loss() {
    let mut rc = RateController::new();
    let start_rate = rc.current_data_rate();
    for _ in 0..4 {
        rc.record_minstrel_sample(start_rate, false);
    }
    let dropped_ewma = rc.ewma_prob(start_rate);
    assert!(dropped_ewma < RateController::PROBE_UP_MIN_EWMA);

    // Mirrors fixed ap_fsm.rs Ok(()) path calling record_minstrel_sample(rate, true).
    for _ in 0..40 {
        rc.record_minstrel_sample(start_rate, true);
        rc.on_tx_success();
    }
    let recovered_ewma = rc.ewma_prob(start_rate);
    assert!(
        recovered_ewma > dropped_ewma && recovered_ewma >= RateController::PROBE_UP_MIN_EWMA,
        "symmetric positive samples must recover ewma_prob (dropped={dropped_ewma}, recovered={recovered_ewma})"
    );
}
