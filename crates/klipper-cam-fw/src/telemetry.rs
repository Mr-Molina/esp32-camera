//! Lock-free telemetry, cycle counters, stack watermark tracking, and SHA-256
//! formatting for Klipper camera firmware.

use core::sync::atomic::{AtomicU32, Ordering};

/// Number of hardware statistics counters of the Wi-Fi MAC. The MAC crate is
/// not a dependency on the host, so the Xtensa build compares this with
/// `esp32_cam_wifi_mac::regs::MAC_STATS_LEN`.
pub const MAC_HW_LEN: usize = 12;

/// Maps the 6-bit PRO_CPU reset cause in `RTC_CNTL_RESET_STATE_REG`
/// (`0x3FF4_8034`, `raw_reg & 0x3F`) to its canonical ESP32 ROM label.
#[must_use]
#[inline]
pub const fn reset_reason_label(raw_reg: u32) -> &'static str {
    match raw_reg & 0x3F {
        1 => "poweron",
        3 => "sw_reset",
        4 => "owdt_reset",
        5 => "deepsleep",
        6 => "sdio_reset",
        7 => "tg0wdt_sys",
        8 => "tg1wdt_sys",
        9 => "rtcwdt_sys",
        10 => "intrusion",
        11 => "tgwdt_cpu",
        12 => "sw_cpu_reset",
        13 => "rtcwdt_cpu",
        14 => "ext_cpu",
        15 => "brownout",
        16 => "rtcwdt_rtc",
        _ => "unknown",
    }
}

#[cfg(target_arch = "xtensa")]
/// Reads hardware cycle count register `rsr.ccount` on Xtensa targets.
#[inline(always)]
pub fn ccount() -> u32 {
    let val: u32;
    // JUSTIFICATION: Hardware cycle count register `rsr.ccount` on Xtensa
    // requires inline assembly as no safe standard library equivalent exists.
    // SAFETY:
    // 1. Preconditions: Target architecture is Xtensa (`target_arch = "xtensa"`).
    // 2. Alignment: Register output operand binds directly to general
    //    register `val`.
    // 3. Provenance & Lifetime: No memory pointers are constructed, read, or
    //    written.
    // 4. Aliasing: Register access preserves memory safety and aliasing.
    // 5. Volatile Semantics: `rsr.ccount` reads special register CCOUNT
    //    without memory side effects.
    // 6. Panic Safety: Instruction is non-trapping and cannot unwind.
    unsafe {
        core::arch::asm!(
            "rsr.ccount {0}",
            out(reg) val,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}

#[cfg(not(target_arch = "xtensa"))]
static HOST_CCOUNT: AtomicU32 = AtomicU32::new(0);

#[cfg(not(target_arch = "xtensa"))]
/// Increments an [`AtomicU32`] stub by 240 for deterministic host testing.
#[inline(always)]
pub fn ccount() -> u32 {
    HOST_CCOUNT.fetch_add(240, Ordering::Relaxed)
}

/// Lock-free single-writer 64-bit cycle counter backed by two `AtomicU32`s
/// (Xtensa ESP32 lacks `AtomicU64`).
struct SingleWriterCounter64 {
    hi: AtomicU32,
    lo: AtomicU32,
}

impl SingleWriterCounter64 {
    const fn new() -> Self {
        Self {
            hi: AtomicU32::new(0),
            lo: AtomicU32::new(0),
        }
    }

    #[inline]
    fn add(&self, delta: u32) {
        let prev = self.lo.fetch_add(delta, Ordering::Relaxed);
        if prev.wrapping_add(delta) < prev {
            self.hi.fetch_add(1, Ordering::Release);
        }
    }

    #[inline]
    fn load(&self) -> u64 {
        loop {
            let hi1 = self.hi.load(Ordering::Acquire);
            let lo = self.lo.load(Ordering::Relaxed);
            let hi2 = self.hi.load(Ordering::Acquire);
            if hi1 == hi2 {
                return (u64::from(hi1) << 32) | u64::from(lo);
            }
        }
    }
}

/// Point-in-time snapshot of lock-free firmware metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FwStatsSnapshot {
    pub sensor_frame_period_us: u32,
    pub frame_bytes: u32,
    pub c1_pushed: u32,
    pub c1_dropped: u32,
    pub ring_full_events: u32,
    pub soi_miss: u32,
    pub overflow_aborts: u32,
    pub c0_spsc_cycles: u64,
    pub c0_net_cycles: u64,
    pub c0_p80_cycles: u64,
    pub c0_p81_cycles: u64,
    pub max_loop_latency_us: u32,
    pub p81_frames_sent: u32,
    pub p81_frames_superseded: u32,
    pub c0_validation_failures: u32,
    pub sccb_errors: u32,
    pub send_partial: u32,
    pub ring_build_failures: u32,
    pub i2s_stop_timeouts: u32,
    pub wifi_tx_mbps_x2: u32,
    pub wifi_tx_primary_ok: u32,
    pub wifi_tx_fallback_ok: u32,
    pub roam_scans: u32,
    pub roam_handoffs: u32,
    pub ampdu_ba_active: u32,
    pub ampdu_addba_st: u32,
    pub ampdu_tx_ok: u32,
    pub ampdu_tx_fail: u32,
    pub ampdu_subframes_tx: u32,
    pub ba_acks_rx: u32,
    pub ba_subframes_acked: u32,
    pub ampdu_fail_no_ba: u32,
    pub ampdu_fail_timeout: u32,
    pub ampdu_fail_hw_err: u32,
    pub ampdu_fail_drain: u32,
    pub ampdu_fail_submit: u32,
    pub ampdu_partial_ba: u32,
    pub ampdu_hw_ba_miss: u32,
    pub ap_ht_cap: u32,
    pub ap_ht_ampdu: u32,
    pub ampdu_max_sub: u32,
    pub ampdu_delims: u32,
    pub ampdu_ack_st_mask: u32,
    pub ampdu_ack_st_last: u32,
    pub ampdu_ok_le4: u32,
    pub ampdu_ok_gt4: u32,
    pub ampdu_noba_le4: u32,
    pub ampdu_noba_gt4: u32,
    pub rts_ok: u32,
    pub rts_no_cts: u32,
    pub rts_no_ba: u32,
    pub direct_ok: u32,
    pub direct_no_ba: u32,
    pub rts_sel: u32,
    pub be_aifsn: u32,
    pub be_cw_min: u32,
    pub be_cw: u32,
    /// Selected burst MCS; 999 before the first burst.
    pub burst_mcs: u32,
    /// Hardware counters: ACK, CTS, RTS, TX RTS, TX CTS, RX OK, FCS error, OFDM
    /// error, CCK error, RX abort, RX AGC, TX hung.
    pub mac_hw: [u32; MAC_HW_LEN],
    pub wifi_rx_recycle_err: u32,
    pub wifi_rx_overflow: u32,
    pub wifi_rx_reload_to: u32,
    /// Empty RX descriptors that the hardware skipped and the ISR healed.
    pub wifi_rx_skips: u32,
    /// RX service passes that the poll path started for a halted RX DMA.
    pub wifi_rx_rescues: u32,
    /// Received data frames dropped because the Ethernet RX queue was full.
    pub wifi_rx_eth_drops: u32,
    pub tx_err_last: u32,
    pub tx_pmd_last: u32,
    pub tx_plcp0_last: u32,
    pub tx_plcp1_last: u32,
    pub tx_int_last: u32,
    pub tx_coex_p_last: u32,
    pub tx_coex_s_last: u32,
    pub tx_coex_b_last: u32,
    pub tx_global_reset: u32,
}

/// Read-only A-MPDU tuning, AP HT capability, and status-bucket snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmpduProbeTelemetry {
    pub partial_ba: u32,
    pub hw_ba_miss: u32,
    pub ap_ht_cap: u32,
    pub ap_ht_ampdu: u32,
    pub max_sub: u32,
    pub delims: u32,
    pub ack_st_mask: u32,
    pub ack_st_last: u32,
    pub ok_le4: u32,
    pub ok_gt4: u32,
    pub noba_le4: u32,
    pub noba_gt4: u32,
    pub rts_ok: u32,
    pub rts_no_cts: u32,
    pub rts_no_ba: u32,
    pub direct_ok: u32,
    pub direct_no_ba: u32,
    pub rts_sel: u32,
    pub be_aifsn: u32,
    pub be_cw_min: u32,
    pub be_cw: u32,
    /// Selected burst MCS; 999 before the first burst.
    pub burst_mcs: u32,
}

/// Lock-free firmware statistics counters and EWMA estimators.
pub struct FwStats {
    sensor_frame_period_us: AtomicU32,
    frame_bytes: AtomicU32,
    c1_pushed: AtomicU32,
    c1_dropped: AtomicU32,
    ring_full_events: AtomicU32,
    soi_miss: AtomicU32,
    overflow_aborts: AtomicU32,
    c0_spsc_cycles: SingleWriterCounter64,
    c0_net_cycles: SingleWriterCounter64,
    c0_p80_cycles: SingleWriterCounter64,
    c0_p81_cycles: SingleWriterCounter64,
    max_loop_latency_us: AtomicU32,
    p81_frames_sent: AtomicU32,
    p81_frames_superseded: AtomicU32,
    c0_validation_failures: AtomicU32,
    sccb_errors: AtomicU32,
    send_partial: AtomicU32,
    ring_build_failures: AtomicU32,
    i2s_stop_timeouts: AtomicU32,
    wifi_tx_mbps_x2: AtomicU32,
    wifi_tx_primary_ok: AtomicU32,
    wifi_tx_fallback_ok: AtomicU32,
    roam_scans: AtomicU32,
    roam_handoffs: AtomicU32,
    ampdu_ba_active: AtomicU32,
    ampdu_addba_st: AtomicU32,
    ampdu_tx_ok: AtomicU32,
    ampdu_tx_fail: AtomicU32,
    ampdu_subframes_tx: AtomicU32,
    ba_acks_rx: AtomicU32,
    ba_subframes_acked: AtomicU32,
    ampdu_fail_no_ba: AtomicU32,
    ampdu_fail_timeout: AtomicU32,
    ampdu_fail_hw_err: AtomicU32,
    ampdu_fail_drain: AtomicU32,
    ampdu_fail_submit: AtomicU32,
    ampdu_partial_ba: AtomicU32,
    ampdu_hw_ba_miss: AtomicU32,
    ap_ht_cap: AtomicU32,
    ap_ht_ampdu: AtomicU32,
    ampdu_max_sub: AtomicU32,
    ampdu_delims: AtomicU32,
    ampdu_ack_st_mask: AtomicU32,
    ampdu_ack_st_last: AtomicU32,
    ampdu_ok_le4: AtomicU32,
    ampdu_ok_gt4: AtomicU32,
    ampdu_noba_le4: AtomicU32,
    ampdu_noba_gt4: AtomicU32,
    rts_ok: AtomicU32,
    rts_no_cts: AtomicU32,
    rts_no_ba: AtomicU32,
    direct_ok: AtomicU32,
    direct_no_ba: AtomicU32,
    rts_sel: AtomicU32,
    be_aifsn: AtomicU32,
    be_cw_min: AtomicU32,
    be_cw: AtomicU32,
    burst_mcs: AtomicU32,
    mac_hw: [AtomicU32; MAC_HW_LEN],
    wifi_rx_recycle_err: AtomicU32,
    wifi_rx_overflow: AtomicU32,
    wifi_rx_reload_to: AtomicU32,
    wifi_rx_skips: AtomicU32,
    wifi_rx_rescues: AtomicU32,
    wifi_rx_eth_drops: AtomicU32,
    tx_err_last: AtomicU32,
    tx_pmd_last: AtomicU32,
    tx_plcp0_last: AtomicU32,
    tx_plcp1_last: AtomicU32,
    tx_int_last: AtomicU32,
    tx_coex_p_last: AtomicU32,
    tx_coex_s_last: AtomicU32,
    tx_coex_b_last: AtomicU32,
    tx_global_reset: AtomicU32,
}

impl FwStats {
    /// Creates a new zeroed [`FwStats`] structure.
    pub const fn new() -> Self {
        Self {
            sensor_frame_period_us: AtomicU32::new(0),
            frame_bytes: AtomicU32::new(0),
            c1_pushed: AtomicU32::new(0),
            c1_dropped: AtomicU32::new(0),
            ring_full_events: AtomicU32::new(0),
            soi_miss: AtomicU32::new(0),
            overflow_aborts: AtomicU32::new(0),
            c0_spsc_cycles: SingleWriterCounter64::new(),
            c0_net_cycles: SingleWriterCounter64::new(),
            c0_p80_cycles: SingleWriterCounter64::new(),
            c0_p81_cycles: SingleWriterCounter64::new(),
            max_loop_latency_us: AtomicU32::new(0),
            p81_frames_sent: AtomicU32::new(0),
            p81_frames_superseded: AtomicU32::new(0),
            c0_validation_failures: AtomicU32::new(0),
            sccb_errors: AtomicU32::new(0),
            send_partial: AtomicU32::new(0),
            ring_build_failures: AtomicU32::new(0),
            i2s_stop_timeouts: AtomicU32::new(0),
            wifi_tx_mbps_x2: AtomicU32::new(0),
            wifi_tx_primary_ok: AtomicU32::new(0),
            wifi_tx_fallback_ok: AtomicU32::new(0),
            roam_scans: AtomicU32::new(0),
            roam_handoffs: AtomicU32::new(0),
            ampdu_ba_active: AtomicU32::new(0),
            ampdu_addba_st: AtomicU32::new(999),
            ampdu_tx_ok: AtomicU32::new(0),
            ampdu_tx_fail: AtomicU32::new(0),
            ampdu_subframes_tx: AtomicU32::new(0),
            ba_acks_rx: AtomicU32::new(0),
            ba_subframes_acked: AtomicU32::new(0),
            ampdu_fail_no_ba: AtomicU32::new(0),
            ampdu_fail_timeout: AtomicU32::new(0),
            ampdu_fail_hw_err: AtomicU32::new(0),
            ampdu_fail_drain: AtomicU32::new(0),
            ampdu_fail_submit: AtomicU32::new(0),
            ampdu_partial_ba: AtomicU32::new(0),
            ampdu_hw_ba_miss: AtomicU32::new(0),
            ap_ht_cap: AtomicU32::new(0),
            ap_ht_ampdu: AtomicU32::new(0),
            ampdu_max_sub: AtomicU32::new(0),
            ampdu_delims: AtomicU32::new(0),
            ampdu_ack_st_mask: AtomicU32::new(0),
            ampdu_ack_st_last: AtomicU32::new(999),
            ampdu_ok_le4: AtomicU32::new(0),
            ampdu_ok_gt4: AtomicU32::new(0),
            ampdu_noba_le4: AtomicU32::new(0),
            ampdu_noba_gt4: AtomicU32::new(0),
            rts_ok: AtomicU32::new(0),
            rts_no_cts: AtomicU32::new(0),
            rts_no_ba: AtomicU32::new(0),
            direct_ok: AtomicU32::new(0),
            direct_no_ba: AtomicU32::new(0),
            rts_sel: AtomicU32::new(0),
            be_aifsn: AtomicU32::new(0),
            be_cw_min: AtomicU32::new(0),
            be_cw: AtomicU32::new(0),
            burst_mcs: AtomicU32::new(999),
            mac_hw: [const { AtomicU32::new(0) }; MAC_HW_LEN],
            wifi_rx_recycle_err: AtomicU32::new(0),
            wifi_rx_overflow: AtomicU32::new(0),
            wifi_rx_reload_to: AtomicU32::new(0),
            wifi_rx_skips: AtomicU32::new(0),
            wifi_rx_rescues: AtomicU32::new(0),
            wifi_rx_eth_drops: AtomicU32::new(0),
            tx_err_last: AtomicU32::new(0),
            tx_pmd_last: AtomicU32::new(0),
            tx_plcp0_last: AtomicU32::new(0),
            tx_plcp1_last: AtomicU32::new(0),
            tx_int_last: AtomicU32::new(0),
            tx_coex_p_last: AtomicU32::new(0),
            tx_coex_s_last: AtomicU32::new(0),
            tx_coex_b_last: AtomicU32::new(0),
            tx_global_reset: AtomicU32::new(0),
        }
    }

    /// Takes a consistent point-in-time snapshot of all metric counters.
    pub fn snapshot(&self) -> FwStatsSnapshot {
        FwStatsSnapshot {
            sensor_frame_period_us: self.sensor_frame_period_us.load(Ordering::Relaxed),
            frame_bytes: self.frame_bytes.load(Ordering::Relaxed),
            c1_pushed: self.c1_pushed.load(Ordering::Relaxed),
            c1_dropped: self.c1_dropped.load(Ordering::Relaxed),
            ring_full_events: self.ring_full_events.load(Ordering::Relaxed),
            soi_miss: self.soi_miss.load(Ordering::Relaxed),
            overflow_aborts: self.overflow_aborts.load(Ordering::Relaxed),
            c0_spsc_cycles: self.c0_spsc_cycles.load(),
            c0_net_cycles: self.c0_net_cycles.load(),
            c0_p80_cycles: self.c0_p80_cycles.load(),
            c0_p81_cycles: self.c0_p81_cycles.load(),
            max_loop_latency_us: self.max_loop_latency_us.load(Ordering::Relaxed),
            p81_frames_sent: self.p81_frames_sent.load(Ordering::Relaxed),
            p81_frames_superseded: self.p81_frames_superseded.load(Ordering::Relaxed),
            c0_validation_failures: self.c0_validation_failures.load(Ordering::Relaxed),
            sccb_errors: self.sccb_errors.load(Ordering::Relaxed),
            send_partial: self.send_partial.load(Ordering::Relaxed),
            ring_build_failures: self.ring_build_failures.load(Ordering::Relaxed),
            i2s_stop_timeouts: self.i2s_stop_timeouts.load(Ordering::Relaxed),
            wifi_tx_mbps_x2: self.wifi_tx_mbps_x2.load(Ordering::Relaxed),
            wifi_tx_primary_ok: self.wifi_tx_primary_ok.load(Ordering::Relaxed),
            wifi_tx_fallback_ok: self.wifi_tx_fallback_ok.load(Ordering::Relaxed),
            roam_scans: self.roam_scans.load(Ordering::Relaxed),
            roam_handoffs: self.roam_handoffs.load(Ordering::Relaxed),
            ampdu_ba_active: self.ampdu_ba_active.load(Ordering::Relaxed),
            ampdu_addba_st: self.ampdu_addba_st.load(Ordering::Relaxed),
            ampdu_tx_ok: self.ampdu_tx_ok.load(Ordering::Relaxed),
            ampdu_tx_fail: self.ampdu_tx_fail.load(Ordering::Relaxed),
            ampdu_subframes_tx: self.ampdu_subframes_tx.load(Ordering::Relaxed),
            ba_acks_rx: self.ba_acks_rx.load(Ordering::Relaxed),
            ba_subframes_acked: self.ba_subframes_acked.load(Ordering::Relaxed),
            ampdu_fail_no_ba: self.ampdu_fail_no_ba.load(Ordering::Relaxed),
            ampdu_fail_timeout: self.ampdu_fail_timeout.load(Ordering::Relaxed),
            ampdu_fail_hw_err: self.ampdu_fail_hw_err.load(Ordering::Relaxed),
            ampdu_fail_drain: self.ampdu_fail_drain.load(Ordering::Relaxed),
            ampdu_fail_submit: self.ampdu_fail_submit.load(Ordering::Relaxed),
            ampdu_partial_ba: self.ampdu_partial_ba.load(Ordering::Relaxed),
            ampdu_hw_ba_miss: self.ampdu_hw_ba_miss.load(Ordering::Relaxed),
            ap_ht_cap: self.ap_ht_cap.load(Ordering::Relaxed),
            ap_ht_ampdu: self.ap_ht_ampdu.load(Ordering::Relaxed),
            ampdu_max_sub: self.ampdu_max_sub.load(Ordering::Relaxed),
            ampdu_delims: self.ampdu_delims.load(Ordering::Relaxed),
            ampdu_ack_st_mask: self.ampdu_ack_st_mask.load(Ordering::Relaxed),
            ampdu_ack_st_last: self.ampdu_ack_st_last.load(Ordering::Relaxed),
            ampdu_ok_le4: self.ampdu_ok_le4.load(Ordering::Relaxed),
            ampdu_ok_gt4: self.ampdu_ok_gt4.load(Ordering::Relaxed),
            ampdu_noba_le4: self.ampdu_noba_le4.load(Ordering::Relaxed),
            ampdu_noba_gt4: self.ampdu_noba_gt4.load(Ordering::Relaxed),
            rts_ok: self.rts_ok.load(Ordering::Relaxed),
            rts_no_cts: self.rts_no_cts.load(Ordering::Relaxed),
            rts_no_ba: self.rts_no_ba.load(Ordering::Relaxed),
            direct_ok: self.direct_ok.load(Ordering::Relaxed),
            direct_no_ba: self.direct_no_ba.load(Ordering::Relaxed),
            rts_sel: self.rts_sel.load(Ordering::Relaxed),
            be_aifsn: self.be_aifsn.load(Ordering::Relaxed),
            be_cw_min: self.be_cw_min.load(Ordering::Relaxed),
            be_cw: self.be_cw.load(Ordering::Relaxed),
            burst_mcs: self.burst_mcs.load(Ordering::Relaxed),
            mac_hw: self.mac_hw.each_ref().map(|v| v.load(Ordering::Relaxed)),
            wifi_rx_recycle_err: self.wifi_rx_recycle_err.load(Ordering::Relaxed),
            wifi_rx_overflow: self.wifi_rx_overflow.load(Ordering::Relaxed),
            wifi_rx_reload_to: self.wifi_rx_reload_to.load(Ordering::Relaxed),
            wifi_rx_skips: self.wifi_rx_skips.load(Ordering::Relaxed),
            wifi_rx_rescues: self.wifi_rx_rescues.load(Ordering::Relaxed),
            wifi_rx_eth_drops: self.wifi_rx_eth_drops.load(Ordering::Relaxed),
            tx_err_last: self.tx_err_last.load(Ordering::Relaxed),
            tx_pmd_last: self.tx_pmd_last.load(Ordering::Relaxed),
            tx_plcp0_last: self.tx_plcp0_last.load(Ordering::Relaxed),
            tx_plcp1_last: self.tx_plcp1_last.load(Ordering::Relaxed),
            tx_int_last: self.tx_int_last.load(Ordering::Relaxed),
            tx_coex_p_last: self.tx_coex_p_last.load(Ordering::Relaxed),
            tx_coex_s_last: self.tx_coex_s_last.load(Ordering::Relaxed),
            tx_coex_b_last: self.tx_coex_b_last.load(Ordering::Relaxed),
            tx_global_reset: self.tx_global_reset.load(Ordering::Relaxed),
        }
    }

    /// Records sensor frame period with EWMA `(prev * 7 + sample) >> 3`.
    pub fn record_sensor_period_us(&self, sample: u32) {
        let mut prev = self.sensor_frame_period_us.load(Ordering::Relaxed);
        loop {
            let next = if prev == 0 {
                sample
            } else {
                (prev.wrapping_mul(7).wrapping_add(sample)) >> 3
            };
            match self.sensor_frame_period_us.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    /// Records frame bytes with EWMA `(prev * 7 + sample) >> 3`.
    pub fn record_frame_bytes(&self, sample: u32) {
        let mut prev = self.frame_bytes.load(Ordering::Relaxed);
        loop {
            let next = if prev == 0 {
                sample
            } else {
                (prev.wrapping_mul(7).wrapping_add(sample)) >> 3
            };
            match self.frame_bytes.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    /// Updates max loop latency with high-water-mark tracking via `fetch_max`.
    pub fn update_max_loop_latency_us(&self, latency: u32) {
        self.max_loop_latency_us
            .fetch_max(latency, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_c1_pushed(&self) {
        self.c1_pushed.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_c1_dropped(&self) {
        self.c1_dropped.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_ring_full_events(&self) {
        self.ring_full_events.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_soi_miss(&self) {
        self.soi_miss.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_overflow_aborts(&self) {
        self.overflow_aborts.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn c0_spsc_cycles(&self) -> u64 {
        self.c0_spsc_cycles.load()
    }

    #[inline]
    pub fn c0_net_cycles(&self) -> u64 {
        self.c0_net_cycles.load()
    }

    #[inline]
    pub fn add_c0_spsc_cycles(&self, val: u32) {
        self.c0_spsc_cycles.add(val);
    }

    #[inline]
    pub fn add_c0_net_cycles(&self, val: u32) {
        self.c0_net_cycles.add(val);
    }

    #[inline]
    pub fn add_c0_p80_cycles(&self, val: u32) {
        self.c0_p80_cycles.add(val);
    }

    #[inline]
    pub fn add_c0_p81_cycles(&self, val: u32) {
        self.c0_p81_cycles.add(val);
    }

    #[inline]
    pub fn inc_p81_frames_sent(&self) {
        self.p81_frames_sent.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_p81_frames_superseded(&self) {
        self.p81_frames_superseded.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_c0_validation_failures(&self) {
        self.c0_validation_failures.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_sccb_errors(&self) {
        self.sccb_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_send_partial(&self) {
        self.send_partial.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_ring_build_failures(&self) {
        self.ring_build_failures.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_i2s_stop_timeouts(&self) {
        self.i2s_stop_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn update_wifi_tx_stats(&self, mbps_x2: u32, primary_ok: u32, fallback_ok: u32) {
        self.wifi_tx_mbps_x2.store(mbps_x2, Ordering::Relaxed);
        self.wifi_tx_primary_ok.store(primary_ok, Ordering::Relaxed);
        self.wifi_tx_fallback_ok
            .store(fallback_ok, Ordering::Relaxed);
    }

    #[inline]
    pub fn update_ampdu_stats(&self, diag: (bool, Option<u16>, u32, u32, u32, u32, u32)) {
        self.ampdu_ba_active
            .store(u32::from(diag.0), Ordering::Relaxed);
        self.ampdu_addba_st
            .store(diag.1.map_or(999, u32::from), Ordering::Relaxed);
        self.ampdu_tx_ok.store(diag.2, Ordering::Relaxed);
        self.ampdu_tx_fail.store(diag.3, Ordering::Relaxed);
        self.ampdu_subframes_tx.store(diag.4, Ordering::Relaxed);
        self.ba_acks_rx.store(diag.5, Ordering::Relaxed);
        self.ba_subframes_acked.store(diag.6, Ordering::Relaxed);
    }

    #[inline]
    pub fn update_ampdu_fail_buckets(&self, buckets: (u32, u32, u32, u32, u32)) {
        self.ampdu_fail_no_ba.store(buckets.0, Ordering::Relaxed);
        self.ampdu_fail_timeout.store(buckets.1, Ordering::Relaxed);
        self.ampdu_fail_hw_err.store(buckets.2, Ordering::Relaxed);
        self.ampdu_fail_drain.store(buckets.3, Ordering::Relaxed);
        self.ampdu_fail_submit.store(buckets.4, Ordering::Relaxed);
    }

    #[inline]
    pub fn update_ampdu_probe(&self, probe: AmpduProbeTelemetry) {
        self.ampdu_partial_ba
            .store(probe.partial_ba, Ordering::Relaxed);
        self.ampdu_hw_ba_miss
            .store(probe.hw_ba_miss, Ordering::Relaxed);
        self.ap_ht_cap.store(probe.ap_ht_cap, Ordering::Relaxed);
        self.ap_ht_ampdu.store(probe.ap_ht_ampdu, Ordering::Relaxed);
        self.ampdu_max_sub.store(probe.max_sub, Ordering::Relaxed);
        self.ampdu_delims.store(probe.delims, Ordering::Relaxed);
        self.ampdu_ack_st_mask
            .store(probe.ack_st_mask, Ordering::Relaxed);
        self.ampdu_ack_st_last
            .store(probe.ack_st_last, Ordering::Relaxed);
        self.ampdu_ok_le4.store(probe.ok_le4, Ordering::Relaxed);
        self.ampdu_ok_gt4.store(probe.ok_gt4, Ordering::Relaxed);
        self.ampdu_noba_le4.store(probe.noba_le4, Ordering::Relaxed);
        self.ampdu_noba_gt4.store(probe.noba_gt4, Ordering::Relaxed);
        self.rts_ok.store(probe.rts_ok, Ordering::Relaxed);
        self.rts_no_cts.store(probe.rts_no_cts, Ordering::Relaxed);
        self.rts_no_ba.store(probe.rts_no_ba, Ordering::Relaxed);
        self.direct_ok.store(probe.direct_ok, Ordering::Relaxed);
        self.direct_no_ba
            .store(probe.direct_no_ba, Ordering::Relaxed);
        self.rts_sel.store(probe.rts_sel, Ordering::Relaxed);
        self.be_aifsn.store(probe.be_aifsn, Ordering::Relaxed);
        self.be_cw_min.store(probe.be_cw_min, Ordering::Relaxed);
        self.be_cw.store(probe.be_cw, Ordering::Relaxed);
        self.burst_mcs.store(probe.burst_mcs, Ordering::Relaxed);
    }

    /// Stores the hardware statistics counters of the Wi-Fi MAC.
    #[inline]
    pub fn update_mac_hw(&self, counters: [u32; MAC_HW_LEN]) {
        for (cell, value) in self.mac_hw.iter().zip(counters) {
            cell.store(value, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn update_wifi_rx_recycle_err(&self, count: u32) {
        self.wifi_rx_recycle_err.store(count, Ordering::Relaxed);
    }

    #[inline]
    pub fn update_wifi_rx_irq_diags(&self, overflow: u32, reload_timeouts: u32) {
        self.wifi_rx_overflow.store(overflow, Ordering::Relaxed);
        self.wifi_rx_reload_to
            .store(reload_timeouts, Ordering::Relaxed);
    }

    #[inline]
    pub fn update_wifi_rx_ring_heals(&self, skips: u32, rescues: u32) {
        self.wifi_rx_skips.store(skips, Ordering::Relaxed);
        self.wifi_rx_rescues.store(rescues, Ordering::Relaxed);
    }

    /// Stores the number of data frames dropped at a full Ethernet RX queue.
    pub fn update_wifi_rx_eth_drops(&self, drops: u32) {
        self.wifi_rx_eth_drops.store(drops, Ordering::Relaxed);
    }

    #[inline]
    pub fn update_tx_err_diag(&self, snap: [u32; 8]) {
        self.tx_err_last.store(snap[0], Ordering::Relaxed);
        self.tx_pmd_last.store(snap[1], Ordering::Relaxed);
        self.tx_plcp0_last.store(snap[2], Ordering::Relaxed);
        self.tx_plcp1_last.store(snap[3], Ordering::Relaxed);
        self.tx_int_last.store(snap[4], Ordering::Relaxed);
        self.tx_coex_p_last.store(snap[5], Ordering::Relaxed);
        self.tx_coex_s_last.store(snap[6], Ordering::Relaxed);
        self.tx_coex_b_last.store(snap[7], Ordering::Relaxed);
    }

    #[inline]
    pub fn update_tx_global_reset(&self, count: u32) {
        self.tx_global_reset.store(count, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_roam_scan(&self) {
        self.roam_scans.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_roam_handoff(&self) {
        self.roam_handoffs.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn roam_scans(&self) -> u32 {
        self.roam_scans.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn roam_handoffs(&self) -> u32 {
        self.roam_handoffs.load(Ordering::Relaxed)
    }
}

impl Default for FwStats {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl FwStatsSnapshot {
    /// Creates a new zeroed [`FwStatsSnapshot`].
    pub const fn new() -> Self {
        Self {
            sensor_frame_period_us: 0,
            frame_bytes: 0,
            c1_pushed: 0,
            c1_dropped: 0,
            ring_full_events: 0,
            soi_miss: 0,
            overflow_aborts: 0,
            c0_spsc_cycles: 0,
            c0_net_cycles: 0,
            c0_p80_cycles: 0,
            c0_p81_cycles: 0,
            max_loop_latency_us: 0,
            p81_frames_sent: 0,
            p81_frames_superseded: 0,
            c0_validation_failures: 0,
            sccb_errors: 0,
            send_partial: 0,
            ring_build_failures: 0,
            i2s_stop_timeouts: 0,
            wifi_tx_mbps_x2: 0,
            wifi_tx_primary_ok: 0,
            wifi_tx_fallback_ok: 0,
            roam_scans: 0,
            roam_handoffs: 0,
            ampdu_ba_active: 0,
            ampdu_addba_st: 999,
            ampdu_tx_ok: 0,
            ampdu_tx_fail: 0,
            ampdu_subframes_tx: 0,
            ba_acks_rx: 0,
            ba_subframes_acked: 0,
            ampdu_fail_no_ba: 0,
            ampdu_fail_timeout: 0,
            ampdu_fail_hw_err: 0,
            ampdu_fail_drain: 0,
            ampdu_fail_submit: 0,
            ampdu_partial_ba: 0,
            ampdu_hw_ba_miss: 0,
            ap_ht_cap: 0,
            ap_ht_ampdu: 0,
            ampdu_max_sub: 0,
            ampdu_delims: 0,
            ampdu_ack_st_mask: 0,
            ampdu_ack_st_last: 999,
            ampdu_ok_le4: 0,
            ampdu_ok_gt4: 0,
            ampdu_noba_le4: 0,
            ampdu_noba_gt4: 0,
            rts_ok: 0,
            rts_no_cts: 0,
            rts_no_ba: 0,
            direct_ok: 0,
            direct_no_ba: 0,
            rts_sel: 0,
            be_aifsn: 0,
            be_cw_min: 0,
            be_cw: 0,
            burst_mcs: 999,
            mac_hw: [0; MAC_HW_LEN],
            wifi_rx_recycle_err: 0,
            wifi_rx_overflow: 0,
            wifi_rx_reload_to: 0,
            wifi_rx_skips: 0,
            wifi_rx_rescues: 0,
            wifi_rx_eth_drops: 0,
            tx_err_last: 0,
            tx_pmd_last: 0,
            tx_plcp0_last: 0,
            tx_plcp1_last: 0,
            tx_int_last: 0,
            tx_coex_p_last: 0,
            tx_coex_s_last: 0,
            tx_coex_b_last: 0,
            tx_global_reset: 0,
        }
    }
}

/// Paints stack sentinel pattern (`0xA5`) across the buffer.
///
/// # Safety
/// Caller must ensure `base` is valid for writes of `len` bytes when non-null
/// and `len > 0`.
// JUSTIFICATION: Stack sentinel painting requires raw pointer volatile writes
// to prevent the compiler from eliding stack pattern initialization.
// SAFETY:
// 1. Preconditions: `base` is valid for writes of `len` bytes when non-null.
// 2. Alignment: `u8` requires alignment 1, so any non-null pointer is aligned.
// 3. Provenance & Lifetime: Pointer points to allocated task stack storage.
// 4. Aliasing: Caller guarantees exclusive access during stack sentinel paint.
// 5. Volatile Semantics: `write_volatile` guarantees writes are not elided.
// 6. Panic Safety: Operations are non-panicking byte writes.
pub unsafe fn paint_stack_sentinel(base: *mut u8, len: usize) {
    if base.is_null() || len == 0 {
        return;
    }
    let mut i = 0usize;
    while i < len {
        // JUSTIFICATION: Volatile write required for stack memory painting.
        // SAFETY:
        // 1. Preconditions: `base` is non-null and valid for `len` bytes.
        // 2. Alignment: `u8` alignment 1; `base.add(i)` remains aligned.
        // 3. Provenance & Lifetime: `i < len` keeps pointer in allocated range.
        // 4. Aliasing: Caller guarantees exclusive access.
        // 5. Volatile Semantics: `write_volatile` writes byte without elision.
        // 6. Panic Safety: Addition and write cannot panic or unwind.
        unsafe {
            core::ptr::write_volatile(base.add(i), 0xA5);
        }
        i += 1;
    }
}

/// Byte offset of the 4-byte `esp-hal 1.3.0` Core 1 stack guard word.
pub const ESP_HAL_STACK_GUARD_OFFSET: usize = 60;
/// Byte length of the `esp-hal 1.3.0` stack guard word (`[60..64]`).
pub const ESP_HAL_STACK_GUARD_LEN: usize = 4;

/// Minimum refresh interval (milliseconds) between full Core 1 stack canary
/// scans inside `GET /status` (`PERF-059`).
pub const STACK_HWM_CACHE_MS: u64 = 1_000;

/// Monotonic 1-second cache for the Core 1 stack high-water mark so rapid
/// `/status` polls avoid re-scanning 8 KB of SRAM on every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackHwmCache {
    last_scan_ms: u64,
    cached_hwm: u32,
    valid: bool,
}

impl StackHwmCache {
    /// Creates an empty stack high-water mark cache.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_scan_ms: 0,
            cached_hwm: 0,
            valid: false,
        }
    }

    /// Returns the cached stack high-water mark when `now_ms` is within
    /// [`STACK_HWM_CACHE_MS`] of the previous scan, or runs a fresh volatile
    /// scan otherwise.
    ///
    /// # Safety
    /// Caller must ensure `base` is valid for reads of `len` bytes when
    /// non-null and `len > 0`.
    // JUSTIFICATION: Caches volatile stack-canary inspection over raw stack
    // pointers without creating references to live stack frames.
    // SAFETY: Caller upholds `base` validity for reads of `len` bytes when
    // non-null and `len > 0`.
    #[inline(never)]
    pub unsafe fn sample(&mut self, base: *const u8, len: usize, now_ms: u64) -> u32 {
        if self.valid && now_ms.saturating_sub(self.last_scan_ms) < STACK_HWM_CACHE_MS {
            return self.cached_hwm;
        }
        // JUSTIFICATION: Delegates stack canary inspection to the volatile scanner.
        // SAFETY:
        // 1. Preconditions: Caller upholds `base` validity for reads of `len` bytes.
        // 2. Alignment: Checked inside `measure_stack_hwm_volatile`.
        // 3. Provenance & Lifetime: Forwarded unchanged from caller.
        // 4. Aliasing: Volatile reads form zero Rust references.
        // 5. Volatile Semantics: Handled inside `measure_stack_hwm_volatile`.
        // 6. Panic Safety: Non-panicking pointer arithmetic and reads.
        let hwm = unsafe { measure_stack_hwm_volatile(base, len) };
        self.cached_hwm = hwm;
        self.last_scan_ms = now_ms;
        self.valid = true;
        hwm
    }
}

impl Default for StackHwmCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Measures stack high water mark (used bytes) from bottom up to first
/// modified byte using volatile reads, skipping the 4-byte `esp-hal 1.3.0`
/// stack guard word at `[60..64]` so true stack depth at offset `>= 64` is
/// reported while keeping stack-guard protection enabled (Invariant 69).
///
/// # Safety
/// Caller must ensure `base` is valid for reads of `len` bytes when non-null
/// and `len > 0`.
// JUSTIFICATION: Stack HWM inspection reads task stack memory using volatile
// raw pointers without forming invalid references to live or uninitialized
// stack frames.
// SAFETY:
// 1. Preconditions: `base` is valid for reads of `len` bytes when non-null.
// 2. Alignment: `u32` reads require 4-byte alignment; byte fallback uses 1.
// 3. Provenance & Lifetime: Points to allocated task stack memory.
// 4. Aliasing: Raw pointer read does not create `&[u8]` references.
// 5. Volatile Semantics: `read_volatile` prevents dead-code optimization.
// 6. Panic Safety: Loop only performs non-panicking pointer arithmetic and
//    volatile reads.
pub unsafe fn measure_stack_hwm_volatile(base: *const u8, len: usize) -> u32 {
    const GUARD_END: usize = ESP_HAL_STACK_GUARD_OFFSET + ESP_HAL_STACK_GUARD_LEN;
    const SENTINEL_WORD: u32 = 0xA5A5_A5A5;
    if base.is_null() || len == 0 {
        return 0;
    }
    let mut unused = 0usize;
    let aligned_base = base.align_offset(core::mem::align_of::<u32>()) == 0;
    while unused < len {
        if len >= GUARD_END && unused == ESP_HAL_STACK_GUARD_OFFSET {
            unused = GUARD_END;
            continue;
        }
        let guard_overlap = len >= GUARD_END
            && unused < GUARD_END
            && unused.saturating_add(4) > ESP_HAL_STACK_GUARD_OFFSET;
        if aligned_base && (unused & 3) == 0 && unused.saturating_add(4) <= len && !guard_overlap {
            // JUSTIFICATION: Word-wide volatile read of 4 aligned 0xA5 stack canary bytes.
            // SAFETY:
            // 1. Preconditions: `base` is valid for `len` bytes and `unused + 4 <= len`.
            // 2. Alignment: `base.align_offset(4) == 0` and `(unused & 3) == 0`.
            // 3. Provenance & Lifetime: `base.add(unused)` stays in stack.
            // 4. Aliasing: No references are constructed; raw volatile read only.
            // 5. Volatile Semantics: `read_volatile` fetches live SRAM state.
            // 6. Panic Safety: Non-panicking pointer arithmetic and word read.
            let word = unsafe { core::ptr::read_volatile(base.add(unused).cast::<u32>()) };
            if word == SENTINEL_WORD {
                unused += 4;
                continue;
            }
        }
        // JUSTIFICATION: Raw volatile read of stack canary sentinel byte.
        // SAFETY:
        // 1. Preconditions: `base` is non-null and valid for `len` bytes.
        // 2. Alignment: `u8` alignment 1; `base.add(unused)` is aligned.
        // 3. Provenance & Lifetime: `unused < len` keeps pointer in range.
        // 4. Aliasing: No references are constructed; raw volatile read only.
        // 5. Volatile Semantics: `read_volatile` fetches live memory state.
        // 6. Panic Safety: Non-panicking pointer arithmetic and byte read.
        let val = unsafe { core::ptr::read_volatile(base.add(unused)) };
        if val != 0xA5 {
            break;
        }
        unused += 1;
    }
    (len - unused) as u32
}

/// Measures stack high water mark (used bytes) by delegating to
/// [`measure_stack_hwm_volatile`].
///
/// # Safety
/// Caller must ensure `base` is valid for reads of `len` bytes when non-null
/// and `len > 0`.
// JUSTIFICATION: Preserves public crate API while delegating directly to the
// single null-guarded volatile stack canary scanner.
// SAFETY:
// 1. Preconditions: Caller upholds `base` validity for reads of `len` bytes.
// 2. Alignment: `u8` has alignment 1; valid for any non-null byte address.
// 3. Provenance & Lifetime: Forwarded to `measure_stack_hwm_volatile`.
// 4. Aliasing: Raw volatile reads create zero Rust references.
// 5. Volatile Semantics: Delegated to `read_volatile` scan loop.
// 6. Panic Safety: Non-panicking delegation.
#[inline]
pub unsafe fn measure_stack_hwm(base: *const u8, len: usize) -> u32 {
    // JUSTIFICATION: Forward caller safety invariants to volatile HWM scanner.
    // SAFETY:
    // 1. Preconditions: Caller guarantees `base` is valid for `len` bytes.
    // 2. Alignment: `u8` alignment 1 is satisfied for all byte pointers.
    // 3. Provenance & Lifetime: Preserved across direct pointer forwarding.
    // 4. Aliasing: No references constructed.
    // 5. Volatile Semantics: Handled by `measure_stack_hwm_volatile`.
    // 6. Panic Safety: Cannot panic or unwind.
    unsafe { measure_stack_hwm_volatile(base, len) }
}

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

/// Formats a 32-byte SHA-256 digest into a 64-byte lowercase hex string.
pub fn format_sha256_hex<'a>(digest: &[u8; 32], out: &'a mut [u8; 64]) -> &'a str {
    let mut i = 0usize;
    while i < 32 {
        let b = digest[i];
        out[i * 2] = HEX_CHARS[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_CHARS[(b & 0x0F) as usize];
        i += 1;
    }
    core::str::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ccount_host_stub() {
        let c1 = ccount();
        let c2 = ccount();
        assert_eq!(c2, c1 + 240);
    }

    #[test]
    fn test_single_writer_counter64_carries_across_u32_wrap() {
        let stats = FwStats::new();
        stats.add_c0_net_cycles(u32::MAX - 9);
        stats.add_c0_net_cycles(25);
        assert_eq!(stats.c0_net_cycles(), u64::from(u32::MAX) + 16);
        assert_eq!(stats.snapshot().c0_net_cycles, u64::from(u32::MAX) + 16);
    }

    #[test]
    fn test_fw_stats_ewma_and_max_latency() {
        let stats = FwStats::new();
        stats.record_sensor_period_us(1000);
        let s1 = stats.snapshot();
        assert_eq!(s1.sensor_frame_period_us, 1000);

        // (1000 * 7 + 2000) >> 3 = 9000 >> 3 = 1125
        stats.record_sensor_period_us(2000);
        let s2 = stats.snapshot();
        assert_eq!(s2.sensor_frame_period_us, 1125);

        stats.record_frame_bytes(10_000);
        assert_eq!(stats.snapshot().frame_bytes, 10_000);
        // (10000 * 7 + 18000) >> 3 = 88000 >> 3 = 11000
        stats.record_frame_bytes(18_000);
        assert_eq!(stats.snapshot().frame_bytes, 11_000);

        stats.update_max_loop_latency_us(500);
        stats.update_max_loop_latency_us(200);
        stats.update_max_loop_latency_us(850);
        assert_eq!(stats.snapshot().max_loop_latency_us, 850);

        stats.inc_c1_pushed();
        stats.inc_c1_dropped();
        stats.inc_ring_full_events();
        stats.inc_soi_miss();
        stats.inc_overflow_aborts();
        stats.add_c0_spsc_cycles(42);
        stats.add_c0_net_cycles(100);
        stats.add_c0_p80_cycles(10);
        stats.add_c0_p81_cycles(20);
        stats.inc_p81_frames_sent();
        stats.inc_p81_frames_superseded();
        stats.inc_c0_validation_failures();
        stats.inc_sccb_errors();
        stats.inc_send_partial();
        stats.inc_ring_build_failures();
        stats.inc_i2s_stop_timeouts();
        stats.record_roam_scan();
        stats.record_roam_handoff();
        stats.update_ampdu_fail_buckets((1, 2, 3, 4, 5));
        stats.update_ampdu_probe(AmpduProbeTelemetry {
            partial_ba: 7,
            hw_ba_miss: 8,
            ap_ht_cap: 0x002C,
            ap_ht_ampdu: 0x17,
            max_sub: 8,
            delims: 0,
            ack_st_mask: 0x0002,
            ack_st_last: 1,
            ok_le4: 10,
            ok_gt4: 11,
            noba_le4: 12,
            noba_gt4: 13,
            rts_ok: 21,
            rts_no_cts: 22,
            rts_no_ba: 23,
            direct_ok: 24,
            direct_no_ba: 25,
            rts_sel: 26,
            be_aifsn: 27,
            be_cw_min: 28,
            be_cw: 29,
            burst_mcs: 6,
        });
        stats.update_wifi_rx_recycle_err(6);
        stats.update_wifi_rx_irq_diags(14, 15);
        stats.update_tx_err_diag([0x101, 0x202, 0x303, 0x404, 0x505, 0x606, 0x707, 0x808]);
        stats.update_tx_global_reset(9);

        let snap = stats.snapshot();
        assert_eq!(snap.tx_global_reset, 9);
        assert_eq!(snap.tx_err_last, 0x101);
        assert_eq!(snap.tx_pmd_last, 0x202);
        assert_eq!(snap.tx_plcp0_last, 0x303);
        assert_eq!(snap.tx_plcp1_last, 0x404);
        assert_eq!(snap.tx_int_last, 0x505);
        assert_eq!(snap.tx_coex_p_last, 0x606);
        assert_eq!(snap.tx_coex_s_last, 0x707);
        assert_eq!(snap.tx_coex_b_last, 0x808);
        assert_eq!(snap.c1_pushed, 1);
        assert_eq!(snap.c1_dropped, 1);
        assert_eq!(snap.ring_full_events, 1);
        assert_eq!(snap.soi_miss, 1);
        assert_eq!(snap.overflow_aborts, 1);
        assert_eq!(snap.c0_spsc_cycles, 42);
        assert_eq!(snap.c0_net_cycles, 100);
        assert_eq!(snap.c0_p80_cycles, 10);
        assert_eq!(snap.c0_p81_cycles, 20);
        assert_eq!(snap.p81_frames_sent, 1);
        assert_eq!(snap.p81_frames_superseded, 1);
        assert_eq!(snap.c0_validation_failures, 1);
        assert_eq!(snap.sccb_errors, 1);
        assert_eq!(snap.send_partial, 1);
        assert_eq!(snap.ring_build_failures, 1);
        assert_eq!(snap.i2s_stop_timeouts, 1);
        assert_eq!(snap.roam_scans, 1);
        assert_eq!(snap.roam_handoffs, 1);
        assert_eq!(snap.ampdu_fail_no_ba, 1);
        assert_eq!(snap.ampdu_fail_timeout, 2);
        assert_eq!(snap.ampdu_fail_hw_err, 3);
        assert_eq!(snap.ampdu_fail_drain, 4);
        assert_eq!(snap.ampdu_fail_submit, 5);
        assert_eq!(snap.ampdu_partial_ba, 7);
        assert_eq!(snap.ampdu_hw_ba_miss, 8);
        assert_eq!(snap.ap_ht_cap, 0x002C);
        assert_eq!(snap.ap_ht_ampdu, 0x17);
        assert_eq!(snap.ampdu_max_sub, 8);
        assert_eq!(snap.ampdu_delims, 0);
        assert_eq!(snap.ampdu_ack_st_mask, 0x0002);
        assert_eq!(snap.ampdu_ack_st_last, 1);
        assert_eq!(snap.ampdu_ok_le4, 10);
        assert_eq!(snap.ampdu_ok_gt4, 11);
        assert_eq!(snap.ampdu_noba_le4, 12);
        assert_eq!(snap.ampdu_noba_gt4, 13);
        assert_eq!(snap.rts_ok, 21);
        assert_eq!(snap.rts_no_cts, 22);
        assert_eq!(snap.rts_no_ba, 23);
        assert_eq!(snap.direct_ok, 24);
        assert_eq!(snap.direct_no_ba, 25);
        assert_eq!(snap.rts_sel, 26);
        assert_eq!(snap.be_aifsn, 27);
        assert_eq!(snap.be_cw_min, 28);
        assert_eq!(snap.be_cw, 29);
        assert_eq!(snap.burst_mcs, 6);
        let counters = core::array::from_fn(|i| 100 + i as u32);
        stats.update_mac_hw(counters);
        assert_eq!(stats.snapshot().mac_hw, counters);
        assert_eq!(snap.wifi_rx_recycle_err, 6);
        assert_eq!(snap.wifi_rx_overflow, 14);
        assert_eq!(snap.wifi_rx_reload_to, 15);
        stats.update_wifi_rx_ring_heals(16, 17);
        assert_eq!(stats.snapshot().wifi_rx_skips, 16);
        assert_eq!(stats.snapshot().wifi_rx_rescues, 17);
        stats.update_wifi_rx_eth_drops(18);
        assert_eq!(stats.snapshot().wifi_rx_eth_drops, 18);
        assert_eq!(stats.roam_scans(), 1);
        assert_eq!(stats.roam_handoffs(), 1);
    }

    #[test]
    fn test_reset_reason_label_mapping_and_masking() {
        assert_eq!(reset_reason_label(0), "unknown");
        assert_eq!(reset_reason_label(1), "poweron");
        assert_eq!(reset_reason_label(2), "unknown");
        assert_eq!(reset_reason_label(3), "sw_reset");
        assert_eq!(reset_reason_label(4), "owdt_reset");
        assert_eq!(reset_reason_label(5), "deepsleep");
        assert_eq!(reset_reason_label(6), "sdio_reset");
        assert_eq!(reset_reason_label(7), "tg0wdt_sys");
        assert_eq!(reset_reason_label(8), "tg1wdt_sys");
        assert_eq!(reset_reason_label(9), "rtcwdt_sys");
        assert_eq!(reset_reason_label(10), "intrusion");
        assert_eq!(reset_reason_label(11), "tgwdt_cpu");
        assert_eq!(reset_reason_label(12), "sw_cpu_reset");
        assert_eq!(reset_reason_label(13), "rtcwdt_cpu");
        assert_eq!(reset_reason_label(14), "ext_cpu");
        assert_eq!(reset_reason_label(15), "brownout");
        assert_eq!(reset_reason_label(16), "rtcwdt_rtc");
        assert_eq!(reset_reason_label(17), "unknown");
        assert_eq!(reset_reason_label(63), "unknown");
        assert_eq!(reset_reason_label((0xDEAD_BEE0 & !0x3F) | 1), "poweron");
        assert_eq!(reset_reason_label(0xFFFF_FFC0 | 12), "sw_cpu_reset");
    }

    #[test]
    fn test_stack_sentinel_and_measure_hwm() {
        let mut stack = [0u8; 128];
        // JUSTIFICATION: Test initializes stack memory for canary verification.
        // SAFETY:
        // 1. Preconditions: `stack` is non-null with length 128.
        // 2. Alignment: `u8` requires alignment 1.
        // 3. Provenance & Lifetime: Local `stack` lives for test scope.
        // 4. Aliasing: Exclusive mutable pointer before slice reads.
        // 5. Volatile Semantics: `write_volatile` paints 0xA5 pattern.
        // 6. Panic Safety: Bounded write loop cannot panic or unwind.
        unsafe {
            paint_stack_sentinel(stack.as_mut_ptr(), 128);
        }
        for byte in &stack {
            assert_eq!(*byte, 0xA5);
        }

        // Null and zero-length guards return 0 safely.
        // JUSTIFICATION: Test verifies null and zero-length safety guards.
        // SAFETY:
        // 1. Preconditions: Null/zero inputs hit early return before deref.
        // 2. Alignment: No dereference occurs when null or `len == 0`.
        // 3. Provenance & Lifetime: No memory accessed.
        // 4. Aliasing: No references created.
        // 5. Volatile Semantics: Returns prior to `read_volatile`.
        // 6. Panic Safety: Early return cannot panic.
        let hwm_null = unsafe { measure_stack_hwm(core::ptr::null(), 128) };
        assert_eq!(hwm_null, 0);

        // Initially 0 bytes used
        // JUSTIFICATION: Test inspects pristine canary pattern.
        // SAFETY:
        // 1. Preconditions: `stack` is non-null and valid for 128 bytes.
        // 2. Alignment: `u8` requires alignment 1.
        // 3. Provenance & Lifetime: Local `stack` array lives for test scope.
        // 4. Aliasing: Raw pointer read forms no conflicting references.
        // 5. Volatile Semantics: `read_volatile` reads initialized stack bytes.
        // 6. Panic Safety: Bounded scan cannot panic or unwind.
        let hwm0 = unsafe { measure_stack_hwm(stack.as_ptr(), 128) };
        assert_eq!(hwm0, 0);

        // Dirty upper 32 bytes (indices 96..128)
        stack[96..128].fill(0x55);
        // JUSTIFICATION: Test inspects partially dirty canary pattern.
        // SAFETY:
        // 1. Preconditions: `stack` is non-null and valid for 128 bytes.
        // 2. Alignment: `u8` requires alignment 1.
        // 3. Provenance & Lifetime: Local `stack` array lives for test scope.
        // 4. Aliasing: Raw pointer read forms no conflicting references.
        // 5. Volatile Semantics: `read_volatile` reads initialized stack bytes.
        // 6. Panic Safety: Bounded scan cannot panic or unwind.
        let hwm1 = unsafe { measure_stack_hwm(stack.as_ptr(), 128) };
        assert_eq!(hwm1, 32);

        // Dirty from byte 10 onwards
        stack[10] = 0xAA;
        // JUSTIFICATION: Test inspects deeply modified stack canary pattern.
        // SAFETY:
        // 1. Preconditions: `stack` is non-null and valid for 128 bytes.
        // 2. Alignment: `u8` requires alignment 1.
        // 3. Provenance & Lifetime: Local `stack` array lives for test scope.
        // 4. Aliasing: Raw pointer read forms no conflicting references.
        // 5. Volatile Semantics: `read_volatile` reads initialized stack bytes.
        // 6. Panic Safety: Bounded scan cannot panic or unwind.
        let hwm2 = unsafe { measure_stack_hwm(stack.as_ptr(), 128) };
        assert_eq!(hwm2, 118);
        // JUSTIFICATION: Test verifies volatile stack HWM scanner parity.
        // SAFETY:
        // 1. Preconditions: `stack` is non-null and valid for 128 bytes.
        // 2. Alignment: `u8` requires alignment 1.
        // 3. Provenance & Lifetime: Local `stack` array lives for test scope.
        // 4. Aliasing: Raw pointer read forms no conflicting references.
        // 5. Volatile Semantics: `read_volatile` reads initialized stack bytes.
        // 6. Panic Safety: Bounded scan cannot panic or unwind.
        let hwm_vol = unsafe { measure_stack_hwm_volatile(stack.as_ptr(), 128) };
        assert_eq!(hwm_vol, 118);
    }

    #[test]
    fn test_measure_stack_hwm_skips_esp_hal_guard_at_60() {
        let mut stack = [0xA5u8; 256];
        stack[60..64].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        // JUSTIFICATION: Test verifies the 4-byte guard word at [60..64] is skipped.
        // SAFETY:
        // 1. Preconditions: `stack` is non-null and valid for 256 bytes.
        // 2. Alignment: `u8` requires alignment 1.
        // 3. Provenance & Lifetime: Local `stack` lives for test scope.
        // 4. Aliasing: Raw pointer read creates zero references.
        // 5. Volatile Semantics: `read_volatile` reads initialized stack bytes.
        // 6. Panic Safety: Bounded scan cannot panic or unwind.
        let hwm_guard_only = unsafe { measure_stack_hwm_volatile(stack.as_ptr(), 256) };
        assert_eq!(hwm_guard_only, 0);
        stack[192..256].fill(0x5A);
        // JUSTIFICATION: Test verifies real usage above offset 64 is reported.
        // SAFETY:
        // 1. Preconditions: `stack` is non-null and valid for 256 bytes.
        // 2. Alignment: `u8` requires alignment 1.
        // 3. Provenance & Lifetime: Local `stack` lives for test scope.
        // 4. Aliasing: Raw pointer read creates zero references.
        // 5. Volatile Semantics: `read_volatile` reads initialized stack bytes.
        // 6. Panic Safety: Bounded scan cannot panic or unwind.
        let hwm_used = unsafe { measure_stack_hwm_volatile(stack.as_ptr(), 256) };
        assert_eq!(hwm_used, 64);
    }

    #[test]
    fn test_format_sha256_hex() {
        let digest: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let mut out = [0u8; 64];
        let hex_str = format_sha256_hex(&digest, &mut out);
        assert_eq!(
            hex_str,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_stack_hwm_cache_and_word_scan_exactness() {
        #[repr(C, align(4))]
        struct AlignedStack([u8; 256]);
        let mut aligned = AlignedStack([0xA5u8; 256]);
        aligned.0[60..64].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        aligned.0[195..256].fill(0x33);

        let mut cache = StackHwmCache::new();
        // JUSTIFICATION: Test verifies aligned u32 word scan and 1s cache TTL.
        // SAFETY:
        // 1. Preconditions: `aligned.0` is valid for 256 bytes.
        // 2. Alignment: `AlignedStack` is 4-byte aligned.
        // 3. Provenance & Lifetime: Local buffer outlives all calls.
        // 4. Aliasing: Raw volatile reads form zero references.
        // 5. Volatile Semantics: `read_volatile` inspects live bytes.
        // 6. Panic Safety: Bounded scan cannot panic.
        let first = unsafe { cache.sample(aligned.0.as_ptr(), 256, 1_000) };
        assert_eq!(first, 61);

        aligned.0[150..195].fill(0x44);
        // JUSTIFICATION: Test verifies TTL cache avoids redundant scans within 1000 ms.
        // SAFETY: Same valid stack buffer as above.
        let cached = unsafe { cache.sample(aligned.0.as_ptr(), 256, 1_999) };
        assert_eq!(cached, 61);

        // JUSTIFICATION: Test verifies TTL refresh observes updated stack depth.
        // SAFETY: Same valid stack buffer as above.
        let refreshed = unsafe { cache.sample(aligned.0.as_ptr(), 256, 2_000) };
        assert_eq!(refreshed, 106);

        // JUSTIFICATION: Test verifies unaligned base pointer safety under Miri.
        // SAFETY: `aligned.0[1..]` is valid for 255 bytes with alignment 1.
        let unaligned = unsafe { measure_stack_hwm_volatile(aligned.0.as_ptr().add(1), 255) };
        assert_eq!(unaligned, 196);
    }
}
