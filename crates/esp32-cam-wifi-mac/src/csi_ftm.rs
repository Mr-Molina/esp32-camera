//! Hardware Channel State Information (CSI) and IEEE 802.11mc Fine Timing Measurement (FTM).
//!
//! Gated behind the opt-in `csi-ftm` Cargo feature so default firmware Flash
//! footprint remains unaffected when CSI/FTM is not enabled.

use core::fmt;

use crate::dma_ring::WifiRxCtrl;

/// Public Action frame category code (IEEE 802.11-2016 §9.4.1.11).
pub const PUBLIC_ACTION_CATEGORY: u8 = 0x04;

/// Public Action code for Initial / Trigger FTM Request (IEEE 802.11-2016 §9.6.8.1).
pub const FTM_REQUEST_ACTION: u8 = 0x20;

/// Public Action code for Fine Timing Measurement frame (IEEE 802.11-2016 §9.6.8.1).
pub const FTM_MEASUREMENT_ACTION: u8 = 0x21;

/// Minimum byte length of an FTM Measurement Public Action body:
/// `Category(1) + Action(1) + DialogToken(1) + FollowUpDialogToken(1) + TOD(6) + TOA(6) + TOD_Err(2) + TOA_Err(2)`.
pub const FTM_FRAME_MIN_LEN: usize = 20;

/// Maximum FTM burst measurements retained in a single [`FtmSession`].
pub const MAX_FTM_BURST_MEASUREMENTS: usize = 64;

/// Callback invoked when a hardware CSI RX packet is captured.
pub type CsiRxCallback = fn(&CsiRxInfo<'_>);

/// Errors returned by CSI configuration, IQ parsing, and FTM session operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsiFtmError {
    /// Invalid CSI configuration parameter (e.g. `shift > 15` or `manu_scale > 1`).
    InvalidConfig,
    /// Input buffer is too short or malformed.
    BufferTooShort,
    /// Frame is not a valid 802.11mc FTM Public Action frame.
    InvalidFrame,
    /// FTM session is not in a valid state for the requested operation.
    InvalidState,
    /// FTM burst measurement table is full.
    BurstFull,
}

impl fmt::Display for CsiFtmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("invalid CSI or FTM configuration"),
            Self::BufferTooShort => f.write_str("buffer too short for CSI/FTM payload"),
            Self::InvalidFrame => f.write_str("invalid 802.11mc FTM action frame"),
            Self::InvalidState => f.write_str("invalid FTM session state"),
            Self::BurstFull => f.write_str("FTM burst measurement buffer full"),
        }
    }
}

/// Hardware Channel State Information (CSI) capture configuration.
///
/// Mirrors ESP32 `wifi_csi_config_t` baseband and MAC filter controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsiConfig {
    /// Enable legacy L-LTF subcarrier capture.
    pub lltf_en: bool,
    /// Enable HT-LTF subcarrier capture.
    pub htltf_en: bool,
    /// Enable STBC HT-LTF2 subcarrier capture.
    pub stbc_htltf2_en: bool,
    /// Merge L-LTF and HT-LTF when receiving HT packets.
    pub ltf_merge_en: bool,
    /// Enable baseband channel filter across adjacent subcarriers.
    pub channel_filter_en: bool,
    /// Manual scaling enable (`0` = auto, `1` = manual left-shift by `shift`).
    pub manu_scale: u8,
    /// Manual left-shift bits (`0..=15`) when `manu_scale != 0`.
    pub shift: u8,
}

impl Default for CsiConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl CsiConfig {
    /// Returns the default CSI capture configuration in a `const` context.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lltf_en: true,
            htltf_en: true,
            stbc_htltf2_en: true,
            ltf_merge_en: true,
            channel_filter_en: true,
            manu_scale: 0,
            shift: 0,
        }
    }

    /// Validates `manu_scale` (`0..=1`) and `shift` (`0..=15`).
    pub const fn validate(&self) -> Result<(), CsiFtmError> {
        if self.manu_scale > 1 || self.shift > 15 {
            return Err(CsiFtmError::InvalidConfig);
        }
        Ok(())
    }
}

/// Parsed CSI capture metadata and subcarrier IQ buffer view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsiRxInfo<'a> {
    /// Hardware RX metadata header.
    pub rx_ctrl: WifiRxCtrl,
    /// Source MAC address (`addr2`) of the captured 802.11 frame.
    pub mac: [u8; 6],
    /// Destination MAC address (`addr1`) of the captured 802.11 frame.
    pub dmac: [u8; 6],
    /// Indicates the first 4 bytes of `raw_iq` are invalid due to ESP32 hardware errata.
    pub first_word_invalid: bool,
    /// Raw CSI IQ byte slice `(imag, real)` pairs as captured from RX DMA.
    pub raw_iq: &'a [u8],
    /// 802.11 sequence number (`0xFFFF` for control frames without sequence control).
    pub rx_seq: u16,
}

/// Iterator over complex `(i8, i8)` subcarrier IQ pairs in [`CsiRxInfo`].
#[derive(Debug, Clone)]
pub struct CsiSubcarrierIter<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Iterator for CsiSubcarrierIter<'_> {
    type Item = (i8, i8);

    fn next(&mut self) -> Option<Self::Item> {
        let pair = self.bytes.get(self.offset..self.offset + 2)?;
        self.offset += 2;
        Some((pair[0] as i8, pair[1] as i8))
    }
}

impl<'a> CsiRxInfo<'a> {
    /// Extracts a [`CsiRxInfo`] from an RX MPDU and its associated CSI DMA byte slice.
    pub fn from_rx_buffer(
        rx_ctrl: WifiRxCtrl,
        mpdu: &'a [u8],
        csi_buf: &'a [u8],
        first_word_invalid: bool,
    ) -> Result<Self, CsiFtmError> {
        if mpdu.len() < 10 {
            return Err(CsiFtmError::BufferTooShort);
        }
        let mut dmac = [0u8; 6];
        dmac.copy_from_slice(&mpdu[4..10]);

        let mut mac = [0u8; 6];
        if mpdu.len() >= 16 {
            mac.copy_from_slice(&mpdu[10..16]);
        }

        // Control frames (type == 1 -> (fc0 & 0x0C) == 0x04) do not carry sequence control.
        let is_ctrl = (mpdu[0] & 0x0C) == 0x04;
        let rx_seq = if !is_ctrl && mpdu.len() >= 24 {
            u16::from_le_bytes([mpdu[22], mpdu[23]]) >> 4
        } else {
            0xFFFF
        };

        Ok(Self {
            rx_ctrl,
            mac,
            dmac,
            first_word_invalid,
            raw_iq: csi_buf,
            rx_seq,
        })
    }

    #[inline]
    fn valid_iq_bytes(&self) -> &'a [u8] {
        let start = if self.first_word_invalid { 4 } else { 0 };
        self.raw_iq.get(start..).unwrap_or(&[])
    }

    /// Returns the number of valid complex `(i8, i8)` subcarriers.
    #[must_use]
    pub fn subcarrier_count(&self) -> usize {
        self.valid_iq_bytes().len() / 2
    }

    /// Iterates over valid complex `(i8, i8)` subcarrier pairs, skipping the
    /// first 4 bytes when `first_word_invalid` is `true`.
    #[must_use]
    pub fn subcarriers(&self) -> CsiSubcarrierIter<'a> {
        CsiSubcarrierIter {
            bytes: self.valid_iq_bytes(),
            offset: 0,
        }
    }

    /// Copies valid `(i8, i8)` subcarrier pairs into `out` and returns the count copied.
    pub fn copy_subcarriers(&self, out: &mut [(i8, i8)]) -> usize {
        let mut count = 0;
        for (dst, iq) in out.iter_mut().zip(self.subcarriers()) {
            *dst = iq;
            count += 1;
        }
        count
    }

    /// Computes squared integer magnitude `i^2 + q^2` for a subcarrier `(i, q)` pair.
    #[inline]
    #[must_use]
    pub const fn amplitude_sq(iq: (i8, i8)) -> u16 {
        let i = iq.0 as i32;
        let q = iq.1 as i32;
        (i * i + q * q) as u16
    }
}

/// FTM session operating role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtmRole {
    /// Initiator sends Initial FTM Request and computes RTT/distance from responder timestamps.
    Initiator,
    /// Responder replies to FTM Requests and records calibrated T1/T4 timestamps.
    Responder,
}

/// FTM session status codes (aligned with `wifi_ftm_status_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtmStatus {
    /// FTM exchange succeeded.
    Success,
    /// Peer does not support FTM.
    Unsupported,
    /// Peer rejected FTM configuration.
    ConfRejected,
    /// Peer did not respond.
    NoResponse,
    /// General FTM failure.
    Fail,
    /// No valid measurements collected.
    NoValidMsmt,
    /// Terminated by user.
    UserTerm,
}

/// FTM state machine state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtmState {
    /// Session idle / not started.
    Idle,
    /// Initiator waiting for peer FTM frames.
    BurstActive,
    /// Responder listening for FTM Requests.
    Listening,
    /// Session finished with final status.
    Completed(FtmStatus),
}

/// Configuration for an FTM Initiator or Responder session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FtmConfig {
    /// Peer MAC address (Responder MAC for Initiator, or broadcast/zero for Responder).
    pub peer_mac: [u8; 6],
    /// Primary channel (`1..=14`).
    pub channel: u8,
    /// Requested number of FTM frames in the burst (`0` = no preference, or `16/24/32/64`).
    pub frm_count: u8,
    /// Requested burst period in 100 ms units (`0..=100`).
    pub burst_period_100ms: u8,
    /// Responder T1 (TOD) hardware calibration offset in picoseconds.
    pub t1_cal_offset_ps: i64,
    /// Responder T4 (TOA) hardware calibration offset in picoseconds.
    pub t4_cal_offset_ps: i64,
}

impl Default for FtmConfig {
    fn default() -> Self {
        Self {
            peer_mac: [0; 6],
            channel: 1,
            frm_count: 16,
            burst_period_100ms: 2,
            t1_cal_offset_ps: 0,
            t4_cal_offset_ps: 0,
        }
    }
}

/// Single FTM measurement exchange `(t1, t2, t3, t4)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FtmMeasurement {
    /// Dialog token of the FTM frame.
    pub dialog_token: u8,
    /// Responder Time of Departure (TOD) in picoseconds.
    pub t1_ps: u64,
    /// Initiator Time of Arrival (TOA) in picoseconds.
    pub t2_ps: u64,
    /// Initiator ACK Time of Departure (TOD) in picoseconds.
    pub t3_ps: u64,
    /// Responder ACK Time of Arrival (TOA) in picoseconds.
    pub t4_ps: u64,
    /// Computed Round-Trip Time in picoseconds: `(t4 - t1) - (t3 - t2)`.
    pub rtt_ps: i64,
    /// Estimated one-way distance in centimeters.
    pub distance_cm: i64,
    /// Received signal strength in dBm.
    pub rssi: i8,
}

/// 48-bit 0.1 ns (100 ps) IEEE 802.11mc TOD/TOA counter wraparound period in picoseconds.
const FTM_TS_48_PERIOD_PS: i128 = (1i128 << 48) * 100;
const FTM_TS_48_HALF_PERIOD_PS: i128 = FTM_TS_48_PERIOD_PS / 2;

impl FtmMeasurement {
    /// Computes RTT in picoseconds `rtt_ps = (t4 - t1) - (t3 - t2)` and one-way distance in cm.
    ///
    /// Adjusts for 48-bit 0.1 ns TOD/TOA counter wraparound and clamps out-of-range
    /// RTT deltas to `i64::MIN..=i64::MAX` so `rtt_ps` and `distance_cm` stay consistent.
    #[must_use]
    pub const fn compute(
        dialog_token: u8,
        t1_ps: u64,
        t2_ps: u64,
        t3_ps: u64,
        t4_ps: u64,
        rssi: i8,
    ) -> Self {
        let mut resp_delta = (t4_ps as i128) - (t1_ps as i128);
        if (t1_ps as i128) < FTM_TS_48_PERIOD_PS
            && (t4_ps as i128) < FTM_TS_48_PERIOD_PS
            && resp_delta < -FTM_TS_48_HALF_PERIOD_PS
        {
            resp_delta += FTM_TS_48_PERIOD_PS;
        }
        let mut init_delta = (t3_ps as i128) - (t2_ps as i128);
        if (t2_ps as i128) < FTM_TS_48_PERIOD_PS
            && (t3_ps as i128) < FTM_TS_48_PERIOD_PS
            && init_delta < -FTM_TS_48_HALF_PERIOD_PS
        {
            init_delta += FTM_TS_48_PERIOD_PS;
        }
        let rtt_i128 = resp_delta - init_delta;
        let rtt_clamped = if rtt_i128 > i64::MAX as i128 {
            i64::MAX as i128
        } else if rtt_i128 < i64::MIN as i128 {
            i64::MIN as i128
        } else {
            rtt_i128
        };
        // c / 2 ≈ 0.0149896229 cm/ps
        let dist_cm = (rtt_clamped * 14_989_623) / 1_000_000_000;
        Self {
            dialog_token,
            t1_ps,
            t2_ps,
            t3_ps,
            t4_ps,
            rtt_ps: rtt_clamped as i64,
            distance_cm: dist_cm as i64,
            rssi,
        }
    }
}

/// Encodes a 64-bit picosecond timestamp into 48-bit 0.1 ns (100 ps) wire units.
#[inline]
fn encode_ts_48_100ps(ps: u64, out: &mut [u8]) -> Result<(), CsiFtmError> {
    if out.len() < 6 {
        return Err(CsiFtmError::BufferTooShort);
    }
    let units = (ps / 100) & 0x0000_FFFF_FFFF_FFFF;
    let le = units.to_le_bytes();
    out[..6].copy_from_slice(&le[..6]);
    Ok(())
}

/// Decodes a 48-bit 0.1 ns (100 ps) wire timestamp into picoseconds.
#[inline]
fn decode_ts_48_100ps(bytes: &[u8]) -> Result<u64, CsiFtmError> {
    if bytes.len() < 6 {
        return Err(CsiFtmError::BufferTooShort);
    }
    let mut buf = [0u8; 8];
    buf[..6].copy_from_slice(&bytes[..6]);
    Ok(u64::from_le_bytes(buf).saturating_mul(100))
}

/// IEEE 802.11mc Fine Timing Measurement (FTM) Initiator / Responder session.
#[derive(Debug, Clone)]
pub struct FtmSession {
    role: FtmRole,
    state: FtmState,
    config: FtmConfig,
    next_dialog_token: u8,
    pending_t2_ps: u64,
    pending_t3_ps: u64,
    pending_dialog_token: u8,
    pending_rssi: i8,
    measurements: [FtmMeasurement; MAX_FTM_BURST_MEASUREMENTS],
    measurement_count: usize,
}

impl FtmSession {
    /// Creates a new [`FtmSession`] in the given [`FtmRole`].
    #[must_use]
    pub const fn new(role: FtmRole, config: FtmConfig) -> Self {
        const EMPTY: FtmMeasurement = FtmMeasurement {
            dialog_token: 0,
            t1_ps: 0,
            t2_ps: 0,
            t3_ps: 0,
            t4_ps: 0,
            rtt_ps: 0,
            distance_cm: 0,
            rssi: 0,
        };
        Self {
            role,
            state: match role {
                FtmRole::Initiator => FtmState::BurstActive,
                FtmRole::Responder => FtmState::Listening,
            },
            config,
            next_dialog_token: 1,
            pending_t2_ps: 0,
            pending_t3_ps: 0,
            pending_dialog_token: 0,
            pending_rssi: 0,
            measurements: [EMPTY; MAX_FTM_BURST_MEASUREMENTS],
            measurement_count: 0,
        }
    }

    /// Returns the session role.
    #[must_use]
    pub const fn role(&self) -> FtmRole {
        self.role
    }

    /// Returns the current session state.
    #[must_use]
    pub const fn state(&self) -> FtmState {
        self.state
    }

    /// Returns the active session configuration.
    #[must_use]
    pub const fn config(&self) -> &FtmConfig {
        &self.config
    }

    /// Updates Responder T1/T4 calibration offsets in picoseconds.
    pub fn set_responder_cal_offset(&mut self, t1_offset_ps: i64, t4_offset_ps: i64) {
        self.config.t1_cal_offset_ps = t1_offset_ps;
        self.config.t4_cal_offset_ps = t4_offset_ps;
    }

    /// Builds an 802.11mc Public Action Initial FTM Request body into `out`.
    ///
    /// Wire format: `[Category(0x04), Action(0x20), Trigger(0/1)]`.
    pub fn build_initial_ftm_request(
        &self,
        trigger: bool,
        out: &mut [u8],
    ) -> Result<usize, CsiFtmError> {
        if self.role != FtmRole::Initiator || self.state != FtmState::BurstActive {
            return Err(CsiFtmError::InvalidState);
        }
        if out.len() < 3 {
            return Err(CsiFtmError::BufferTooShort);
        }
        out[0] = PUBLIC_ACTION_CATEGORY;
        out[1] = FTM_REQUEST_ACTION;
        out[2] = u8::from(trigger);
        Ok(3)
    }

    /// Parses an incoming Initial FTM Request Public Action body and returns the `trigger` flag.
    pub fn parse_ftm_request(action_body: &[u8]) -> Result<bool, CsiFtmError> {
        if action_body.len() < 3 {
            return Err(CsiFtmError::BufferTooShort);
        }
        if action_body[0] != PUBLIC_ACTION_CATEGORY || action_body[1] != FTM_REQUEST_ACTION {
            return Err(CsiFtmError::InvalidFrame);
        }
        Ok(action_body[2] != 0)
    }

    /// Builds an 802.11mc Public Action FTM Measurement body into `out`,
    /// applying Responder `t1_cal_offset_ps` and `t4_cal_offset_ps`.
    ///
    /// Returns `(dialog_token, bytes_written)`.
    pub fn build_ftm_frame(
        &mut self,
        follow_up_token: u8,
        raw_t1_ps: u64,
        raw_t4_ps: u64,
        out: &mut [u8],
    ) -> Result<(u8, usize), CsiFtmError> {
        if self.role != FtmRole::Responder || self.state != FtmState::Listening {
            return Err(CsiFtmError::InvalidState);
        }
        if out.len() < FTM_FRAME_MIN_LEN {
            return Err(CsiFtmError::BufferTooShort);
        }

        let token = self.next_dialog_token;
        self.next_dialog_token = if token == u8::MAX { 1 } else { token + 1 };

        let cal_t1 = raw_t1_ps.saturating_add_signed(self.config.t1_cal_offset_ps);
        let cal_t4 = raw_t4_ps.saturating_add_signed(self.config.t4_cal_offset_ps);

        out[0] = PUBLIC_ACTION_CATEGORY;
        out[1] = FTM_MEASUREMENT_ACTION;
        out[2] = token;
        out[3] = follow_up_token;
        encode_ts_48_100ps(cal_t1, &mut out[4..10])?;
        encode_ts_48_100ps(cal_t4, &mut out[10..16])?;
        out[16..20].fill(0); // TOD_Error / TOA_Error
        Ok((token, FTM_FRAME_MIN_LEN))
    }

    /// Processes a received FTM Public Action frame on the Initiator.
    ///
    /// When `follow_up_dialog_token` matches the previous FTM frame's `dialog_token`,
    /// computes and stores a [`FtmMeasurement`].
    pub fn handle_initiator_rx(
        &mut self,
        action_body: &[u8],
        rx_t2_ps: u64,
        tx_ack_t3_ps: u64,
        rssi: i8,
    ) -> Result<Option<FtmMeasurement>, CsiFtmError> {
        if self.role != FtmRole::Initiator || self.state != FtmState::BurstActive {
            return Err(CsiFtmError::InvalidState);
        }
        if action_body.len() < FTM_FRAME_MIN_LEN {
            return Err(CsiFtmError::BufferTooShort);
        }
        if action_body[0] != PUBLIC_ACTION_CATEGORY || action_body[1] != FTM_MEASUREMENT_ACTION {
            return Err(CsiFtmError::InvalidFrame);
        }

        let dialog_token = action_body[2];
        let follow_up_token = action_body[3];
        let t1_ps = decode_ts_48_100ps(&action_body[4..10])?;
        let t4_ps = decode_ts_48_100ps(&action_body[10..16])?;

        let mut completed = None;
        if follow_up_token != 0 && follow_up_token == self.pending_dialog_token {
            if self.measurement_count >= MAX_FTM_BURST_MEASUREMENTS {
                return Err(CsiFtmError::BurstFull);
            }
            let m = FtmMeasurement::compute(
                follow_up_token,
                t1_ps,
                self.pending_t2_ps,
                self.pending_t3_ps,
                t4_ps,
                self.pending_rssi,
            );
            self.measurements[self.measurement_count] = m;
            self.measurement_count += 1;
            completed = Some(m);
        }

        if dialog_token != 0 {
            self.pending_dialog_token = dialog_token;
            self.pending_t2_ps = rx_t2_ps;
            self.pending_t3_ps = tx_ack_t3_ps;
            self.pending_rssi = rssi;
        } else {
            self.pending_dialog_token = 0;
            self.pending_t2_ps = 0;
            self.pending_t3_ps = 0;
            self.pending_rssi = 0;
            self.state = FtmState::Completed(if self.measurement_count > 0 {
                FtmStatus::Success
            } else {
                FtmStatus::NoValidMsmt
            });
        }

        Ok(completed)
    }

    /// Returns collected burst measurements.
    #[must_use]
    pub fn measurements(&self) -> &[FtmMeasurement] {
        &self.measurements[..self.measurement_count]
    }

    /// Computes mean RTT in picoseconds across all collected burst measurements.
    #[must_use]
    pub fn mean_rtt_ps(&self) -> Option<i64> {
        if self.measurement_count == 0 {
            return None;
        }
        let sum: i128 = self.measurements[..self.measurement_count]
            .iter()
            .map(|m| i128::from(m.rtt_ps))
            .sum();
        Some((sum / self.measurement_count as i128) as i64)
    }

    /// Computes mean estimated distance in centimeters across all collected burst measurements.
    #[must_use]
    pub fn mean_distance_cm(&self) -> Option<i64> {
        if self.measurement_count == 0 {
            return None;
        }
        let sum: i128 = self.measurements[..self.measurement_count]
            .iter()
            .map(|m| i128::from(m.distance_cm))
            .sum();
        Some((sum / self.measurement_count as i128) as i64)
    }

    /// Ends the FTM session.
    pub fn end(&mut self, status: FtmStatus) {
        self.pending_dialog_token = 0;
        self.pending_t2_ps = 0;
        self.pending_t3_ps = 0;
        self.pending_rssi = 0;
        self.state = FtmState::Completed(status);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csi_iq_parser_skips_invalid_first_word_and_decodes_subcarriers() {
        let mut mpdu = [0u8; 24];
        mpdu[0] = 0x08; // Data frame
        mpdu[4..10].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // dmac
        mpdu[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]); // mac
        mpdu[22] = 0x50; // seq = 5 -> (0x0050 >> 4) = 5

        let csi_buf: [u8; 10] = [
            0x01, 0x02, 0x03, 0x04, // invalid first word
            0xFB, 0x0A, // (-5, 10)
            0x14, 0xEC, // (20, -20)
            0x00, 0x7F, // (0, 127)
        ];
        let rx_ctrl = WifiRxCtrl::parse(&[0; 7]);
        let info =
            CsiRxInfo::from_rx_buffer(rx_ctrl, &mpdu, &csi_buf, true).expect("valid CSI RX buffer");

        assert_eq!(info.mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(info.dmac, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(info.rx_seq, 5);
        assert_eq!(info.subcarrier_count(), 3);

        let mut out = [(0i8, 0i8); 4];
        let n = info.copy_subcarriers(&mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0], (-5, 10));
        assert_eq!(out[1], (20, -20));
        assert_eq!(out[2], (0, 127));
        assert_eq!(CsiRxInfo::amplitude_sq(out[0]), 125);
    }

    #[test]
    fn ftm_rtt_and_distance_calculation() {
        // t1 = 1_000_000 ps, t2 = 1_050_000 ps, t3 = 1_250_000 ps, t4 = 1_220_000 ps
        // rtt_ps = (t4 - t1) - (t3 - t2) = 220_000 - 200_000 = 20_000 ps (20 ns -> ~300 cm)
        let m = FtmMeasurement::compute(1, 1_000_000, 1_050_000, 1_250_000, 1_220_000, -45);
        assert_eq!(m.rtt_ps, 20_000);
        assert!(
            (298..=301).contains(&m.distance_cm),
            "distance_cm={}",
            m.distance_cm
        );
    }

    #[test]
    fn ftm_initiator_responder_burst_with_cal_offset() {
        let mut resp = FtmSession::new(
            FtmRole::Responder,
            FtmConfig {
                t1_cal_offset_ps: 500,
                t4_cal_offset_ps: -500,
                ..FtmConfig::default()
            },
        );
        let mut init = FtmSession::new(FtmRole::Initiator, FtmConfig::default());

        let mut req_buf = [0u8; 32];
        let req_len = init
            .build_initial_ftm_request(true, &mut req_buf)
            .expect("build req");
        assert!(req_len >= 3);
        assert_eq!(req_buf[0], PUBLIC_ACTION_CATEGORY);
        assert_eq!(req_buf[1], FTM_REQUEST_ACTION);
        assert_eq!(FtmSession::parse_ftm_request(&req_buf[..req_len]), Ok(true));

        // Responder sends FTM #1 (token 1), Initiator receives at t2, sends ACK at t3
        let mut ftm1_buf = [0u8; 32];
        let (tok1, len1) = resp.build_ftm_frame(0, 0, 0, &mut ftm1_buf).expect("ftm1");
        assert_eq!(tok1, 1);
        let res1 = init
            .handle_initiator_rx(&ftm1_buf[..len1], 1_050_000, 1_250_000, -42)
            .expect("handle ftm1");
        assert!(res1.is_none());

        // Responder sends FTM #2 carrying calibrated t1 (999_500 + 500 = 1_000_000) and t4 (1_220_500 - 500 = 1_220_000)
        let mut ftm2_buf = [0u8; 32];
        let (tok2, len2) = resp
            .build_ftm_frame(tok1, 999_500, 1_220_500, &mut ftm2_buf)
            .expect("ftm2");
        assert_eq!(tok2, 2);

        let res2 = init
            .handle_initiator_rx(&ftm2_buf[..len2], 2_050_000, 2_250_000, -40)
            .expect("handle ftm2")
            .expect("measurement");
        assert_eq!(res2.rtt_ps, 20_000);
        assert_eq!(init.mean_rtt_ps(), Some(20_000));
        assert!(init.mean_distance_cm().is_some());
    }

    #[test]
    fn ftm_compute_clamps_overflow_and_handles_48bit_wraparound() {
        // Large timestamp delta exceeding i64::MAX must clamp rather than wrap to -1.
        let m_max = FtmMeasurement::compute(1, 0, 0, 0, u64::MAX, -40);
        assert_eq!(m_max.rtt_ps, i64::MAX);
        assert!(m_max.distance_cm > 0);

        let m_min = FtmMeasurement::compute(1, u64::MAX, 0, 0, 0, -40);
        assert_eq!(m_min.rtt_ps, i64::MIN);
        assert!(m_min.distance_cm < 0);

        // 48-bit 0.1 ns TOD/TOA wraparound: t1 just before 2^48 * 100 ps, t4 wrapped past 0.
        let period = (1u64 << 48) * 100;
        let t1 = period - 100_000;
        let t4 = 120_000; // resp_delta = 220_000 ps
        let m_wrap = FtmMeasurement::compute(2, t1, 1_050_000, 1_250_000, t4, -45);
        assert_eq!(m_wrap.rtt_ps, 20_000);
    }

    #[test]
    fn ftm_session_enforces_state_and_clears_pending_on_completion_or_end() {
        let mut resp = FtmSession::new(FtmRole::Responder, FtmConfig::default());
        let mut init = FtmSession::new(FtmRole::Initiator, FtmConfig::default());

        let mut ftm1 = [0u8; 32];
        let (tok1, len1) = resp.build_ftm_frame(0, 0, 0, &mut ftm1).expect("ftm1");
        assert!(init
            .handle_initiator_rx(&ftm1[..len1], 1_050_000, 1_250_000, -40)
            .expect("rx1")
            .is_none());

        // Final FTM frame with dialog_token == 0 completes the burst.
        let mut ftm_done = [0u8; 32];
        let (_, len2) = resp
            .build_ftm_frame(tok1, 1_000_000, 1_220_000, &mut ftm_done)
            .expect("ftm2");
        ftm_done[2] = 0; // dialog_token == 0 terminates burst
        assert!(init
            .handle_initiator_rx(&ftm_done[..len2], 0, 0, -40)
            .expect("rx final")
            .is_some());
        assert_eq!(init.state(), FtmState::Completed(FtmStatus::Success));
        assert_eq!(init.measurements().len(), 1);

        // Replayed FTM frames and request building after completion must fail with InvalidState.
        assert_eq!(
            init.handle_initiator_rx(&ftm_done[..len2], 0, 0, -40),
            Err(CsiFtmError::InvalidState)
        );
        let mut req = [0u8; 8];
        assert_eq!(
            init.build_initial_ftm_request(true, &mut req),
            Err(CsiFtmError::InvalidState)
        );

        // Ended responder refuses to build further FTM frames.
        resp.end(FtmStatus::UserTerm);
        assert_eq!(
            resp.build_ftm_frame(0, 0, 0, &mut ftm1),
            Err(CsiFtmError::InvalidState)
        );
    }
}
