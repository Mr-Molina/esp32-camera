//! 802.11d Country IE, 802.11h CSA, 802.11k RRM, 802.11v BTM, 802.11r FT,
//! `ScanConfig`, and background RSSI-threshold roaming.

use core::fmt;
use esp32_cam_wpa2::crypto::aes::{aes_unwrap, omac1_aes_128_vector};
use esp32_cam_wpa2::crypto::hash::ct_eq;

use crate::frames_80211::{build_mgmt_frame, volatile_zeroize, FrameError};
use crate::sta_fsm::CountryCode;

/// IEEE 802.11 scan mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanType {
    /// Active scan transmitting Probe Requests on allowed channels.
    #[default]
    Active,
    /// Passive scan listening only for Beacons.
    Passive,
}

/// Configurable Wi-Fi scan parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanConfig<'a> {
    /// Optional target SSID filter (`None` = wildcard scan).
    pub ssid: Option<&'a [u8]>,
    /// Optional target BSSID filter (`None` = any BSSID).
    pub bssid: Option<[u8; 6]>,
    /// Bitmask of 2.4 GHz channels (`bit (ch - 1)` for `ch in 1..=14`; `0` = all country-allowed).
    pub channel_mask: u16,
    /// Active vs passive scan mode.
    pub scan_type: ScanType,
    /// Whether to retain hidden-SSID beacons (`ssid_len == 0`).
    pub show_hidden: bool,
    /// `(min_ms, max_ms)` dwell range per channel during active scans.
    pub active_dwell_ms: (u16, u16),
    /// Dwell time per channel during passive scans.
    pub passive_dwell_ms: u16,
}

impl Default for ScanConfig<'_> {
    fn default() -> Self {
        Self {
            ssid: None,
            bssid: None,
            channel_mask: 0,
            scan_type: ScanType::Active,
            show_hidden: false,
            active_dwell_ms: (30, 120),
            passive_dwell_ms: 150,
        }
    }
}

impl ScanConfig<'_> {
    /// Returns `true` if `channel` is permitted by both `channel_mask` and `country`.
    #[must_use]
    pub const fn allows_channel(&self, channel: u8, country: CountryCode) -> bool {
        if channel == 0 || channel > country.max_channel() {
            return false;
        }
        if self.channel_mask == 0 {
            return true;
        }
        (self.channel_mask & (1u16 << (channel - 1))) != 0
    }

    /// Returns `(is_passive, dwell_ms)` for `channel` under `country`.
    #[must_use]
    pub const fn channel_dwell(&self, channel: u8, country: CountryCode) -> (bool, u16) {
        let passive =
            matches!(self.scan_type, ScanType::Passive) || country.is_passive_channel(channel);
        let dwell = if passive {
            self.passive_dwell_ms
        } else {
            self.active_dwell_ms.1
        };
        (passive, dwell)
    }
}

/// Regulatory country selection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountryPolicy {
    /// Fixed manual regulatory domain.
    Manual(CountryCode),
    /// Automatically adopt regulatory domain from 802.11d Country IEs in Beacons/Probe Responses.
    Auto80211d,
}

impl Default for CountryPolicy {
    fn default() -> Self {
        Self::Manual(CountryCode::World)
    }
}

/// Parsed 802.11d Country IE (Tag 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountryIe {
    pub code: [u8; 3],
    pub first_channel: u8,
    pub num_channels: u8,
    pub max_tx_power_dbm: i8,
}

/// Maps a 3-byte 802.11d country string to [`CountryCode`].
#[must_use]
pub const fn country_code_from_alpha3(code: &[u8; 3]) -> CountryCode {
    match (code[0], code[1]) {
        (b'J', b'P') => CountryCode::Jp,
        (b'U', b'S') | (b'C', b'A') => CountryCode::Us,
        (b'E', b'U')
        | (b'D', b'E')
        | (b'F', b'R')
        | (b'G', b'B')
        | (b'N', b'L')
        | (b'I', b'T')
        | (b'E', b'S') => CountryCode::Eu,
        _ => CountryCode::World,
    }
}

/// Parses an 802.11d Country IE payload (Tag 7 body, `>= 6` bytes).
#[must_use]
pub fn parse_country_ie(payload: &[u8]) -> Option<CountryIe> {
    if payload.len() < 6 {
        return None;
    }
    Some(CountryIe {
        code: [payload[0], payload[1], payload[2]],
        first_channel: payload[3],
        num_channels: payload[4],
        max_tx_power_dbm: payload[5] as i8,
    })
}

/// Parsed 802.11h Channel Switch Announcement (Tag 37 or Tag 60).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsaInfo {
    pub mode: u8,
    pub new_channel: u8,
    pub count: u8,
    pub op_class: Option<u8>,
}

/// Parses Tag 37 Channel Switch Announcement payload (3 bytes).
#[must_use]
pub fn parse_csa_ie(payload: &[u8]) -> Option<CsaInfo> {
    if payload.len() < 3 {
        return None;
    }
    let new_channel = payload[1];
    if new_channel == 0 || new_channel > 14 {
        return None;
    }
    Some(CsaInfo {
        mode: payload[0],
        new_channel,
        count: payload[2],
        op_class: None,
    })
}

/// Parses Tag 60 Extended Channel Switch Announcement payload (4 bytes).
#[must_use]
pub fn parse_ext_csa_ie(payload: &[u8]) -> Option<CsaInfo> {
    if payload.len() < 4 {
        return None;
    }
    let new_channel = payload[2];
    if new_channel == 0 || new_channel > 14 {
        return None;
    }
    Some(CsaInfo {
        mode: payload[0],
        new_channel,
        count: payload[3],
        op_class: Some(payload[1]),
    })
}

/// Searches a Beacon or Probe Response MPDU for Tag 37 or Tag 60 CSA IE.
#[must_use]
pub fn find_csa_ie_in_beacon(mpdu: &[u8]) -> Option<CsaInfo> {
    if mpdu.len() < 36 {
        return None;
    }
    let mut ies = &mpdu[36..];
    while ies.len() >= 2 {
        let id = ies[0];
        let len = ies[1] as usize;
        if ies.len() < 2 + len {
            break;
        }
        let payload = &ies[2..2 + len];
        if id == 37 {
            if let Some(info) = parse_csa_ie(payload) {
                return Some(info);
            }
        } else if id == 60 {
            if let Some(info) = parse_ext_csa_ie(payload) {
                return Some(info);
            }
        }
        ies = &ies[2 + len..];
    }
    None
}

/// Parses a Spectrum Management (`Category 0, Action 4`) or Public Action (`Category 4, Action 4`) CSA frame body.
#[must_use]
pub fn parse_csa_action(body: &[u8]) -> Option<CsaInfo> {
    if body.len() < 5 {
        return None;
    }
    match (body[0], body[1]) {
        (0, 4) => {
            if body.len() >= 7 && body[2] == 37 {
                let ie_len = body[3] as usize;
                if ie_len >= 3 {
                    body.get(4..4 + ie_len).and_then(parse_csa_ie)
                } else {
                    None
                }
            } else {
                None
            }
        }
        (4, 4) => parse_ext_csa_ie(&body[2..]),
        _ => None,
    }
}

/// Writes a Tag 37 CSA IE (`5` bytes) into `out` and returns `5`.
pub fn build_csa_ie(out: &mut [u8], mode: u8, new_channel: u8, count: u8) -> usize {
    if out.len() < 5 {
        return 0;
    }
    out[0] = 37;
    out[1] = 3;
    out[2] = mode;
    out[3] = new_channel;
    out[4] = count;
    5
}

/// Tracks an active 802.11h Channel Switch Announcement countdown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CsaState {
    pub pending: Option<CsaInfo>,
}

impl CsaState {
    /// Creates an empty CSA state.
    #[must_use]
    pub const fn empty() -> Self {
        Self { pending: None }
    }

    /// Arms a new CSA. Returns `Some(new_channel)` immediately if `info.count == 0`.
    pub fn arm(&mut self, info: CsaInfo) -> Option<u8> {
        if info.count == 0 {
            self.pending = None;
            Some(info.new_channel)
        } else {
            self.pending = Some(info);
            None
        }
    }

    /// Advances the CSA countdown by one beacon interval.
    ///
    /// Returns `Some(new_channel)` when the countdown reaches zero.
    pub fn on_beacon_tick(&mut self) -> Option<u8> {
        let mut info = self.pending?;
        if info.count <= 1 {
            self.pending = None;
            Some(info.new_channel)
        } else {
            info.count -= 1;
            self.pending = Some(info);
            None
        }
    }
}

/// 802.11k / 802.11v Neighbor Report entry (Tag 52).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NeighborReportEntry {
    pub bssid: [u8; 6],
    pub bssid_info: u32,
    pub op_class: u8,
    pub channel: u8,
    pub phy_type: u8,
}

impl NeighborReportEntry {
    /// Creates an empty neighbor report entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bssid: [0u8; 6],
            bssid_info: 0,
            op_class: 0,
            channel: 0,
            phy_type: 0,
        }
    }
}

/// Builds an 802.11k Radio Measurement Neighbor Report Request (`Category 5, Action 4`).
pub fn build_neighbor_report_req(
    out: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    dialog_token: u8,
    ssid: Option<&[u8]>,
    seq: u16,
) -> Result<usize, FrameError> {
    let mut body = [0u8; 40];
    body[0] = 5; // Radio Measurement
    body[1] = 4; // Neighbor Report Request
    body[2] = dialog_token;
    let mut body_len = 3;
    if let Some(s) = ssid {
        if s.len() > 32 {
            return Err(FrameError::InvalidPayload);
        }
        body[3] = 0; // SSID subelement
        body[4] = s.len() as u8;
        body[5..5 + s.len()].copy_from_slice(s);
        body_len = 5 + s.len();
    }
    build_mgmt_frame(out, 0x0D, bssid, sta_mac, bssid, &body[..body_len], seq)
}

/// Parses an 802.11k Neighbor Report Response (`Category 5, Action 5`) action body.
#[must_use]
pub fn parse_neighbor_report_resp(
    body: &[u8],
    out: &mut [NeighborReportEntry],
) -> Option<(u8, usize)> {
    if body.len() < 3 || body[0] != 5 || body[1] != 5 {
        return None;
    }
    let dialog_token = body[2];
    let count = parse_neighbor_report_ies(&body[3..], out);
    Some((dialog_token, count))
}

fn parse_neighbor_report_ies(mut ies: &[u8], out: &mut [NeighborReportEntry]) -> usize {
    let mut count = 0usize;
    while ies.len() >= 2 && count < out.len() {
        let id = ies[0];
        let len = ies[1] as usize;
        if ies.len() < 2 + len {
            break;
        }
        let payload = &ies[2..2 + len];
        if id == 52 && payload.len() >= 13 {
            let mut bssid = [0u8; 6];
            bssid.copy_from_slice(&payload[..6]);
            let bssid_info = u32::from_le_bytes([payload[6], payload[7], payload[8], payload[9]]);
            out[count] = NeighborReportEntry {
                bssid,
                bssid_info,
                op_class: payload[10],
                channel: payload[11],
                phy_type: payload[12],
            };
            count += 1;
        }
        ies = &ies[2 + len..];
    }
    count
}

/// Parsed 802.11v BSS Transition Management Request (`Category 10, Action 7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtmRequest {
    pub dialog_token: u8,
    pub request_mode: u8,
    pub disassoc_timer: u16,
    pub validity_interval: u8,
    pub candidate_count: usize,
    pub candidates: [NeighborReportEntry; 4],
}

/// Parses an 802.11v BTM Request action body (`Category 10, Action 7`).
#[must_use]
pub fn parse_btm_req(body: &[u8]) -> Option<BtmRequest> {
    if body.len() < 7 || body[0] != 10 || body[1] != 7 {
        return None;
    }
    let dialog_token = body[2];
    let request_mode = body[3];
    let disassoc_timer = u16::from_le_bytes([body[4], body[5]]);
    let validity_interval = body[6];
    let mut off = 7usize;
    // Bit 3: BSS Termination Included -> 12-byte BSS Termination Duration subelement.
    if (request_mode & 0x08) != 0 {
        off = off.saturating_add(12);
    }
    // Bit 4: ESS Disassociation Imminent -> Session Information URL (1 + url_len).
    if (request_mode & 0x10) != 0 && off < body.len() {
        let url_len = body[off] as usize;
        off = off.saturating_add(1 + url_len);
    }
    let mut candidates = [NeighborReportEntry::default(); 4];
    let candidate_count = if (request_mode & 0x01) != 0 && off < body.len() {
        parse_neighbor_report_ies(&body[off..], &mut candidates)
    } else {
        0
    };
    Some(BtmRequest {
        dialog_token,
        request_mode,
        disassoc_timer,
        validity_interval,
        candidate_count,
        candidates,
    })
}

/// Builds an 802.11v BSS Transition Management Response (`Category 10, Action 8`).
#[allow(clippy::too_many_arguments)]
pub fn build_btm_resp(
    out: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    dialog_token: u8,
    status_code: u8,
    bss_termination_delay: u8,
    target_bssid: Option<[u8; 6]>,
    seq: u16,
) -> Result<usize, FrameError> {
    let mut body = [0u8; 11];
    body[0] = 10; // WNM
    body[1] = 8; // BTM Response
    body[2] = dialog_token;
    body[3] = status_code;
    body[4] = bss_termination_delay;
    let body_len = if status_code == 0 {
        if let Some(target) = target_bssid {
            body[5..11].copy_from_slice(&target);
            11
        } else {
            5
        }
    } else {
        5
    };
    build_mgmt_frame(out, 0x0D, bssid, sta_mac, bssid, &body[..body_len], seq)
}

/// Writes an 802.11r Mobility Domain IE (Tag 54, 5 bytes total) into `out`.
pub fn build_mdie(out: &mut [u8], mdid: [u8; 2], ft_capab: u8) -> usize {
    if out.len() < 5 {
        return 0;
    }
    out[0] = 54;
    out[1] = 3;
    out[2..4].copy_from_slice(&mdid);
    out[4] = ft_capab;
    5
}

/// Parses an 802.11r MDIE payload (Tag 54, 3 bytes).
#[must_use]
pub fn parse_mdie(payload: &[u8]) -> Option<([u8; 2], u8)> {
    if payload.len() < 3 {
        return None;
    }
    Some(([payload[0], payload[1]], payload[2]))
}

/// Writes an 802.11r Fast BSS Transition IE (Tag 55) with explicit MIC Control
/// and MIC fields into `out` and returns total IE length (`0` on invalid input
/// or undersized `out`).
pub fn build_ftie_with_mic(
    out: &mut [u8],
    mic_control: u16,
    mic: &[u8; 16],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    r1kh_id: Option<&[u8; 6]>,
    r0kh_id: Option<&[u8]>,
) -> usize {
    let mut sub_len = 0usize;
    if r1kh_id.is_some() {
        sub_len += 8;
    }
    if let Some(r0) = r0kh_id {
        if r0.is_empty() || r0.len() > 48 {
            return 0;
        }
        sub_len += 2 + r0.len();
    }
    let body_len = 82 + sub_len;
    if out.len() < 2 + body_len {
        return 0;
    }
    out[0] = 55;
    out[1] = body_len as u8;
    out[2..4].copy_from_slice(&mic_control.to_le_bytes());
    out[4..20].copy_from_slice(mic);
    out[20..52].copy_from_slice(anonce);
    out[52..84].copy_from_slice(snonce);
    let mut pos = 84;
    if let Some(r1) = r1kh_id {
        out[pos] = 1; // R1KH-ID subelement
        out[pos + 1] = 6;
        out[pos + 2..pos + 8].copy_from_slice(r1);
        pos += 8;
    }
    if let Some(r0) = r0kh_id {
        out[pos] = 3; // R0KH-ID subelement
        out[pos + 1] = r0.len() as u8;
        out[pos + 2..pos + 2 + r0.len()].copy_from_slice(r0);
        pos += 2 + r0.len();
    }
    pos
}

/// Writes an 802.11r Fast BSS Transition IE (Tag 55) with zeroed MIC Control
/// and MIC fields into `out` and returns total IE length.
pub fn build_ftie(
    out: &mut [u8],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    r1kh_id: Option<&[u8; 6]>,
    r0kh_id: Option<&[u8]>,
) -> usize {
    build_ftie_with_mic(out, 0, &[0u8; 16], anonce, snonce, r1kh_id, r0kh_id)
}

/// Inputs for IEEE 802.11-2020 §13.2.4 FTIE AES-128-CMAC MIC calculation/verification.
#[derive(Debug, Clone, Copy)]
pub struct FtieMicInputs<'a> {
    pub sta_addr: [u8; 6],
    pub ap_addr: [u8; 6],
    pub transaction_seq: u8,
    pub rsne: &'a [u8],
    pub mdie: &'a [u8],
    pub ftie: &'a [u8],
    pub ric: &'a [u8],
}

/// Computes the 16-byte AES-128-CMAC FTIE MIC per IEEE 802.11-2020 §13.2.4.
///
/// The MIC bytes (`ftie[4..20]`) are treated as zero during computation so the
/// caller may pass either an unpopulated or populated FTIE slice.
#[must_use]
pub fn compute_ftie_mic(kck: &[u8; 16], inputs: &FtieMicInputs<'_>) -> Option<[u8; 16]> {
    if inputs.ftie.len() < 84 || inputs.ftie[0] != 55 {
        return None;
    }
    let tx_seq = [inputs.transaction_seq];
    let zero_mic = [0u8; 16];
    let slices: [&[u8]; 9] = [
        &inputs.sta_addr,
        &inputs.ap_addr,
        &tx_seq,
        inputs.rsne,
        inputs.mdie,
        &inputs.ftie[..4],
        &zero_mic,
        &inputs.ftie[20..],
        inputs.ric,
    ];
    Some(omac1_aes_128_vector(kck, &slices))
}

/// Verifies the 16-byte AES-128-CMAC MIC inside `inputs.ftie` in constant time.
#[must_use]
pub fn verify_ftie_mic(kck: &[u8; 16], inputs: &FtieMicInputs<'_>) -> bool {
    let Some(expected) = compute_ftie_mic(kck, inputs) else {
        return false;
    };
    ct_eq(&expected, &inputs.ftie[4..20])
}

/// Parsed 802.11r FTIE (Tag 55) fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FtieData<'a> {
    pub mic_control: u16,
    pub mic: [u8; 16],
    pub anonce: [u8; 32],
    pub snonce: [u8; 32],
    pub r1kh_id: Option<[u8; 6]>,
    pub r0kh_id: Option<&'a [u8]>,
}

/// Parses an 802.11r FTIE payload (Tag 55 body, `>= 82` bytes).
#[must_use]
pub fn parse_ftie(payload: &[u8]) -> Option<FtieData<'_>> {
    if payload.len() < 82 {
        return None;
    }
    let mic_control = u16::from_le_bytes([payload[0], payload[1]]);
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&payload[2..18]);
    let mut anonce = [0u8; 32];
    let mut snonce = [0u8; 32];
    anonce.copy_from_slice(&payload[18..50]);
    snonce.copy_from_slice(&payload[50..82]);
    let mut r1kh_id = None;
    let mut r0kh_id = None;
    let mut sub = &payload[82..];
    while sub.len() >= 2 {
        let id = sub[0];
        let len = sub[1] as usize;
        if sub.len() < 2 + len {
            break;
        }
        let val = &sub[2..2 + len];
        if id == 1 && val.len() == 6 {
            let mut r1 = [0u8; 6];
            r1.copy_from_slice(val);
            r1kh_id = Some(r1);
        } else if id == 3 && !val.is_empty() {
            r0kh_id = Some(val);
        }
        sub = &sub[2 + len..];
    }
    Some(FtieData {
        mic_control,
        mic,
        anonce,
        snonce,
        r1kh_id,
        r0kh_id,
    })
}

/// Builds an 802.11r Over-the-Air FT Authentication Request (`alg = 2, seq = 1`).
#[allow(clippy::too_many_arguments)]
pub fn build_ft_auth_req(
    out: &mut [u8],
    target_bssid: [u8; 6],
    sta_mac: [u8; 6],
    seq: u16,
    rsn_ie: &[u8],
    mdid: [u8; 2],
    ft_capab: u8,
    snonce: &[u8; 32],
    r0kh_id: &[u8],
) -> Result<usize, FrameError> {
    if r0kh_id.is_empty() || r0kh_id.len() > 48 {
        return Err(FrameError::InvalidPayload);
    }
    let mut body = [0u8; 256];
    body[0..2].copy_from_slice(&2u16.to_le_bytes()); // Auth alg = 2 (FT)
    body[2..4].copy_from_slice(&1u16.to_le_bytes()); // Seq = 1
    body[4..6].copy_from_slice(&0u16.to_le_bytes()); // Status = 0
    let mut pos = 6;
    if pos + rsn_ie.len() + 5 + 84 + 2 + r0kh_id.len() > body.len() {
        return Err(FrameError::BufferTooSmall);
    }
    body[pos..pos + rsn_ie.len()].copy_from_slice(rsn_ie);
    pos += rsn_ie.len();
    let mdie_len = build_mdie(&mut body[pos..], mdid, ft_capab);
    if mdie_len == 0 {
        return Err(FrameError::BufferTooSmall);
    }
    pos += mdie_len;
    let ftie_len = build_ftie(&mut body[pos..], &[0u8; 32], snonce, None, Some(r0kh_id));
    if ftie_len == 0 {
        return Err(FrameError::BufferTooSmall);
    }
    pos += ftie_len;
    build_mgmt_frame(
        out,
        0x0B,
        target_bssid,
        sta_mac,
        target_bssid,
        &body[..pos],
        seq,
    )
}

/// Parsed 802.11r FT Authentication Request (`alg = 2, seq = 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FtAuthReqInfo<'a> {
    pub bssid: [u8; 6],
    pub mdid: [u8; 2],
    pub snonce: [u8; 32],
    pub r0kh_id: Option<&'a [u8]>,
}

/// Parses an 802.11r FT Authentication Request MPDU (`alg = 2, seq = 1`).
#[must_use]
pub fn parse_ft_auth_req(mpdu: &[u8]) -> Option<FtAuthReqInfo<'_>> {
    if mpdu.len() < 30 || (mpdu[0] & 0xFC) != 0xB0 {
        return None;
    }
    let alg = u16::from_le_bytes([mpdu[24], mpdu[25]]);
    let seq = u16::from_le_bytes([mpdu[26], mpdu[27]]);
    if alg != 2 || seq != 1 {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&mpdu[16..22]);
    let (mdid, ftie) = scan_ft_ies(&mpdu[30..]);
    let mdid = mdid?;
    let ftie = ftie?;
    Some(FtAuthReqInfo {
        bssid,
        mdid,
        snonce: ftie.snonce,
        r0kh_id: ftie.r0kh_id,
    })
}

/// Parsed 802.11r FT Authentication Response (`alg = 2, seq = 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FtAuthRespInfo<'a> {
    pub status: u16,
    pub mdid: [u8; 2],
    pub anonce: [u8; 32],
    pub snonce: [u8; 32],
    pub r1kh_id: Option<[u8; 6]>,
    pub r0kh_id: Option<&'a [u8]>,
}

/// Parses an 802.11r FT Authentication Response MPDU (`alg = 2, seq = 2`).
#[must_use]
pub fn parse_ft_auth_resp(mpdu: &[u8]) -> Option<FtAuthRespInfo<'_>> {
    if mpdu.len() < 30 || (mpdu[0] & 0xFC) != 0xB0 {
        return None;
    }
    let alg = u16::from_le_bytes([mpdu[24], mpdu[25]]);
    let seq = u16::from_le_bytes([mpdu[26], mpdu[27]]);
    if alg != 2 || seq != 2 {
        return None;
    }
    let status = u16::from_le_bytes([mpdu[28], mpdu[29]]);
    let (mdid, ftie) = scan_ft_ies(&mpdu[30..]);
    let mdid = mdid?;
    let ftie = ftie?;
    Some(FtAuthRespInfo {
        status,
        mdid,
        anonce: ftie.anonce,
        snonce: ftie.snonce,
        r1kh_id: ftie.r1kh_id,
        r0kh_id: ftie.r0kh_id,
    })
}

fn scan_ft_ies(mut ies: &[u8]) -> (Option<[u8; 2]>, Option<FtieData<'_>>) {
    let mut mdid = None;
    let mut ftie = None;
    while ies.len() >= 2 {
        let id = ies[0];
        let len = ies[1] as usize;
        if ies.len() < 2 + len {
            break;
        }
        let payload = &ies[2..2 + len];
        if id == 54 {
            if let Some((m, _)) = parse_mdie(payload) {
                mdid = Some(m);
            }
        } else if id == 55 {
            ftie = parse_ftie(payload);
        }
        ies = &ies[2 + len..];
    }
    (mdid, ftie)
}

/// Borrowed FTIE components `(anonce, snonce, r1kh_id, r0kh_id)` for Reassociation Request.
pub type FtieBuildParams<'a> = (
    &'a [u8; 32],
    &'a [u8; 32],
    Option<&'a [u8; 6]>,
    Option<&'a [u8]>,
);

/// Builds an IEEE 802.11 Reassociation Request (`Subtype 2, 0x20`).
#[allow(clippy::too_many_arguments)]
pub fn build_reassoc_req(
    out: &mut [u8],
    target_bssid: [u8; 6],
    current_ap: [u8; 6],
    sta_mac: [u8; 6],
    ssid: &[u8],
    rsn_ie: &[u8],
    mdie: Option<([u8; 2], u8)>,
    ftie: Option<FtieBuildParams<'_>>,
    seq: u16,
) -> Result<usize, FrameError> {
    if ssid.len() > 32 {
        return Err(FrameError::InvalidPayload);
    }
    let mut body = [0u8; 320];
    // Capability Info (ESS + Privacy if RSN present) + Listen Interval (10) + Current AP (6)
    let cap: u16 = if rsn_ie.is_empty() { 0x0401 } else { 0x0411 };
    body[0..2].copy_from_slice(&cap.to_le_bytes());
    body[2..4].copy_from_slice(&10u16.to_le_bytes());
    body[4..10].copy_from_slice(&current_ap);
    let mut pos = 10usize;
    body[pos] = 0x00;
    body[pos + 1] = ssid.len() as u8;
    body[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();

    // Basic supported rates (1, 2, 5.5, 11 Mbps)
    const BASIC_RATES: [u8; 6] = [0x01, 0x04, 0x82, 0x84, 0x8B, 0x96];
    body[pos..pos + BASIC_RATES.len()].copy_from_slice(&BASIC_RATES);
    pos += BASIC_RATES.len();

    if !rsn_ie.is_empty() {
        if pos + rsn_ie.len() > body.len() {
            return Err(FrameError::BufferTooSmall);
        }
        body[pos..pos + rsn_ie.len()].copy_from_slice(rsn_ie);
        pos += rsn_ie.len();
    }
    if let Some((mdid, ft_capab)) = mdie {
        let written = build_mdie(&mut body[pos..], mdid, ft_capab);
        if written == 0 {
            return Err(FrameError::BufferTooSmall);
        }
        pos += written;
    }
    if let Some((anonce, snonce, r1kh, r0kh)) = ftie {
        if let Some(r0) = r0kh {
            if r0.is_empty() || r0.len() > 48 {
                return Err(FrameError::InvalidPayload);
            }
        }
        let written = build_ftie(&mut body[pos..], anonce, snonce, r1kh, r0kh);
        if written == 0 {
            return Err(FrameError::BufferTooSmall);
        }
        pos += written;
    }
    build_mgmt_frame(
        out,
        0x02,
        target_bssid,
        sta_mac,
        target_bssid,
        &body[..pos],
        seq,
    )
}

/// Builds an IEEE 802.11r Fast BSS Transition Reassociation Request (`Subtype 2, 0x20`)
/// carrying RSNE, MDIE (Tag 54), and FTIE (Tag 55) authenticated with a
/// `transaction_seq = 5` AES-128-CMAC FTE MIC.
#[allow(clippy::too_many_arguments)]
pub fn build_ft_reassoc_req(
    out: &mut [u8],
    target_bssid: [u8; 6],
    current_ap: [u8; 6],
    sta_mac: [u8; 6],
    ssid: &[u8],
    rsn_ie: &[u8],
    mdie: ([u8; 2], u8),
    ftie: FtieBuildParams<'_>,
    kck: &[u8; 16],
    seq: u16,
) -> Result<usize, FrameError> {
    if ssid.len() > 32 {
        return Err(FrameError::InvalidPayload);
    }
    let (anonce, snonce, r1kh, r0kh) = ftie;
    if let Some(r0) = r0kh {
        if r0.is_empty() || r0.len() > 48 {
            return Err(FrameError::InvalidPayload);
        }
    }
    let mut body = [0u8; 320];
    let cap: u16 = if rsn_ie.is_empty() { 0x0401 } else { 0x0411 };
    body[0..2].copy_from_slice(&cap.to_le_bytes());
    body[2..4].copy_from_slice(&10u16.to_le_bytes());
    body[4..10].copy_from_slice(&current_ap);
    let mut pos = 10usize;
    body[pos] = 0x00;
    body[pos + 1] = ssid.len() as u8;
    body[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();

    const BASIC_RATES: [u8; 6] = [0x01, 0x04, 0x82, 0x84, 0x8B, 0x96];
    body[pos..pos + BASIC_RATES.len()].copy_from_slice(&BASIC_RATES);
    pos += BASIC_RATES.len();

    let rsne_start = pos;
    if !rsn_ie.is_empty() {
        if pos + rsn_ie.len() > body.len() {
            return Err(FrameError::BufferTooSmall);
        }
        body[pos..pos + rsn_ie.len()].copy_from_slice(rsn_ie);
        pos += rsn_ie.len();
    }
    let rsne_end = pos;

    let mdie_start = pos;
    let mdie_len = build_mdie(&mut body[pos..], mdie.0, mdie.1);
    if mdie_len == 0 {
        return Err(FrameError::BufferTooSmall);
    }
    pos += mdie_len;
    let mdie_end = pos;

    let mic_control: u16 = ((2 + usize::from(!rsn_ie.is_empty())) as u16) << 8;
    let ftie_start = pos;
    let ftie_len = build_ftie_with_mic(
        &mut body[pos..],
        mic_control,
        &[0u8; 16],
        anonce,
        snonce,
        r1kh,
        r0kh,
    );
    if ftie_len == 0 {
        return Err(FrameError::BufferTooSmall);
    }
    pos += ftie_len;
    let ftie_end = pos;

    let mic = compute_ftie_mic(
        kck,
        &FtieMicInputs {
            sta_addr: sta_mac,
            ap_addr: target_bssid,
            transaction_seq: 5,
            rsne: &body[rsne_start..rsne_end],
            mdie: &body[mdie_start..mdie_end],
            ftie: &body[ftie_start..ftie_end],
            ric: &[],
        },
    )
    .ok_or(FrameError::CryptoError)?;
    body[ftie_start + 4..ftie_start + 20].copy_from_slice(&mic);

    build_mgmt_frame(
        out,
        0x02,
        target_bssid,
        sta_mac,
        target_bssid,
        &body[..pos],
        seq,
    )
}

/// Verified 802.11r Fast BSS Transition Reassociation Response IE material
/// (`transaction_seq = 6` FTE MIC verified and optional GTK/IGTK subelements unwrapped).
#[derive(PartialEq, Eq)]
pub struct FtReassocRespVerified<'a> {
    /// Verified RSNE TLV slice (Tag 48), if included in the Reassociation Response.
    pub rsne: Option<&'a [u8]>,
    /// Unwrapped FTIE GTK subelement `(key_id, rsc, gtk_16)`.
    pub gtk: Option<(u8, u64, [u8; 16])>,
    /// Unwrapped FTIE IGTK subelement `(key_id, ipn, igtk_16)`.
    pub igtk: Option<(u16, u64, [u8; 16])>,
}

impl FtReassocRespVerified<'_> {
    /// Volatile-zeroizes any unwrapped GTK and IGTK secret material.
    pub fn zeroize(&mut self) {
        if let Some((_, _, ref mut key)) = self.gtk {
            volatile_zeroize(key);
        }
        self.gtk = None;
        if let Some((_, _, ref mut key)) = self.igtk {
            volatile_zeroize(key);
        }
        self.igtk = None;
    }
}

impl Drop for FtReassocRespVerified<'_> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for FtReassocRespVerified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FtReassocRespVerified")
            .field("rsne", &self.rsne)
            .field(
                "gtk",
                &self
                    .gtk
                    .as_ref()
                    .map(|(id, rsc, _)| (*id, *rsc, "[REDACTED]")),
            )
            .field(
                "igtk",
                &self
                    .igtk
                    .as_ref()
                    .map(|(id, ipn, _)| (*id, *ipn, "[REDACTED]")),
            )
            .finish()
    }
}

/// Verifies the 802.11r FTE MIC (`transaction_seq = 6`) over a Reassociation
/// Response IE stream and unwraps optional FTIE GTK (subelement 2) and IGTK
/// (subelement 4) payloads.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn verify_ft_reassoc_resp_ies<'a>(
    ies: &'a [u8],
    sta_addr: [u8; 6],
    ap_addr: [u8; 6],
    expected_mdid: [u8; 2],
    expected_anonce: &[u8; 32],
    expected_snonce: &[u8; 32],
    kck: &[u8; 16],
    kek: &[u8; 16],
) -> Option<FtReassocRespVerified<'a>> {
    let mut rsne: Option<&'a [u8]> = None;
    let mut mdie: Option<&'a [u8]> = None;
    let mut ftie: Option<&'a [u8]> = None;
    let mut ric_range: Option<(usize, usize)> = None;
    let mut ric_count = 0usize;
    let mut ric_closed = false;

    let mut pos = 0usize;
    while pos < ies.len() {
        if pos + 2 > ies.len() {
            return None;
        }
        let tag = ies[pos];
        let len = usize::from(ies[pos + 1]);
        let end = pos + 2 + len;
        if end > ies.len() {
            return None;
        }
        let tlv = &ies[pos..end];
        if tag == 57 || tag == 58 {
            if ric_closed {
                return None;
            }
            ric_range = match ric_range {
                None => Some((pos, end)),
                Some((start, _)) => Some((start, end)),
            };
            ric_count += 1;
        } else {
            if ric_range.is_some() {
                ric_closed = true;
            }
            match tag {
                48 => {
                    if rsne.is_some() {
                        return None;
                    }
                    rsne = Some(tlv);
                }
                54 => {
                    if mdie.is_some() {
                        return None;
                    }
                    mdie = Some(tlv);
                }
                55 => {
                    if ftie.is_some() {
                        return None;
                    }
                    ftie = Some(tlv);
                }
                _ => {}
            }
        }
        pos = end;
    }

    let mdie_tlv = mdie?;
    if mdie_tlv.len() != 5 {
        return None;
    }
    let (mdid, _) = parse_mdie(&mdie_tlv[2..])?;
    if mdid != expected_mdid {
        return None;
    }

    let ftie_tlv = ftie?;
    if ftie_tlv.len() < 84 {
        return None;
    }
    let ftie_data = parse_ftie(&ftie_tlv[2..])?;
    if !ct_eq(&ftie_data.anonce, expected_anonce) || !ct_eq(&ftie_data.snonce, expected_snonce) {
        return None;
    }
    let expected_elem_count = usize::from(rsne.is_some()) + 2 + ric_count;
    if ((ftie_data.mic_control >> 8) as usize) != expected_elem_count {
        return None;
    }

    let ric_slice = match ric_range {
        Some((start, end)) => &ies[start..end],
        None => &[],
    };
    if !verify_ftie_mic(
        kck,
        &FtieMicInputs {
            sta_addr,
            ap_addr,
            transaction_seq: 6,
            rsne: rsne.unwrap_or(&[]),
            mdie: mdie_tlv,
            ftie: ftie_tlv,
            ric: ric_slice,
        },
    ) {
        return None;
    }

    let mut verified = FtReassocRespVerified {
        rsne,
        gtk: None,
        igtk: None,
    };

    let mut sub = &ftie_tlv[84..];
    while !sub.is_empty() {
        if sub.len() < 2 {
            return None;
        }
        let sub_id = sub[0];
        let sub_len = usize::from(sub[1]);
        if sub.len() < 2 + sub_len {
            return None;
        }
        let val = &sub[2..2 + sub_len];
        match sub_id {
            2 => {
                if verified.gtk.is_some() || val.len() != 35 || val[2] != 16 {
                    return None;
                }
                let key_info = u16::from_le_bytes([val[0], val[1]]);
                let key_id = (key_info & 0x03) as u8;
                let rsc = u64::from_le_bytes([
                    val[3], val[4], val[5], val[6], val[7], val[8], val[9], val[10],
                ]);
                let mut gtk_plain = [0u8; 16];
                if aes_unwrap(kek, &val[11..35], &mut gtk_plain).is_err() {
                    volatile_zeroize(&mut gtk_plain);
                    return None;
                }
                verified.gtk = Some((key_id, rsc, gtk_plain));
                volatile_zeroize(&mut gtk_plain);
            }
            4 => {
                if verified.igtk.is_some() || val.len() != 33 || val[8] != 16 {
                    return None;
                }
                let key_id = u16::from_le_bytes([val[0], val[1]]);
                let ipn = u64::from(val[2])
                    | (u64::from(val[3]) << 8)
                    | (u64::from(val[4]) << 16)
                    | (u64::from(val[5]) << 24)
                    | (u64::from(val[6]) << 32)
                    | (u64::from(val[7]) << 40);
                let mut igtk_plain = [0u8; 16];
                if aes_unwrap(kek, &val[9..33], &mut igtk_plain).is_err() {
                    volatile_zeroize(&mut igtk_plain);
                    return None;
                }
                verified.igtk = Some((key_id, ipn, igtk_plain));
                volatile_zeroize(&mut igtk_plain);
            }
            _ => {}
        }
        sub = &sub[2 + sub_len..];
    }

    Some(verified)
}

/// Parsed Reassociation Request (`Subtype 2, 0x20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReassocReqInfo<'a> {
    pub bssid: [u8; 6],
    pub current_ap: [u8; 6],
    pub ies: &'a [u8],
}

/// Parses a Reassociation Request MPDU (`0x20`).
#[must_use]
pub fn parse_reassoc_req(mpdu: &[u8]) -> Option<ReassocReqInfo<'_>> {
    if mpdu.len() < 34 || (mpdu[0] & 0xFC) != 0x20 {
        return None;
    }
    let mut bssid = [0u8; 6];
    let mut current_ap = [0u8; 6];
    bssid.copy_from_slice(&mpdu[16..22]);
    current_ap.copy_from_slice(&mpdu[28..34]);
    Some(ReassocReqInfo {
        bssid,
        current_ap,
        ies: &mpdu[34..],
    })
}

/// Background RSSI-threshold roaming configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoamConfig {
    /// Enable automatic background roaming when RSSI drops below threshold.
    pub enabled: bool,
    /// Trigger roam when current AP RSSI is below this threshold (dBm).
    pub roam_threshold_dbm: i8,
    /// Minimum RSSI improvement (dB) required on candidate AP before roaming.
    pub hysteresis_db: u8,
}

impl Default for RoamConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            roam_threshold_dbm: -75,
            hysteresis_db: 8,
        }
    }
}

impl RoamConfig {
    /// Creates a disabled default roaming configuration.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            enabled: false,
            roam_threshold_dbm: -75,
            hysteresis_db: 8,
        }
    }

    /// Returns `true` when `current_rssi` is below `roam_threshold_dbm` and
    /// `best_candidate_rssi` exceeds `current_rssi` by at least `hysteresis_db`.
    #[must_use]
    pub const fn should_roam(&self, current_rssi: i8, best_candidate_rssi: i8) -> bool {
        if !self.enabled || current_rssi >= self.roam_threshold_dbm {
            return false;
        }
        let target = current_rssi.saturating_add_unsigned(self.hysteresis_db);
        best_candidate_rssi >= target
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_config_and_country_ie() {
        let cfg = ScanConfig {
            channel_mask: 0b0000_0000_0000_0101, // ch 1 and ch 3
            ..ScanConfig::default()
        };
        assert!(cfg.allows_channel(1, CountryCode::World));
        assert!(!cfg.allows_channel(2, CountryCode::World));
        assert!(cfg.allows_channel(3, CountryCode::World));
        assert!(!cfg.allows_channel(14, CountryCode::World));

        let ie = parse_country_ie(b"JP \x01\x0e\x14").expect("country ie");
        let cc = country_code_from_alpha3(&ie.code);
        assert_eq!(cc, CountryCode::Jp);
        assert_eq!(cc.max_channel(), 14);
    }

    #[test]
    fn test_csa_state_and_roam_hysteresis() {
        let mut csa = CsaState::default();
        assert_eq!(
            csa.arm(CsaInfo {
                mode: 1,
                new_channel: 11,
                count: 2,
                op_class: None
            }),
            None
        );
        assert_eq!(csa.on_beacon_tick(), None);
        assert_eq!(csa.on_beacon_tick(), Some(11));

        let roam = RoamConfig {
            enabled: true,
            roam_threshold_dbm: -75,
            hysteresis_db: 8,
        };
        assert!(!roam.should_roam(-70, -50));
        assert!(!roam.should_roam(-80, -75));
        assert!(roam.should_roam(-80, -70));
    }

    #[test]
    fn test_parse_csa_action_rejects_oversized_ie_len_without_panic() {
        // Malformed RF frame with ie_len = 255 exceeding 7-byte body must return None safely.
        assert_eq!(parse_csa_action(&[0, 4, 37, 255, 0, 6, 1]), None);
        assert_eq!(parse_csa_action(&[0, 4, 37, 4, 0, 6, 1]), None);
        assert_eq!(
            parse_csa_action(&[0, 4, 37, 3, 1, 6, 2]),
            Some(CsaInfo {
                mode: 1,
                new_channel: 6,
                count: 2,
                op_class: None,
            })
        );
    }

    #[test]
    fn test_ftie_mic_roundtrip_and_validation() {
        let kck = [0x5Au8; 16];
        let sta_addr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_addr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let rsne = [48u8, 2, 0x01, 0x00];
        let mut mdie = [0u8; 5];
        assert_eq!(build_mdie(&mut mdie, [0x12, 0x34], 0x01), 5);

        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let mut ftie_buf = [0u8; 128];
        let ftie_len = build_ftie_with_mic(
            &mut ftie_buf,
            0x0300,
            &[0u8; 16],
            &anonce,
            &snonce,
            Some(&ap_addr),
            Some(b"r0kh"),
        );
        assert!(ftie_len >= 84);

        let mic = compute_ftie_mic(
            &kck,
            &FtieMicInputs {
                sta_addr,
                ap_addr,
                transaction_seq: 5,
                rsne: &rsne,
                mdie: &mdie,
                ftie: &ftie_buf[..ftie_len],
                ric: &[],
            },
        )
        .expect("compute FTIE MIC");
        let ftie_len2 = build_ftie_with_mic(
            &mut ftie_buf,
            0x0300,
            &mic,
            &anonce,
            &snonce,
            Some(&ap_addr),
            Some(b"r0kh"),
        );
        assert_eq!(ftie_len, ftie_len2);

        let parsed = parse_ftie(&ftie_buf[2..ftie_len]).expect("parse FTIE");
        assert_eq!(parsed.mic_control, 0x0300);
        assert_eq!(parsed.mic, mic);

        assert!(verify_ftie_mic(
            &kck,
            &FtieMicInputs {
                sta_addr,
                ap_addr,
                transaction_seq: 5,
                rsne: &rsne,
                mdie: &mdie,
                ftie: &ftie_buf[..ftie_len],
                ric: &[],
            }
        ));

        ftie_buf[4] ^= 0x01;
        assert!(!verify_ftie_mic(
            &kck,
            &FtieMicInputs {
                sta_addr,
                ap_addr,
                transaction_seq: 5,
                rsne: &rsne,
                mdie: &mdie,
                ftie: &ftie_buf[..ftie_len],
                ric: &[],
            }
        ));
    }

    #[test]
    fn test_roam_builders_reject_overflow_and_invalid_lengths() {
        let mut out = [0u8; 400];
        let mac = [0x02; 6];

        // Oversized SSID in build_neighbor_report_req must error instead of silent drop.
        assert_eq!(
            build_neighbor_report_req(&mut out, mac, mac, 1, Some(&[b'A'; 33]), 1),
            Err(FrameError::InvalidPayload)
        );

        // Empty or >48-byte R0KH-ID in build_ft_auth_req must error.
        assert_eq!(
            build_ft_auth_req(&mut out, mac, mac, 1, &[], [1, 2], 1, &[0u8; 32], &[]),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            build_ft_auth_req(
                &mut out,
                mac,
                mac,
                1,
                &[],
                [1, 2],
                1,
                &[0u8; 32],
                &[0xAB; 49]
            ),
            Err(FrameError::InvalidPayload)
        );
        // build_ftie returns 0 for empty or >48-byte R0KH-ID.
        let mut ftie_buf = [0u8; 160];
        assert_eq!(
            build_ftie(&mut ftie_buf, &[0u8; 32], &[0u8; 32], None, Some(&[])),
            0
        );
        assert_eq!(
            build_ftie(
                &mut ftie_buf,
                &[0u8; 32],
                &[0u8; 32],
                None,
                Some(&[1u8; 49])
            ),
            0
        );

        // build_reassoc_req must fail with BufferTooSmall if MDIE/FTIE do not fit.
        let big_rsn = [0x30u8; 290];
        assert_eq!(
            build_reassoc_req(
                &mut out,
                mac,
                mac,
                mac,
                b"Test",
                &big_rsn,
                Some(([1, 2], 1)),
                Some((&[1u8; 32], &[2u8; 32], Some(&mac), Some(b"r0kh"))),
                1,
            ),
            Err(FrameError::BufferTooSmall)
        );
    }

    #[test]
    fn test_ft_reassoc_req_and_resp_fte_mic_and_key_unwrap() {
        use esp32_cam_wpa2::crypto::aes::aes_wrap;

        let kck = [0x41u8; 16];
        let kek = [0x42u8; 16];
        let sta = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ap2 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mdid = [0xAB, 0xCD];
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let rsne = [48u8, 2, 0x01, 0x00];

        let mut req_buf = [0u8; 320];
        let req_len = build_ft_reassoc_req(
            &mut req_buf,
            ap2,
            ap1,
            sta,
            b"FtNet",
            &rsne,
            (mdid, 0x01),
            (&anonce, &snonce, Some(&ap2), Some(b"R0KH")),
            &kck,
            7,
        )
        .expect("build_ft_reassoc_req");
        let parsed_req = parse_reassoc_req(&req_buf[..req_len]).expect("parse reassoc req");
        assert_eq!(parsed_req.current_ap, ap1);

        // Locate RSNE, MDIE, FTIE inside ReassocReq and verify seq=5 MIC.
        let mut pos = 0;
        let mut req_mdie = &[][..];
        let mut req_ftie = &[][..];
        while pos + 2 <= parsed_req.ies.len() {
            let id = parsed_req.ies[pos];
            let l = usize::from(parsed_req.ies[pos + 1]);
            let tlv = &parsed_req.ies[pos..pos + 2 + l];
            if id == 54 {
                req_mdie = tlv;
            } else if id == 55 {
                req_ftie = tlv;
            }
            pos += 2 + l;
        }
        assert!(verify_ftie_mic(
            &kck,
            &FtieMicInputs {
                sta_addr: sta,
                ap_addr: ap2,
                transaction_seq: 5,
                rsne: &rsne,
                mdie: req_mdie,
                ftie: req_ftie,
                ric: &[],
            },
        ));

        // Build ReassocResp IE stream with RSNE + MDIE + FTIE carrying GTK (sub 2) + IGTK (sub 4).
        let gtk_raw = [0x77u8; 16];
        let igtk_raw = [0x88u8; 16];
        let mut gtk_wrapped = [0u8; 24];
        let mut igtk_wrapped = [0u8; 24];
        aes_wrap(&kek, &gtk_raw, &mut gtk_wrapped).expect("wrap gtk");
        aes_wrap(&kek, &igtk_raw, &mut igtk_wrapped).expect("wrap igtk");

        let mut resp_ies = [0u8; 256];
        let mut rpos = 0;
        resp_ies[rpos..rpos + rsne.len()].copy_from_slice(&rsne);
        rpos += rsne.len();
        let mdie_off = rpos;
        rpos += build_mdie(&mut resp_ies[rpos..], mdid, 0x01);
        let ftie_off = rpos;
        let base_ftie_len = build_ftie_with_mic(
            &mut resp_ies[rpos..],
            3u16 << 8,
            &[0u8; 16],
            &anonce,
            &snonce,
            Some(&ap2),
            Some(b"R0KH"),
        );
        let mut sub_off = ftie_off + base_ftie_len;
        // Subelement 2: GTK (key_info=2, key_len=16, rsc=0x1122334455, 24B wrapped)
        resp_ies[sub_off] = 2;
        resp_ies[sub_off + 1] = 35;
        resp_ies[sub_off + 2..sub_off + 4].copy_from_slice(&2u16.to_le_bytes());
        resp_ies[sub_off + 4] = 16;
        resp_ies[sub_off + 5..sub_off + 13].copy_from_slice(&0x0011_2233_4455_u64.to_le_bytes());
        resp_ies[sub_off + 13..sub_off + 37].copy_from_slice(&gtk_wrapped);
        sub_off += 37;
        // Subelement 4: IGTK (key_id=4, ipn=[9,0,0,0,0,0], key_len=16, 24B wrapped)
        resp_ies[sub_off] = 4;
        resp_ies[sub_off + 1] = 33;
        resp_ies[sub_off + 2..sub_off + 4].copy_from_slice(&4u16.to_le_bytes());
        resp_ies[sub_off + 4..sub_off + 10].copy_from_slice(&[9, 0, 0, 0, 0, 0]);
        resp_ies[sub_off + 10] = 16;
        resp_ies[sub_off + 11..sub_off + 35].copy_from_slice(&igtk_wrapped);
        sub_off += 35;
        resp_ies[ftie_off + 1] = (sub_off - ftie_off - 2) as u8;

        let resp_mic = compute_ftie_mic(
            &kck,
            &FtieMicInputs {
                sta_addr: sta,
                ap_addr: ap2,
                transaction_seq: 6,
                rsne: &rsne,
                mdie: &resp_ies[mdie_off..ftie_off],
                ftie: &resp_ies[ftie_off..sub_off],
                ric: &[],
            },
        )
        .expect("resp mic");
        resp_ies[ftie_off + 4..ftie_off + 20].copy_from_slice(&resp_mic);

        let verified = verify_ft_reassoc_resp_ies(
            &resp_ies[..sub_off],
            sta,
            ap2,
            mdid,
            &anonce,
            &snonce,
            &kck,
            &kek,
        )
        .expect("valid FT ReassocResp IEs");
        assert_eq!(verified.rsne, Some(&rsne[..]));
        assert_eq!(verified.gtk, Some((2, 0x0011_2233_4455, gtk_raw)));
        assert_eq!(verified.igtk, Some((4, 9, igtk_raw)));
        drop(verified);

        // Corrupting 1 bit of MIC must reject!
        resp_ies[ftie_off + 5] ^= 0x80;
        assert!(verify_ft_reassoc_resp_ies(
            &resp_ies[..sub_off],
            sta,
            ap2,
            mdid,
            &anonce,
            &snonce,
            &kck,
            &kek,
        )
        .is_none());
    }
}
