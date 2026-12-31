//! IEEE 802.11 MAC frame parser, CCMP crypto, and Ethernet-II bridge.
//!
//! Provides zero-allocation, `#![no_std]` parsers and builders for 802.11
//! management frames (Probe, Auth, Assoc, Deauth, Block ACK ADDBA decline)
//! and data frames, bridging 802.11 MPDUs and Ethernet-II frames with
//! hardware CCMP encryption and LLC-SNAP translation.

use core::fmt;
use core::sync::atomic::compiler_fence;
use core::sync::atomic::Ordering;
use esp32_cam_wpa2::crypto::aes::Aes128Key;
use esp32_cam_wpa2::crypto::ccm::CcmpMpduError;
use esp32_cam_wpa2::crypto::ccm::{
    ccmp_decrypt_mpdu, ccmp_decrypt_mpdu_with_key, ccmp_encrypt_mpdu, ccmp_encrypt_mpdu_split,
    ccmp_encrypt_mpdu_split_with_key,
};
use esp32_cam_wpa2::crypto::hash::ct_eq;
use esp32_cam_wpa2::ie::{
    parse_owe_dh_ie, parse_wpa_or_rsn_ie, RSNXE_CAPA_SAE_H2E, WPA_CIPHER_CCMP, WPA_CIPHER_GCMP_256,
    WPA_KEY_MGMT_FT_PSK, WPA_KEY_MGMT_FT_SAE, WPA_KEY_MGMT_IEEE8021X,
    WPA_KEY_MGMT_IEEE8021X_SHA256, WPA_KEY_MGMT_IEEE8021X_SUITE_B_192, WPA_KEY_MGMT_OWE,
    WPA_KEY_MGMT_PSK, WPA_KEY_MGMT_PSK_SHA256, WPA_KEY_MGMT_SAE, WPA_KEY_MGMT_SAE_PK,
};
use esp32_cam_wpa2::sae::{
    SaeCommit, SaeConfirm, SAE_GROUP_P256, SAE_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED,
};

/// Maximum valid 48-bit IEEE 802.11i CCMP Packet Number (`2^48 - 1`).
pub const MAX_CCMP_PN: u64 = (1u64 << 48) - 1;

/// Volatile-zeros a byte slice to prevent dead-store elimination of secrets.
#[inline]
pub(crate) fn volatile_zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // JUSTIFICATION: Volatile byte clear prevents dead-store elimination
        // when scrubbing cryptographic key material and plaintext buffers.
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed `&mut u8`.
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// IEEE 802.11 frame processing and parsing errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Provided buffer is too small to construct or parse the frame.
    BufferTooSmall,
    /// 802.11 MAC header is malformed, truncated, or contains invalid fields.
    MalformedHeader,
    /// Frame checksum, MIC, or cryptographic authentication tag failed.
    InvalidCrcOrMic,
    /// 802.11 frame type or subtype is not supported by this handler.
    UnsupportedSubtype,
    /// CCMP encryption or decryption operation failed.
    CryptoError,
    /// Frame payload is invalid, truncated, or lacks LLC/SNAP encapsulation.
    InvalidPayload,
    /// Required cryptographic key (PTK or GTK) is missing.
    MissingKey,
    /// Unencrypted data frame was received after encryption was activated.
    UnencryptedPayloadRejected,
    /// CCMP packet number is zero or exceeds the 48-bit ceiling.
    InvalidPacketNumber,
    /// CCMP decrypted key ID does not match the expected PTK/GTK key slot.
    KeyIdMismatch,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall => write!(f, "buffer too small"),
            Self::MalformedHeader => write!(f, "malformed 802.11 header"),
            Self::InvalidCrcOrMic => write!(f, "invalid CRC or CCMP MIC"),
            Self::UnsupportedSubtype => write!(f, "unsupported frame subtype"),
            Self::CryptoError => write!(f, "cryptographic operation error"),
            Self::InvalidPayload => write!(f, "invalid payload or LLC/SNAP encapsulation"),
            Self::MissingKey => write!(f, "missing PTK or GTK cryptographic key"),
            Self::UnencryptedPayloadRejected => {
                write!(f, "unencrypted payload rejected while keys active")
            }
            Self::InvalidPacketNumber => write!(f, "invalid or exhausted CCMP packet number"),
            Self::KeyIdMismatch => write!(f, "CCMP key ID mismatch"),
        }
    }
}

/// Primary IEEE 802.11 frame types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    /// Management frame (Type 0).
    Mgmt,
    /// Control frame (Type 1).
    Control,
    /// Data frame (Type 2).
    Data,
    /// Extension frame (Type 3).
    Extension,
}

/// Management frame subtypes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MgmtSubtype {
    /// Association Request (0x0).
    AssocReq,
    /// Association Response (0x1).
    AssocResp,
    /// Probe Request (0x4).
    ProbeReq,
    /// Probe Response (0x5).
    ProbeResp,
    /// Beacon (0x8).
    Beacon,
    /// Disassociation (0xA).
    Disassoc,
    /// Authentication (0xB).
    Auth,
    /// Deauthentication (0xC).
    Deauth,
    /// Action frame (0xD).
    Action,
    /// Other management subtype.
    Other(u8),
}

/// Data frame subtypes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSubtype {
    /// Normal Data (0x0).
    Data,
    /// Null Function (no data) (0x4).
    NullData,
    /// QoS Data (0x8).
    QosData,
    /// QoS Null Function (0xC).
    QosNull,
    /// Other data subtype.
    Other(u8),
}

/// High-level parsed representation of an 802.11 MAC frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedFrame<'a> {
    /// Primary frame type.
    pub frame_type: FrameType,
    /// Raw subtype nibble.
    pub subtype: u8,
    /// Frame is destined to the distribution system.
    pub to_ds: bool,
    /// Frame originated from the distribution system.
    pub from_ds: bool,
    /// Frame has the More Data bit set (FC bit 13, `0x2000`).
    pub more_data: bool,
    /// Frame has the Protected Frame bit set (CCMP/WEP/TKIP).
    pub is_protected: bool,
    /// Receiver Address (Addr1).
    pub addr1: [u8; 6],
    /// Transmitter Address (Addr2).
    pub addr2: [u8; 6],
    /// Third Address (Addr3: BSSID, SA, or DA depending on DS bits).
    pub addr3: [u8; 6],
    /// Sequence Control field value.
    pub seq_ctrl: u16,
    /// Frame payload slice following the MAC header.
    pub payload: &'a [u8],
}

/// Information extracted from a Beacon or Probe Response frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconInfo<'a> {
    /// BSSID (MAC address) of the Access Point.
    pub bssid: [u8; 6],
    /// Service Set Identifier (SSID) bytes.
    pub ssid: &'a [u8],
    /// Primary radio channel frequency index (`1..=14`), if advertised.
    pub channel: Option<u8>,
    /// True if AP announces WEP/WPA/RSN privacy capability.
    pub privacy: bool,
    /// Received signal strength indication (dBm).
    pub rssi: i8,
    /// Raw RSN Information Element slice (Tag 48), if present and valid.
    pub rsn_ie: Option<&'a [u8]>,
    /// Raw WPA Information Element slice (Tag 221 with Microsoft OUI), if valid.
    pub wpa_ie: Option<&'a [u8]>,
    /// True if CCMP (AES-128) pairwise cipher is advertised.
    pub has_ccmp: bool,
    /// True if WPA2-PSK (Pre-Shared Key) authentication is advertised.
    pub has_psk: bool,
    /// True if WPA3-SAE (`00-0F-AC:8`, `:9`, or `:24`) authentication is advertised.
    pub has_sae: bool,
    /// True if OWE (`00-0F-AC:18`) authentication is advertised.
    pub has_owe: bool,
    /// True if 802.1X Enterprise (`00-0F-AC:1`, `:5`, or `:12`) authentication is advertised.
    pub has_eap: bool,
    /// True if RSNXE advertises SAE Hash-to-Element (`H2E`).
    pub has_h2e: bool,
    /// Bitmask of AP-advertised legacy rates (Tag 1 and Tag 50), indexed via
    /// [`crate::rate_ctrl::rate_ie_byte_to_mask_bit`].
    pub supported_rates_mask: u16,
    /// True if the AP advertises 802.11n HT Capabilities (Tag 45).
    pub ht_capable: bool,
    /// AP-advertised Rx MCS bitmask for MCS 0..=7 (byte 3 of Tag 45 payload).
    pub ht_mcs_mask: u8,
    /// Raw AP HT Capabilities Info field (Tag 45 payload bytes 0..=1 LE).
    pub ht_cap_info: u16,
    /// Raw AP A-MPDU Parameters byte (Tag 45 payload byte 2: max Rx exp `[1:0]`, min MPDU spacing `[4:2]`).
    pub ht_ampdu_params: u8,
    /// True if the AP advertises Short GI for 20 MHz (bit 5 of HT Capabilities Info).
    pub ht_sgi_20: bool,
    /// True if the AP advertises 40 MHz channel width (HT40).
    pub ht_40mhz: bool,
    /// True if the AP advertises Short GI for 40 MHz (bit 6 of HT Capabilities Info).
    pub ht_sgi_40: bool,
    /// Secondary channel offset from HT Operation IE (Tag 61).
    pub ht_sec_offset: crate::phy_bridge::HtSecondaryOffset,
    /// True if the AP advertises Espressif Long Range (`WIFI_PROTOCOL_LR`) Vendor IE.
    pub lr_capable: bool,
    /// Parsed 802.11d Country IE (Tag 7), if present.
    pub country_ie: Option<crate::roam_11kvr::CountryIe>,
    /// Parsed 802.11h Channel Switch Announcement (Tag 37 or Tag 60), if present.
    pub csa: Option<crate::roam_11kvr::CsaInfo>,
    /// Parsed 802.11r Mobility Domain IE `(mdid, ft_capab)` (Tag 54), if present.
    pub mdid: Option<([u8; 2], u8)>,
}

/// Action frame category and kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    /// Block ACK - ADDBA Request.
    BaAddbaReq,
    /// Block ACK - ADDBA Response.
    BaAddbaResp,
    /// Block ACK - DELBA.
    BaDelba,
    /// Other action frame.
    Other(u8, u8),
}

/// Cryptographic temporal key reference for 802.11 transmission or reception.
#[derive(Clone, Copy)]
pub struct DataKey<'a> {
    /// 16-byte CCMP temporal key slice.
    pub key: &'a [u8; 16],
    /// Key index (0 for pairwise PTK, 1..=3 for group GTK).
    pub key_id: u8,
}

impl fmt::Debug for DataKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataKey")
            .field("key", &"[REDACTED]")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl PartialEq for DataKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.key, other.key) && self.key_id == other.key_id
    }
}

impl Eq for DataKey<'_> {}

/// Authenticated CCMP decryption metadata returned with a received Data MPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcmpRxMeta {
    /// 48-bit CCMP Packet Number extracted from the authenticated MPDU.
    pub pn: u64,
    /// 2-bit CCMP Key ID (`0` for PTK, `0..=3` for GTK).
    pub key_id: u8,
    /// QoS Traffic Identifier (`Some(0..=15)` for QoS Data, `None` for Data).
    pub qos_tid: Option<u8>,
}

/// STA cryptographic and address validation context for
/// [`rx_80211_data_to_eth_ext`].
pub struct RxDataContext<'a> {
    /// Pairwise temporal key (PTK) for unicast CCMP frames.
    pub ptk: Option<&'a [u8; 16]>,
    /// Active `(key_id, gtk)` pair for multicast/broadcast CCMP frames.
    pub gtk: Option<(u8, &'a [u8; 16])>,
    /// Expected AP BSSID (`Addr2` for `FromDS=1` frames).
    pub expected_bssid: &'a [u8; 6],
    /// Local STA MAC address (`Addr1` for unicast frames).
    pub sta_mac: &'a [u8; 6],
    /// Whether the associated BSS uses CCMP/RSN privacy.
    pub bss_protected: bool,
    /// `true` if ESP32 hardware already verified CCMP MIC and decrypted payload.
    pub hw_ccmp_decrypted: bool,
}

/// Zero-copy decryption context using pre-expanded [`Aes128Key`] schedules.
pub(crate) struct RxDataContextWithKeys<'a> {
    pub ptk: Option<&'a Aes128Key>,
    pub gtk: Option<(u8, &'a Aes128Key)>,
    pub expected_bssid: &'a [u8; 6],
    pub sta_mac: &'a [u8; 6],
    pub bss_protected: bool,
    pub hw_ccmp_decrypted: bool,
}

/// Zero-copy result of validating and decrypting an 802.11 Data MPDU before
/// Ethernet-II copying.
pub(crate) enum RxDecapSlice<'a> {
    Ethernet {
        da: [u8; 6],
        sa: [u8; 6],
        ethertype: [u8; 2],
        body: &'a [u8],
        ccmp: Option<CcmpRxMeta>,
    },
    Eapol {
        from_scratch: bool,
        start: usize,
        len: usize,
        ccmp: Option<CcmpRxMeta>,
    },
}

/// Outcome of processing a received 802.11 Data MPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxDataOutcome {
    /// Valid Ethernet II frame written to destination slice.
    Ethernet {
        /// Number of Ethernet-II bytes written to `out_eth`.
        len: usize,
        /// CCMP metadata if the frame was CCMP-protected.
        ccmp: Option<CcmpRxMeta>,
    },
    /// EAPOL 802.1X handshake payload extracted.
    Eapol {
        /// Number of EAPOL bytes written to `out_eth`.
        len: usize,
        /// CCMP metadata (`Some` if encrypted, `None` if pre-key plaintext).
        ccmp: Option<CcmpRxMeta>,
    },
}

/// Validates common plaintext 802.11 Management frame header invariants and
/// returns `(subtype, body_offset)`.
fn validate_mgmt_header(mpdu: &[u8], body_min_len: usize) -> Result<(u8, usize), FrameError> {
    if mpdu.len() < 24 {
        return Err(FrameError::MalformedHeader);
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    // Protocol Version must be 0.
    if (fc & 0x0003) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    let type_val = (fc >> 2) & 0x03;
    if type_val != 0 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let subtype = ((fc >> 4) & 0x0F) as u8;
    // Reject DS bits, More Fragments, Fragment Number != 0, and Protected bit.
    if (fc & 0x0300) != 0 || (fc & 0x0400) != 0 || (mpdu[22] & 0x0F) != 0 || (fc & 0x4000) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    let body_off: usize = if (fc & 0x8000) != 0 { 28 } else { 24 };
    let required = body_off
        .checked_add(body_min_len)
        .ok_or(FrameError::MalformedHeader)?;
    if mpdu.len() < required {
        return Err(FrameError::MalformedHeader);
    }
    Ok((subtype, body_off))
}

/// Parses an 802.11 MAC frame header and payload.
pub fn parse_80211_header(raw_mpdu: &[u8]) -> Result<ParsedFrame<'_>, FrameError> {
    if raw_mpdu.len() < 2 {
        return Err(FrameError::MalformedHeader);
    }
    let fc = u16::from_le_bytes([raw_mpdu[0], raw_mpdu[1]]);
    // Protocol Version must be 0 per IEEE 802.11.
    if (fc & 0x0003) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    let type_val = ((fc >> 2) & 0x03) as u8;
    let subtype = ((fc >> 4) & 0x0F) as u8;
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let more_data = (fc & 0x2000) != 0;
    let is_protected = (fc & 0x4000) != 0;

    let frame_type = match type_val {
        0 => FrameType::Mgmt,
        1 => FrameType::Control,
        2 => FrameType::Data,
        _ => return Err(FrameError::UnsupportedSubtype),
    };

    if frame_type == FrameType::Control {
        // Control frames have shorter headers (10 B for ACK/CTS, 16 B for
        // RTS/PS-Poll/BA/BAR/CF-End) and no Addr3 or SeqCtrl.
        let hdr_len = match subtype {
            0x0C | 0x0D => 10,
            0x08..=0x0B | 0x0E | 0x0F => 16,
            _ => return Err(FrameError::UnsupportedSubtype),
        };
        if raw_mpdu.len() < hdr_len {
            return Err(FrameError::MalformedHeader);
        }
        let mut addr1 = [0u8; 6];
        let mut addr2 = [0u8; 6];
        addr1.copy_from_slice(&raw_mpdu[4..10]);
        if hdr_len >= 16 {
            addr2.copy_from_slice(&raw_mpdu[10..16]);
        }
        return Ok(ParsedFrame {
            frame_type,
            subtype,
            to_ds,
            from_ds,
            more_data,
            is_protected,
            addr1,
            addr2,
            addr3: [0u8; 6],
            seq_ctrl: 0,
            payload: &raw_mpdu[hdr_len..],
        });
    }

    if raw_mpdu.len() < 24 {
        return Err(FrameError::MalformedHeader);
    }

    let mut addr1 = [0u8; 6];
    let mut addr2 = [0u8; 6];
    let mut addr3 = [0u8; 6];
    addr1.copy_from_slice(&raw_mpdu[4..10]);
    addr2.copy_from_slice(&raw_mpdu[10..16]);
    addr3.copy_from_slice(&raw_mpdu[16..22]);
    let seq_ctrl = u16::from_le_bytes([raw_mpdu[22], raw_mpdu[23]]);

    let mut hdr_len = 24usize;
    if frame_type == FrameType::Data && to_ds && from_ds {
        // 4-address WDS framing applies only to Data frames.
        hdr_len = 30;
    }

    if frame_type == FrameType::Data && (subtype & 0x08) != 0 {
        // QoS Data frame has 2-byte QoS Control.
        hdr_len += 2;
        if (fc & 0x8000) != 0 {
            // HT Control present.
            hdr_len += 4;
        }
    } else if frame_type == FrameType::Mgmt && (fc & 0x8000) != 0 {
        // HT Control present on Management frame.
        hdr_len += 4;
    }

    if raw_mpdu.len() < hdr_len {
        return Err(FrameError::MalformedHeader);
    }

    Ok(ParsedFrame {
        frame_type,
        subtype,
        to_ds,
        from_ds,
        more_data,
        is_protected,
        addr1,
        addr2,
        addr3,
        seq_ctrl,
        payload: &raw_mpdu[hdr_len..],
    })
}

/// Parses a Beacon or Probe Response MPDU into structured [`BeaconInfo`].
pub fn parse_beacon_or_probe_resp(mpdu: &[u8], rssi: i8) -> Result<BeaconInfo<'_>, FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 12)?;
    if subtype != 8 && subtype != 5 {
        return Err(FrameError::UnsupportedSubtype);
    }

    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&mpdu[16..22]);

    let capabilities = u16::from_le_bytes([mpdu[body_off + 10], mpdu[body_off + 11]]);
    let privacy = (capabilities & 0x0010) != 0;

    let mut ssid: Option<&[u8]> = None;
    let mut ds_channel: Option<u8> = None;
    let mut ht_channel: Option<u8> = None;
    let mut rsn_ie: Option<&[u8]> = None;
    let mut wpa_ie: Option<&[u8]> = None;
    let mut supported_rates_mask: u16 = 0;
    let mut ht_capable = false;
    let mut ht_mcs_mask: u8 = 0;
    let mut ht_cap_info_raw: u16 = 0;
    let mut ht_ampdu_params: u8 = 0;
    let mut ht_sgi_20 = false;
    let mut ht_40mhz = false;
    let mut ht_sgi_40 = false;
    let mut ht_sec_offset = crate::phy_bridge::HtSecondaryOffset::None;
    let mut seen_ht_op = false;
    let mut lr_capable = false;
    let mut has_h2e = false;
    let mut seen_rsnxe = false;
    let mut country_ie = None;
    let mut csa = None;
    let mut mdid = None;

    let mut pos = body_off + 12;
    while pos < mpdu.len() {
        if pos + 2 > mpdu.len() {
            return Err(FrameError::MalformedHeader);
        }
        let tag = mpdu[pos];
        let len = usize::from(mpdu[pos + 1]);
        let total = 2 + len;
        if pos + total > mpdu.len() {
            return Err(FrameError::MalformedHeader);
        }
        let elem = &mpdu[pos..pos + total];
        match tag {
            0 => {
                // First-wins SSID IE; reject overlong SSID (> 32 B).
                if ssid.is_none() {
                    let s = &elem[2..];
                    if s.len() > 32 {
                        return Err(FrameError::InvalidPayload);
                    }
                    ssid = Some(s);
                }
            }
            1 | 50 => {
                // Supported Rates (Tag 1) and Extended Supported Rates (Tag 50).
                for &rate_byte in &elem[2..] {
                    supported_rates_mask |= crate::rate_ctrl::rate_ie_byte_to_mask_bit(rate_byte);
                }
            }
            3 => {
                // First-wins DS Parameter Set (1-byte channel 1..=14).
                if ds_channel.is_none() && len == 1 && (1..=14).contains(&elem[2]) {
                    ds_channel = Some(elem[2]);
                }
            }
            7 => {
                if country_ie.is_none() {
                    country_ie = crate::roam_11kvr::parse_country_ie(&elem[2..]);
                }
            }
            37 => {
                if csa.is_none() {
                    csa = crate::roam_11kvr::parse_csa_ie(&elem[2..]);
                }
            }
            54 => {
                if mdid.is_none() {
                    mdid = crate::roam_11kvr::parse_mdie(&elem[2..]);
                }
            }
            60 => {
                if csa.is_none() {
                    csa = crate::roam_11kvr::parse_ext_csa_ie(&elem[2..]);
                }
            }
            45 => {
                // First-wins HT Capabilities IE (802.11n Tag 45, >= 26-byte payload).
                if !ht_capable && len >= 26 {
                    ht_capable = true;
                    let ht_cap_info = u16::from_le_bytes([elem[2], elem[3]]);
                    ht_cap_info_raw = ht_cap_info;
                    ht_ampdu_params = elem[4];
                    ht_sgi_20 = (ht_cap_info & 0x0020) != 0;
                    ht_sgi_40 = (ht_cap_info & 0x0040) != 0;
                    if (ht_cap_info & 0x0002) != 0 {
                        ht_40mhz = true;
                    }
                    ht_mcs_mask = elem[5];
                }
            }
            48 => {
                // First-wins RSN IE.
                if rsn_ie.is_none() {
                    rsn_ie = Some(elem);
                }
            }
            61 => {
                // First-wins HT Operation primary channel (1..=14) and secondary offset.
                if !seen_ht_op && len >= 1 {
                    seen_ht_op = true;
                    if (1..=14).contains(&elem[2]) {
                        ht_channel = Some(elem[2]);
                    }
                    if len >= 2 {
                        let op_info_1 = elem[3];
                        ht_sec_offset = match op_info_1 & 0x03 {
                            1 => crate::phy_bridge::HtSecondaryOffset::Above,
                            3 => crate::phy_bridge::HtSecondaryOffset::Below,
                            _ => crate::phy_bridge::HtSecondaryOffset::None,
                        };
                        if (op_info_1 & 0x04) != 0
                            && ht_sec_offset != crate::phy_bridge::HtSecondaryOffset::None
                        {
                            ht_40mhz = true;
                        }
                    }
                }
            }
            // First-wins Vendor Specific WPA IE (00:50:F2:01).
            221 if len >= 4 && elem[2..6] == [0x00, 0x50, 0xF2, 0x01] && wpa_ie.is_none() => {
                wpa_ie = Some(elem);
            }
            221 if len >= 5 => {
                if let Some(mode) = crate::amsdu_frag::parse_espressif_lr_ie(&elem[2..2 + len]) {
                    if mode.has_lr() {
                        lr_capable = true;
                    }
                }
            }
            244 if !seen_rsnxe && len >= 1 => {
                seen_rsnxe = true;
                has_h2e = (elem[2] & RSNXE_CAPA_SAE_H2E) != 0;
            }
            _ => {}
        }
        pos += total;
    }

    let mut has_ccmp = false;
    let mut has_psk = false;
    let mut has_sae = false;
    let mut has_owe = false;
    let mut has_eap = false;

    if let Some(rie) = rsn_ie {
        if let Ok(data) = parse_wpa_or_rsn_ie(rie) {
            has_ccmp = (data.pairwise_cipher & WPA_CIPHER_CCMP) != 0
                || ((data.pairwise_cipher & WPA_CIPHER_GCMP_256) != 0
                    && (data.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0);
            has_psk = (data.key_mgmt
                & (WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_PSK_SHA256))
                != 0;
            has_sae = (data.key_mgmt
                & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE | WPA_KEY_MGMT_SAE_PK))
                != 0;
            has_owe = (data.key_mgmt & WPA_KEY_MGMT_OWE) != 0;
            has_eap = (data.key_mgmt
                & (WPA_KEY_MGMT_IEEE8021X
                    | WPA_KEY_MGMT_IEEE8021X_SHA256
                    | WPA_KEY_MGMT_IEEE8021X_SUITE_B_192))
                != 0;
        } else {
            // Do not expose malformed RSN IE; allow clean WPA fallback check.
            rsn_ie = None;
        }
    }
    if rsn_ie.is_none() {
        if let Some(wie) = wpa_ie {
            if let Ok(data) = parse_wpa_or_rsn_ie(wie) {
                has_ccmp = (data.pairwise_cipher & WPA_CIPHER_CCMP) != 0
                    || ((data.pairwise_cipher & WPA_CIPHER_GCMP_256) != 0
                        && (data.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0);
                has_psk = (data.key_mgmt & WPA_KEY_MGMT_PSK) != 0;
            } else {
                wpa_ie = None;
            }
        }
    }

    Ok(BeaconInfo {
        bssid,
        ssid: ssid.unwrap_or(&[]),
        channel: ds_channel.or(ht_channel),
        privacy,
        rssi,
        rsn_ie,
        wpa_ie,
        has_ccmp,
        has_psk,
        has_sae,
        has_owe,
        has_eap,
        has_h2e,
        supported_rates_mask,
        ht_capable,
        ht_mcs_mask,
        ht_cap_info: ht_cap_info_raw,
        ht_ampdu_params,
        ht_sgi_20,
        ht_40mhz,
        ht_sgi_40,
        ht_sec_offset,
        lr_capable,
        country_ie,
        csa,
        mdid,
    })
}

/// Parses an Open System Auth Response body returning
/// `(sequence_number, status_code)`.
pub fn parse_auth_resp(mpdu: &[u8]) -> Result<(u16, u16), FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 6)?;
    if subtype != 0x0B {
        return Err(FrameError::UnsupportedSubtype);
    }
    let auth_alg = u16::from_le_bytes([mpdu[body_off], mpdu[body_off + 1]]);
    if auth_alg != 0 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let auth_seq = u16::from_le_bytes([mpdu[body_off + 2], mpdu[body_off + 3]]);
    let status_code = u16::from_le_bytes([mpdu[body_off + 4], mpdu[body_off + 5]]);
    Ok((auth_seq, status_code))
}

/// Parses an Association or Reassociation Response body returning
/// `(status_code, association_id, trailing_ies)`.
fn parse_assoc_or_reassoc_resp_with_ies(
    mpdu: &[u8],
    expected_subtype: u8,
) -> Result<(u16, u16, &[u8]), FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 6)?;
    if subtype != expected_subtype {
        return Err(FrameError::UnsupportedSubtype);
    }
    let status_code = u16::from_le_bytes([mpdu[body_off + 2], mpdu[body_off + 3]]);
    let raw_aid = u16::from_le_bytes([mpdu[body_off + 4], mpdu[body_off + 5]]);
    let aid = raw_aid & 0x3FFF;
    // IEEE 802.11 §9.4.1.8: top two bits must be 11 and AID in 1..=2007 on success.
    if status_code == 0 && ((raw_aid & 0xC000) != 0xC000 || !(1..=2007).contains(&aid)) {
        return Err(FrameError::MalformedHeader);
    }
    Ok((status_code, aid, &mpdu[body_off + 6..]))
}

/// Parses an Assoc Response body returning
/// `(status_code, association_id, trailing_ies)`.
pub fn parse_assoc_resp_with_ies(mpdu: &[u8]) -> Result<(u16, u16, &[u8]), FrameError> {
    parse_assoc_or_reassoc_resp_with_ies(mpdu, 0x01)
}

/// Parses an Assoc Response body returning `(status_code, association_id)`.
pub fn parse_assoc_resp(mpdu: &[u8]) -> Result<(u16, u16), FrameError> {
    let (status, aid, _) = parse_assoc_or_reassoc_resp_with_ies(mpdu, 0x01)?;
    Ok((status, aid))
}

/// Parses a Reassoc Response body returning `(status_code, association_id)`.
pub fn parse_reassoc_resp(mpdu: &[u8]) -> Result<(u16, u16), FrameError> {
    let (status, aid, _) = parse_assoc_or_reassoc_resp_with_ies(mpdu, 0x03)?;
    Ok((status, aid))
}

/// Parses a Reassoc Response body returning
/// `(status_code, association_id, trailing_ies)`.
pub fn parse_reassoc_resp_with_ies(mpdu: &[u8]) -> Result<(u16, u16, &[u8]), FrameError> {
    parse_assoc_or_reassoc_resp_with_ies(mpdu, 0x03)
}

/// Parses a Deauth or Disassoc frame returning `(subtype, reason_code)`.
pub fn parse_deauth_or_disassoc(mpdu: &[u8]) -> Result<(u8, u16), FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 2)?;
    if subtype != 0x0A && subtype != 0x0C {
        return Err(FrameError::UnsupportedSubtype);
    }
    let reason_code = u16::from_le_bytes([mpdu[body_off], mpdu[body_off + 1]]);
    Ok((subtype, reason_code))
}

/// Parses an ADDBA Request action frame body (Category 3, Action 0).
///
/// Returns `(dialog_token, ba_param_set, ba_timeout, start_seq)`.
pub fn parse_addba_req_body(body: &[u8]) -> Result<(u8, u16, u16, u16), FrameError> {
    if body.len() < 9 {
        return Err(FrameError::MalformedHeader);
    }
    // Block ACK Category = 3, Action = 0 (ADDBA Request).
    if body[0] != 3 || body[1] != 0 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let dialog_token = body[2];
    let ba_param_set = u16::from_le_bytes([body[3], body[4]]);
    let ba_timeout = u16::from_le_bytes([body[5], body[6]]);
    let start_seq = u16::from_le_bytes([body[7], body[8]]) >> 4;
    Ok((dialog_token, ba_param_set, ba_timeout, start_seq))
}

/// Parses an ADDBA Request action frame.
///
/// Returns `(dialog_token, ba_param_set, ba_timeout, start_seq)`.
pub fn parse_addba_req(mpdu: &[u8]) -> Result<(u8, u16, u16, u16), FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 9)?;
    if subtype != 0x0D {
        return Err(FrameError::UnsupportedSubtype);
    }
    parse_addba_req_body(&mpdu[body_off..])
}

/// Parses an ADDBA Response action frame body (Category 3, Action 1).
///
/// Returns `(dialog_token, status, ba_param_set, ba_timeout)`.
pub fn parse_addba_resp_body(body: &[u8]) -> Result<(u8, u16, u16, u16), FrameError> {
    if body.len() < 9 {
        return Err(FrameError::MalformedHeader);
    }
    if body[0] != 3 || body[1] != 1 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let dialog_token = body[2];
    let status = u16::from_le_bytes([body[3], body[4]]);
    let ba_param_set = u16::from_le_bytes([body[5], body[6]]);
    let ba_timeout = u16::from_le_bytes([body[7], body[8]]);
    Ok((dialog_token, status, ba_param_set, ba_timeout))
}

/// Parses an ADDBA Response action frame (Category 3, Action 1).
///
/// Returns `(dialog_token, status, ba_param_set, ba_timeout)`.
pub fn parse_addba_resp(mpdu: &[u8]) -> Result<(u8, u16, u16, u16), FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 9)?;
    if subtype != 0x0D {
        return Err(FrameError::UnsupportedSubtype);
    }
    parse_addba_resp_body(&mpdu[body_off..])
}

/// Parses an IEEE 802.11 Compressed `BlockAck` (Control subtype 9) frame.
///
/// Returns `(tid, start_seq, bitmap)`.
pub fn parse_compressed_block_ack(mpdu: &[u8]) -> Result<(u8, u16, u64), FrameError> {
    if mpdu.len() < 28 {
        return Err(FrameError::MalformedHeader);
    }
    let fc0 = mpdu[0];
    if (fc0 & 0x03) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    let frame_type = (fc0 >> 2) & 0x03;
    let subtype = (fc0 >> 4) & 0x0F;
    if frame_type != 1 || subtype != 9 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let ba_ctrl = u16::from_le_bytes([mpdu[16], mpdu[17]]);
    // IEEE 802.11 §9.3.1.9: 4-bit BA Variant field (bits 1..=4) must be
    // Compressed BlockAck (0b0010 -> 0x0004).
    if (ba_ctrl & 0x001E) != 0x0004 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let tid = ((ba_ctrl >> 12) & 0x0F) as u8;
    let start_seq = u16::from_le_bytes([mpdu[18], mpdu[19]]) >> 4;
    let mut bitmap_bytes = [0u8; 8];
    bitmap_bytes.copy_from_slice(&mpdu[20..28]);
    let bitmap = u64::from_le_bytes(bitmap_bytes);
    Ok((tid, start_seq, bitmap))
}

/// Parses an 802.11 BlockAckReq (`BAR`, Control subtype 8) frame.
///
/// Returns `(tid, start_seq)`.
pub fn parse_bar(mpdu: &[u8]) -> Result<(u8, u16), FrameError> {
    if mpdu.len() < 20 {
        return Err(FrameError::MalformedHeader);
    }
    let fc0 = mpdu[0];
    if (fc0 & 0x03) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    let frame_type = (fc0 >> 2) & 0x03;
    let subtype = (fc0 >> 4) & 0x0F;
    if frame_type != 1 || subtype != 8 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let bar_ctrl = u16::from_le_bytes([mpdu[16], mpdu[17]]);
    // IEEE 802.11 §9.3.1.8: accept Basic BAR (0x0000) and Compressed BAR (0x0004);
    // reject Multi-TID, GCR, and reserved BAR variants with incompatible layouts.
    let bar_variant = bar_ctrl & 0x001E;
    if bar_variant != 0x0000 && bar_variant != 0x0004 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let tid = ((bar_ctrl >> 12) & 0x0F) as u8;
    let start_seq = u16::from_le_bytes([mpdu[18], mpdu[19]]) >> 4;
    Ok((tid, start_seq))
}

/// Parses a DELBA Action frame body (Category 3, Action 2).
///
/// Returns `(tid, initiator, reason_code)`.
pub fn parse_delba_body(body: &[u8]) -> Result<(u8, bool, u16), FrameError> {
    if body.len() < 6 {
        return Err(FrameError::MalformedHeader);
    }
    if body[0] != 3 || body[1] != 2 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let delba_param = u16::from_le_bytes([body[2], body[3]]);
    let initiator = (delba_param & (1 << 11)) != 0;
    let tid = ((delba_param >> 12) & 0x0F) as u8;
    let reason = u16::from_le_bytes([body[4], body[5]]);
    Ok((tid, initiator, reason))
}

/// Parses a DELBA Action frame (Category 3, Action 2).
///
/// Returns `(tid, initiator, reason_code)`.
pub fn parse_delba(mpdu: &[u8]) -> Result<(u8, bool, u16), FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 6)?;
    if subtype != 0x0D {
        return Err(FrameError::UnsupportedSubtype);
    }
    parse_delba_body(&mpdu[body_off..])
}

/// Extended Supported Rates IE (Tag 50): 24, 36, 48, 54 Mbps.
pub const EXT_SUPPORTED_RATES_IE: [u8; 6] = [0x32, 0x04, 0x30, 0x48, 0x60, 0x6C];

/// Extended Supported Rates IE (Tag 50) for robust-rates mode: 24 Mbps only.
const EXT_SUPPORTED_RATES_ROBUST_IE: [u8; 3] = [0x32, 0x01, 0x30];

/// WMM Information Element (Tag 221, OUI `00:50:F2`, Type 2, Subtype 0, Version 1, QoS Info 0).
const WMM_INFO_IE: [u8; 9] = [0xDD, 0x07, 0x00, 0x50, 0xF2, 0x02, 0x00, 0x01, 0x00];

/// Builds an 802.11 Probe Request management frame.
pub fn build_probe_req(
    buf: &mut [u8],
    sta_mac: [u8; 6],
    ssid: Option<&[u8]>,
    seq: u16,
) -> Result<usize, FrameError> {
    let ssid_bytes = ssid.unwrap_or(&[]);
    if ssid_bytes.len() > 32 {
        return Err(FrameError::InvalidPayload);
    }
    let total_len = 24usize
        .checked_add(2)
        .and_then(|v| v.checked_add(ssid_bytes.len()))
        .and_then(|v| v.checked_add(10))
        .and_then(|v| v.checked_add(EXT_SUPPORTED_RATES_IE.len()))
        .ok_or(FrameError::BufferTooSmall)?;
    if buf.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=0 (Mgmt), Subtype=4 (ProbeReq) -> 0x0040
    buf[0] = 0x40;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].fill(0xFF); // Broadcast DA
    buf[10..16].copy_from_slice(&sta_mac); // SA
    buf[16..22].fill(0xFF); // Broadcast BSSID
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let mut pos = 24;
    // SSID IE (Tag 0)
    buf[pos] = 0;
    buf[pos + 1] = ssid_bytes.len() as u8;
    buf[pos + 2..pos + 2 + ssid_bytes.len()].copy_from_slice(ssid_bytes);
    pos += 2 + ssid_bytes.len();

    // Supported Rates IE (Tag 1): 1, 2, 5.5, 11, 6, 9, 12, 18 Mbps
    buf[pos..pos + 10]
        .copy_from_slice(&[0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]);
    pos += 10;

    // Extended Supported Rates IE (Tag 50): 24, 36, 48, 54 Mbps
    buf[pos..pos + EXT_SUPPORTED_RATES_IE.len()].copy_from_slice(&EXT_SUPPORTED_RATES_IE);
    pos += EXT_SUPPORTED_RATES_IE.len();

    Ok(pos)
}

/// Builds an 802.11 Open System Authentication Request frame.
pub fn build_open_auth_req(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    seq: u16,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 6;
    if buf.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=0 (Mgmt), Subtype=11 (Auth) -> 0x00B0
    buf[0] = 0xB0;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&bssid); // DA
    buf[10..16].copy_from_slice(&sta_mac); // SA
    buf[16..22].copy_from_slice(&bssid); // BSSID
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    // Fixed params: Auth Algorithm = 0 (Open System), Seq = 1, Status = 0
    buf[24..30].copy_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
    Ok(TOTAL_LEN)
}

/// IEEE 802.11n HT Capabilities Information Element (Tag 45, 26-byte payload):
/// HT20, SM Power Save disabled, Short GI for 20 MHz, MCS 0..=7 supported.
const HT_CAPABILITIES_IE: [u8; 28] = [
    45, 26, // Tag 45, Length 26
    0x2C, 0x00, // HT Cap Info: SMPS disabled (0x000C) + SGI20 (0x0020), HT20
    0x17, // A-MPDU Parameters: Max Rx 64 KB (3), Min MPDU spacing 4 us (5)
    0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Supported MCS Set: MCS 0..=7
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Supported MCS Set (cont.)
    0x00, 0x00, // HT Extended Capabilities
    0x00, 0x00, 0x00, 0x00, // Transmit Beamforming Capabilities
    0x00, // ASEL Capabilities
];

/// Builds an 802.11 Association Request frame, optionally appending HT
/// Capabilities (Tag 45).
#[allow(clippy::too_many_arguments)]
pub fn build_assoc_req_ht(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    ssid: &[u8],
    rsn_ie: &[u8],
    seq: u16,
    listen_interval: u16,
    include_ht: bool,
) -> Result<usize, FrameError> {
    build_assoc_req_with_rates(
        buf,
        bssid,
        sta_mac,
        ssid,
        rsn_ie,
        seq,
        listen_interval,
        include_ht,
        &EXT_SUPPORTED_RATES_IE,
    )
}

/// Builds an 802.11 Association Request frame that announces no rate above
/// 24 Mbps and no HT, so that the AP sends only robust legacy rates.
pub(crate) fn build_assoc_req_robust(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    ssid: &[u8],
    rsn_ie: &[u8],
    seq: u16,
    listen_interval: u16,
) -> Result<usize, FrameError> {
    build_assoc_req_with_rates(
        buf,
        bssid,
        sta_mac,
        ssid,
        rsn_ie,
        seq,
        listen_interval,
        false,
        &EXT_SUPPORTED_RATES_ROBUST_IE,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_assoc_req_with_rates(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    ssid: &[u8],
    rsn_ie: &[u8],
    seq: u16,
    listen_interval: u16,
    include_ht: bool,
    ext_rates_ie: &[u8],
) -> Result<usize, FrameError> {
    if ssid.len() > 32 {
        return Err(FrameError::InvalidPayload);
    }
    if !rsn_ie.is_empty() {
        let mut pos = 0usize;
        while pos < rsn_ie.len() {
            if pos + 2 > rsn_ie.len() {
                return Err(FrameError::InvalidPayload);
            }
            let ie_len = usize::from(rsn_ie[pos + 1]);
            let end = pos + 2 + ie_len;
            if end > rsn_ie.len() {
                return Err(FrameError::InvalidPayload);
            }
            pos = end;
        }
    }
    let rates_ie_len = 10usize + ext_rates_ie.len();
    let ht_ie_len = if include_ht {
        HT_CAPABILITIES_IE.len()
    } else {
        0
    };
    let total_len = 28usize
        .checked_add(2)
        .and_then(|v| v.checked_add(ssid.len()))
        .and_then(|v| v.checked_add(rates_ie_len))
        .and_then(|v| v.checked_add(rsn_ie.len()))
        .and_then(|v| v.checked_add(WMM_INFO_IE.len()))
        .and_then(|v| v.checked_add(ht_ie_len))
        .ok_or(FrameError::BufferTooSmall)?;
    if buf.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=0 (Mgmt), Subtype=0 (AssocReq) -> 0x0000
    buf[0] = 0x00;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&bssid); // DA
    buf[10..16].copy_from_slice(&sta_mac); // SA
    buf[16..22].copy_from_slice(&bssid); // BSSID
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    // Capabilities: ESS + Short Slot Time -> 0x0431
    buf[24..26].copy_from_slice(&0x0431u16.to_le_bytes());
    buf[26..28].copy_from_slice(&listen_interval.to_le_bytes());

    let mut pos = 28;
    // SSID IE (Tag 0)
    buf[pos] = 0;
    buf[pos + 1] = ssid.len() as u8;
    buf[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();

    // Supported Rates IE
    buf[pos..pos + 10]
        .copy_from_slice(&[0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]);
    pos += 10;

    // Extended Supported Rates IE (Tag 50), ordered before RSN (Tag 48) as
    // in the 802.11 Association Request element order.
    buf[pos..pos + ext_rates_ie.len()].copy_from_slice(ext_rates_ie);
    pos += ext_rates_ie.len();

    // RSN IE if present
    if !rsn_ie.is_empty() {
        buf[pos..pos + rsn_ie.len()].copy_from_slice(rsn_ie);
        pos += rsn_ie.len();
    }

    // WMM Information Element
    buf[pos..pos + WMM_INFO_IE.len()].copy_from_slice(&WMM_INFO_IE);
    pos += WMM_INFO_IE.len();

    // HT Capabilities IE (Tag 45) when requested
    if include_ht {
        buf[pos..pos + HT_CAPABILITIES_IE.len()].copy_from_slice(&HT_CAPABILITIES_IE);
        pos += HT_CAPABILITIES_IE.len();
    }

    Ok(pos)
}

/// Builds an 802.11 Association Request frame.
pub fn build_assoc_req(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    ssid: &[u8],
    rsn_ie: &[u8],
    seq: u16,
    listen_interval: u16,
) -> Result<usize, FrameError> {
    build_assoc_req_ht(
        buf,
        bssid,
        sta_mac,
        ssid,
        rsn_ie,
        seq,
        listen_interval,
        false,
    )
}

/// IEEE 802.11w Action Category 8: SA Query.
pub const ACTION_CAT_SA_QUERY: u8 = 8;
/// SA Query Request action code.
pub const SA_QUERY_ACTION_REQ: u8 = 0;
/// SA Query Response action code.
pub const SA_QUERY_ACTION_RESP: u8 = 1;

/// Builds a generic plaintext 802.11 Management frame.
pub fn build_mgmt_frame(
    buf: &mut [u8],
    subtype: u8,
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    body: &[u8],
    seq: u16,
) -> Result<usize, FrameError> {
    let total_len = 24usize
        .checked_add(body.len())
        .ok_or(FrameError::BufferTooSmall)?;
    if buf.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }
    buf[0] = (subtype & 0x0F) << 4;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&da);
    buf[10..16].copy_from_slice(&sa);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..total_len].copy_from_slice(body);
    Ok(total_len)
}

/// Builds an 802.11 Deauthentication frame with explicit DA, SA, and BSSID.
pub fn build_deauth_frame(
    buf: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    reason: u16,
    seq: u16,
) -> Result<usize, FrameError> {
    build_mgmt_frame(buf, 0x0C, da, sa, bssid, &reason.to_le_bytes(), seq)
}

/// Builds an 802.11 Disassociation frame with explicit DA, SA, and BSSID.
pub fn build_disassoc_frame(
    buf: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    reason: u16,
    seq: u16,
) -> Result<usize, FrameError> {
    build_mgmt_frame(buf, 0x0A, da, sa, bssid, &reason.to_le_bytes(), seq)
}

/// Builds an IEEE 802.11w SA Query Request Action frame (`Category 8, Action 0`).
pub fn build_sa_query_req(
    buf: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    tx_id: [u8; 2],
    seq: u16,
) -> Result<usize, FrameError> {
    let body = [ACTION_CAT_SA_QUERY, SA_QUERY_ACTION_REQ, tx_id[0], tx_id[1]];
    build_mgmt_frame(buf, 0x0D, da, sa, bssid, &body, seq)
}

/// Builds an IEEE 802.11w SA Query Response Action frame (`Category 8, Action 1`).
pub fn build_sa_query_resp(
    buf: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    tx_id: [u8; 2],
    seq: u16,
) -> Result<usize, FrameError> {
    let body = [
        ACTION_CAT_SA_QUERY,
        SA_QUERY_ACTION_RESP,
        tx_id[0],
        tx_id[1],
    ];
    build_mgmt_frame(buf, 0x0D, da, sa, bssid, &body, seq)
}

/// Parses an SA Query Action frame body (`Category 8`), returning `(action, transaction_id)`.
#[must_use]
pub fn parse_sa_query(body: &[u8]) -> Option<(u8, [u8; 2])> {
    if body.len() >= 4
        && body[0] == ACTION_CAT_SA_QUERY
        && (body[1] == SA_QUERY_ACTION_REQ || body[1] == SA_QUERY_ACTION_RESP)
    {
        Some((body[1], [body[2], body[3]]))
    } else {
        None
    }
}

const fn map_ccmp_mpdu_err(err: CcmpMpduError) -> FrameError {
    match err {
        CcmpMpduError::BufferTooSmall => FrameError::BufferTooSmall,
        CcmpMpduError::InvalidHeader | CcmpMpduError::EncryptedFlagMissing => {
            FrameError::MalformedHeader
        }
        CcmpMpduError::UnsupportedFrame => FrameError::UnsupportedSubtype,
        CcmpMpduError::MicMismatch => FrameError::InvalidCrcOrMic,
        CcmpMpduError::InvalidPacketNumber => FrameError::InvalidPacketNumber,
        CcmpMpduError::InvalidKeyId => FrameError::KeyIdMismatch,
        CcmpMpduError::InvalidInputLength => FrameError::InvalidPayload,
        _ => FrameError::CryptoError,
    }
}

/// Encrypts a unicast 802.11 Management frame with CCMP-128.
pub fn encrypt_protected_mgmt_ccmp(
    ptk: &[u8; 16],
    pn: u64,
    hdr: &[u8; 24],
    plain_body: &[u8],
    out_mpdu: &mut [u8],
) -> Result<usize, FrameError> {
    ccmp_encrypt_mpdu(ptk, 0, pn, hdr, plain_body, out_mpdu).map_err(map_ccmp_mpdu_err)
}

/// Decrypts a CCMP-protected unicast 802.11 Management frame, returning `(body_len, pn)`.
pub fn decrypt_protected_mgmt_ccmp(
    ptk: &[u8; 16],
    mpdu: &[u8],
    out_body: &mut [u8],
) -> Result<(usize, u64), FrameError> {
    if mpdu.len() < 24 || (mpdu[1] & 0x40) == 0 || (mpdu[0] & 0x03) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    if ((mpdu[0] >> 2) & 0x03) != 0 {
        return Err(FrameError::UnsupportedSubtype);
    }
    let (body_len, key_id, pn) =
        ccmp_decrypt_mpdu(ptk, mpdu, out_body).map_err(map_ccmp_mpdu_err)?;
    if key_id != 0 {
        volatile_zeroize(&mut out_body[..body_len]);
        return Err(FrameError::KeyIdMismatch);
    }
    Ok((body_len, pn))
}

/// Builds an 802.11 Deauthentication frame.
pub fn build_deauth(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    reason: u16,
    seq: u16,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 2;
    if buf.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=0 (Mgmt), Subtype=12 (Deauth) -> 0x00C0
    buf[0] = 0xC0;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&bssid); // DA
    buf[10..16].copy_from_slice(&sta_mac); // SA
    buf[16..22].copy_from_slice(&bssid); // BSSID
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..26].copy_from_slice(&reason.to_le_bytes());
    Ok(TOTAL_LEN)
}

/// Builds an ADDBA Request Action frame (Block Ack initiator negotiation).
#[allow(clippy::too_many_arguments)]
pub fn build_addba_req(
    out: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    dialog_token: u8,
    tid: u8,
    buf_size: u16,
    start_seq: u16,
    seq: u16,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 9;
    if out.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }
    out[0] = 0xD0;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    out[24] = 3; // Block ACK Category
    out[25] = 0; // ADDBA Request Action
    out[26] = dialog_token;
    // Immediate BA policy (bit 1) + TID ([5:2]) + Buffer Size ([15:6]).
    let ba_param_set = 0x0002 | (u16::from(tid & 0x0F) << 2) | ((buf_size & 0x03FF) << 6);
    out[27..29].copy_from_slice(&ba_param_set.to_le_bytes());
    out[29..31].copy_from_slice(&[0x00, 0x00]); // BA Timeout = 0
    out[31..33].copy_from_slice(&((start_seq & 0x0FFF) << 4).to_le_bytes());
    Ok(TOTAL_LEN)
}

/// Builds an ADDBA Decline (Status 37) Action frame.
pub fn build_addba_decline(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    dialog_token: u8,
    tid_param_set: u16,
    seq: u16,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 9;
    if buf.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=0 (Mgmt), Subtype=13 (Action) -> 0x00D0
    buf[0] = 0xD0;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&bssid); // DA
    buf[10..16].copy_from_slice(&sta_mac); // SA
    buf[16..22].copy_from_slice(&bssid); // BSSID
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    buf[24] = 3; // Block ACK Category
    buf[25] = 1; // ADDBA Response Action
    buf[26] = dialog_token;
    buf[27..29].copy_from_slice(&37u16.to_le_bytes()); // Status Code 37 = Decline
    buf[29..31].copy_from_slice(&tid_param_set.to_le_bytes());
    buf[31..33].copy_from_slice(&[0x00, 0x00]); // BA Timeout = 0
    Ok(TOTAL_LEN)
}

/// Builds an ADDBA Response Action frame (Block Ack negotiation).
#[allow(clippy::too_many_arguments)]
pub fn build_addba_resp(
    out: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    dialog_token: u8,
    tid_param_set: u16,
    status: u16,
    buf_size: u16,
    seq: u16,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 9;
    if out.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=0 (Mgmt), Subtype=13 (Action) -> 0x00D0
    out[0] = 0xD0;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..10].copy_from_slice(&bssid); // DA
    out[10..16].copy_from_slice(&sta_mac); // SA
    out[16..22].copy_from_slice(&bssid); // BSSID
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    out[24] = 3; // Block ACK Category
    out[25] = 1; // ADDBA Response Action
    out[26] = dialog_token;
    out[27..29].copy_from_slice(&status.to_le_bytes());
    // Immediate BA policy (bit 1) + TID ([5:2]) + Buffer Size ([15:6]).
    let ba_param_set = (tid_param_set & 0x003C) | 0x0002 | ((buf_size & 0x03FF) << 6);
    out[29..31].copy_from_slice(&ba_param_set.to_le_bytes());
    out[31..33].copy_from_slice(&[0x00, 0x00]); // BA Timeout = 0
    Ok(TOTAL_LEN)
}

/// Builds a DELBA Action frame (Block Ack teardown).
#[allow(clippy::too_many_arguments)]
pub fn build_delba(
    out: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    tid: u8,
    initiator: bool,
    reason: u16,
    seq: u16,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 6;
    if out.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }
    out[0] = 0xD0;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    out[24] = 3; // Block ACK Category
    out[25] = 2; // DELBA Action
    let delba_param = (u16::from(tid & 0x0F) << 12) | if initiator { 1 << 11 } else { 0 };
    out[26..28].copy_from_slice(&delba_param.to_le_bytes());
    out[28..30].copy_from_slice(&reason.to_le_bytes());
    Ok(TOTAL_LEN)
}

/// Builds an 802.11 Null Data keepalive frame.
pub fn build_null_data_keepalive(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    seq: u16,
    pwr_mgmt: bool,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24;
    if buf.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Data (Type=2), Null Data (Subtype=4) -> 0x0048,
    // with ToDS=1 -> 0x0148.
    buf[0] = 0x48;
    buf[1] = 0x01 | if pwr_mgmt { 0x10 } else { 0x00 };
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&bssid); // RA / BSSID
    buf[10..16].copy_from_slice(&sta_mac); // TA / SA
    buf[16..22].copy_from_slice(&bssid); // DA
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    Ok(TOTAL_LEN)
}

/// Builds a QoS Null-Data frame (26 bytes, excluding FCS) for WMM-PS `U-APSD` triggers.
pub fn build_qos_null_data(
    buf: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    seq: u16,
    tid: u8,
    pwr_mgmt: bool,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 26;
    if buf.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }
    // Data (Type=2) / QoS Null (Subtype=12) -> 0xC8, ToDS=1 | optional Power Management.
    buf[0] = 0xC8;
    buf[1] = 0x01 | if pwr_mgmt { 0x10 } else { 0x00 };
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&bssid);
    buf[10..16].copy_from_slice(&sta_mac);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24] = tid & 0x07;
    buf[25] = 0x00;
    Ok(TOTAL_LEN)
}

/// Wi-Fi station power save mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSaveMode {
    /// Power save disabled (station stays awake).
    None,
    /// Minimum power save (short sleep / listen interval).
    Minimum,
    /// Maximum power save (deep sleep / DTIM aligned).
    Maximum,
}

/// Parsed fields from an IEEE 802.11 Traffic Indication Map (TIM) IE (Tag 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimStatus {
    /// Number of beacons until the next DTIM (`0` means this beacon is a DTIM).
    pub dtim_count: u8,
    /// Number of beacon intervals between successive DTIMs (`>= 1`).
    pub dtim_period: u8,
    /// `true` if group-addressed (broadcast/multicast) traffic is buffered at the AP.
    pub bcast_buffered: bool,
    /// `true` if unicast traffic is buffered for the queried AID.
    pub unicast_buffered: bool,
}

/// Parses the IEEE 802.11 Traffic Indication Map (TIM) IE (Element ID 5) from `ies`.
///
/// Returns [`TimStatus`] if a valid TIM IE (minimum payload length 4 bytes) is present.
pub fn parse_tim_ie(ies: &[u8], aid: u16) -> Option<TimStatus> {
    const IE_TIM: u8 = 5;
    let mut pos = 0usize;
    while pos + 2 <= ies.len() {
        let id = ies[pos];
        let len = ies[pos + 1] as usize;
        let end = pos + 2 + len;
        if end > ies.len() {
            return None;
        }
        if id == IE_TIM {
            if len < 4 {
                return None;
            }
            let payload = &ies[pos + 2..end];
            let dtim_count = payload[0];
            let dtim_period = payload[1];
            if dtim_period == 0 {
                return None;
            }
            let bitmap_ctrl = payload[2];
            let bcast_buffered = (bitmap_ctrl & 0x01) != 0;
            let pvb = &payload[3..];

            let unicast_buffered = if aid == 0 || aid > 2007 {
                false
            } else {
                let n1 = (bitmap_ctrl & 0xFE) as usize;
                let byte_idx = (aid / 8) as usize;
                let bit_mask = 1u8 << (aid % 8);
                if byte_idx >= n1 && (byte_idx - n1) < pvb.len() {
                    (pvb[byte_idx - n1] & bit_mask) != 0
                } else {
                    false
                }
            };
            return Some(TimStatus {
                dtim_count,
                dtim_period,
                bcast_buffered,
                unicast_buffered,
            });
        }
        pos = end;
    }
    None
}

/// Builds an IEEE 802.11 PS-Poll control frame (16 bytes, excluding FCS).
///
/// Sets Frame Control to Control / PS-Poll (`0xA4`) with Power Management=1 (`0x10`),
/// AID in the Duration/ID field (`0xC000 | aid`), RA=`bssid`, and TA=`sta_mac`.
pub fn build_ps_poll(
    out: &mut [u8],
    bssid: [u8; 6],
    sta_mac: [u8; 6],
    aid: u16,
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 16;
    if out.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }
    if aid == 0 || aid > 2007 {
        return Err(FrameError::InvalidPayload);
    }

    // Control (Type=1) / PS-Poll (Subtype=10) -> 0xA4, Power Management=1 -> 0x10.
    out[0] = 0xA4;
    out[1] = 0x10;
    let aid_field = 0xC000u16 | aid;
    out[2..4].copy_from_slice(&aid_field.to_le_bytes());
    out[4..10].copy_from_slice(&bssid);
    out[10..16].copy_from_slice(&sta_mac);
    Ok(TOTAL_LEN)
}

/// Ethernet-II addressing and EtherType header fields for split 802.11 TX
/// encapsulation without intermediate staging buffers.
pub(crate) struct EthTxHeader {
    pub da: [u8; 6],
    pub sa: [u8; 6],
    pub ethertype: [u8; 2],
}

#[inline]
fn validate_ccmp_tx_params(key_id: u8, pn: u64) -> Result<(), FrameError> {
    if pn == 0 || pn > MAX_CCMP_PN {
        return Err(FrameError::InvalidPacketNumber);
    }
    if key_id > 3 {
        return Err(FrameError::CryptoError);
    }
    Ok(())
}

#[inline]
fn build_sta_qos_data_header_tid(
    bssid: [u8; 6],
    sa: [u8; 6],
    da: [u8; 6],
    seq: u16,
    tid: u8,
) -> [u8; 26] {
    let seq_ctrl = ((seq & 0x0FFF) << 4).to_le_bytes();
    let mut qos_header = [0u8; 26];
    // Type=2, Subtype=8 QoS Data, ToDS=1, Protected=1 -> 0x4188
    qos_header[0] = 0x88;
    qos_header[1] = 0x41;
    qos_header[2] = 0x00;
    qos_header[3] = 0x00;
    qos_header[4..10].copy_from_slice(&bssid); // Addr1: RA (BSSID)
    qos_header[10..16].copy_from_slice(&sa); // Addr2: TA (STA MAC)
    qos_header[16..22].copy_from_slice(&da); // Addr3: DA
    qos_header[22..24].copy_from_slice(&seq_ctrl);
    qos_header[24..26].copy_from_slice(&[tid & 0x07, 0x00]);
    qos_header
}

fn build_ap_qos_data_header_tid(
    ap_mac: [u8; 6],
    sa: [u8; 6],
    da: [u8; 6],
    seq: u16,
    tid: u8,
) -> [u8; 26] {
    let seq_ctrl = ((seq & 0x0FFF) << 4).to_le_bytes();
    let mut qos_header = [0u8; 26];
    // Type=2, Subtype=8 QoS Data, FromDS=1, Protected=1 -> 0x4288
    qos_header[0] = 0x88;
    qos_header[1] = 0x42;
    qos_header[2] = 0x00;
    qos_header[3] = 0x00;
    qos_header[4..10].copy_from_slice(&da); // Addr1: RA (DA)
    qos_header[10..16].copy_from_slice(&ap_mac); // Addr2: TA (BSSID)
    qos_header[16..22].copy_from_slice(&sa); // Addr3: SA
    qos_header[22..24].copy_from_slice(&seq_ctrl);
    qos_header[24..26].copy_from_slice(&[tid & 0x07, 0x00]);
    qos_header
}

#[inline]
const fn build_llc_snap(ethertype: [u8; 2]) -> [u8; 8] {
    [
        0xAA,
        0xAA,
        0x03,
        0x00,
        0x00,
        0x00,
        ethertype[0],
        ethertype[1],
    ]
}

/// Byte offset where a caller writes an Ethernet-II frame inside a TX MPDU
/// buffer so its payload lands directly at offset 42 (`26B QoS + 8B CCMP IV +
/// 8B LLC/SNAP`) with zero `memmove`.
pub(crate) const HW_CCMP_ETH_PRE_OFFSET: usize = 26 + 8 + 8 - 14;

/// Parameters describing a STA hardware-CCMP QoS Data MPDU finalized in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HwCcmpQosParams {
    pub bssid: [u8; 6],
    pub sta_mac: [u8; 6],
    pub seq: u16,
    pub tid: u8,
    pub key_id: u8,
    pub pn: u64,
}

/// Finalizes a STA hardware-CCMP QoS Data MPDU in place after the caller has
/// written `eth_len` bytes of Ethernet-II frame into
/// `out_mpdu[HW_CCMP_ETH_PRE_OFFSET..HW_CCMP_ETH_PRE_OFFSET + eth_len]`.
#[inline]
pub(crate) fn finalize_hw_ccmp_qos_mpdu_inplace(
    out_mpdu: &mut [u8],
    eth_len: usize,
    params: HwCcmpQosParams,
) -> Result<usize, FrameError> {
    if eth_len < 14 {
        return Err(FrameError::InvalidPayload);
    }
    validate_ccmp_tx_params(params.key_id, params.pn)?;
    let mic_off = HW_CCMP_ETH_PRE_OFFSET
        .checked_add(eth_len)
        .ok_or(FrameError::BufferTooSmall)?;
    let total_len = mic_off.checked_add(8).ok_or(FrameError::BufferTooSmall)?;
    if out_mpdu.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    let mut da = [0u8; 6];
    da.copy_from_slice(&out_mpdu[HW_CCMP_ETH_PRE_OFFSET..HW_CCMP_ETH_PRE_OFFSET + 6]);
    let ethertype = [
        out_mpdu[HW_CCMP_ETH_PRE_OFFSET + 12],
        out_mpdu[HW_CCMP_ETH_PRE_OFFSET + 13],
    ];
    let qos_header =
        build_sta_qos_data_header_tid(params.bssid, params.sta_mac, da, params.seq, params.tid);
    let llc_snap = build_llc_snap(ethertype);
    let pn_bytes = params.pn.to_le_bytes();
    let ccmp_iv: [u8; 8] = [
        pn_bytes[0],
        pn_bytes[1],
        0x00,
        0x20 | ((params.key_id & 0x03) << 6),
        pn_bytes[2],
        pn_bytes[3],
        pn_bytes[4],
        pn_bytes[5],
    ];

    out_mpdu[0..26].copy_from_slice(&qos_header);
    out_mpdu[26..34].copy_from_slice(&ccmp_iv);
    out_mpdu[34..42].copy_from_slice(&llc_snap);
    // `out_mpdu[42..mic_off]` already holds the Ethernet payload in place.
    out_mpdu[mic_off..total_len].fill(0);
    Ok(total_len)
}

#[inline]
fn parse_eth_tx_parts(eth_frame: &[u8]) -> Result<(EthTxHeader, &[u8]), FrameError> {
    if eth_frame.len() < 14 {
        return Err(FrameError::InvalidPayload);
    }
    let mut da = [0u8; 6];
    let mut sa = [0u8; 6];
    da.copy_from_slice(&eth_frame[0..6]);
    sa.copy_from_slice(&eth_frame[6..12]);
    let ethertype = [eth_frame[12], eth_frame[13]];
    Ok((EthTxHeader { da, sa, ethertype }, &eth_frame[14..]))
}

fn eth_parts_to_80211_data_unencrypted_tid(
    out_mpdu: &mut [u8],
    eth: EthTxHeader,
    eth_payload: &[u8],
    bssid: [u8; 6],
    seq: u16,
    tid: u8,
) -> Result<usize, FrameError> {
    let seq_ctrl = ((seq & 0x0FFF) << 4).to_le_bytes();
    let llc_snap = build_llc_snap(eth.ethertype);
    let is_qos = (tid & 0x07) != 0;
    let hdr_len = if is_qos { 26usize } else { 24usize };
    let total_len = hdr_len
        .checked_add(8)
        .and_then(|v| v.checked_add(eth_payload.len()))
        .ok_or(FrameError::BufferTooSmall)?;
    if out_mpdu.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }
    out_mpdu[0] = if is_qos { 0x88 } else { 0x08 };
    out_mpdu[1] = 0x01; // ToDS=1
    out_mpdu[2] = 0x00;
    out_mpdu[3] = 0x00;
    out_mpdu[4..10].copy_from_slice(&bssid);
    out_mpdu[10..16].copy_from_slice(&eth.sa);
    out_mpdu[16..22].copy_from_slice(&eth.da);
    out_mpdu[22..24].copy_from_slice(&seq_ctrl);
    if is_qos {
        out_mpdu[24] = tid & 0x07;
        out_mpdu[25] = 0x00;
    }
    out_mpdu[hdr_len..hdr_len + 8].copy_from_slice(&llc_snap);
    out_mpdu[hdr_len + 8..total_len].copy_from_slice(eth_payload);
    Ok(total_len)
}

/// Encapsulates split Ethernet-II fields into an 802.11 Data MPDU with explicit
/// WMM TID (`0..=7`), encrypting with a pre-expanded [`Aes128Key`] when `tx_key`
/// is `Some` (zero per-packet key expansion).
pub(crate) fn eth_parts_to_80211_data_tid_with_key(
    out_mpdu: &mut [u8],
    eth: EthTxHeader,
    eth_payload: &[u8],
    bssid: [u8; 6],
    seq: u16,
    tid: u8,
    tx_key: Option<(&Aes128Key, u8, u64)>,
) -> Result<usize, FrameError> {
    if let Some((aes_key, key_id, pn)) = tx_key {
        validate_ccmp_tx_params(key_id, pn)?;
        let qos_header = build_sta_qos_data_header_tid(bssid, eth.sa, eth.da, seq, tid);
        let llc_snap = build_llc_snap(eth.ethertype);
        ccmp_encrypt_mpdu_split_with_key(
            aes_key,
            key_id,
            pn,
            &qos_header,
            &llc_snap,
            eth_payload,
            out_mpdu,
        )
        .map_err(|err| match err {
            CcmpMpduError::BufferTooSmall => FrameError::BufferTooSmall,
            _ => FrameError::CryptoError,
        })
    } else {
        eth_parts_to_80211_data_unencrypted_tid(out_mpdu, eth, eth_payload, bssid, seq, tid)
    }
}

/// Encapsulates split Ethernet-II fields into an 802.11 Data MPDU with explicit
/// WMM TID (`0..=7`), optionally encrypting directly with CCMP split-input.
pub(crate) fn eth_parts_to_80211_data_tid(
    out_mpdu: &mut [u8],
    eth: EthTxHeader,
    eth_payload: &[u8],
    bssid: [u8; 6],
    seq: u16,
    tid: u8,
    tx_key: Option<(&[u8; 16], u8, u64)>,
) -> Result<usize, FrameError> {
    if let Some((tk, key_id, pn)) = tx_key {
        validate_ccmp_tx_params(key_id, pn)?;
        let qos_header = build_sta_qos_data_header_tid(bssid, eth.sa, eth.da, seq, tid);
        let llc_snap = build_llc_snap(eth.ethertype);
        ccmp_encrypt_mpdu_split(
            tk,
            key_id,
            pn,
            &qos_header,
            &llc_snap,
            eth_payload,
            out_mpdu,
        )
        .map_err(|err| match err {
            CcmpMpduError::BufferTooSmall => FrameError::BufferTooSmall,
            _ => FrameError::CryptoError,
        })
    } else {
        eth_parts_to_80211_data_unencrypted_tid(out_mpdu, eth, eth_payload, bssid, seq, tid)
    }
}

fn write_hw_ccmp_qos_mpdu(
    out_mpdu: &mut [u8],
    qos_header: &[u8; 26],
    ethertype: [u8; 2],
    eth_payload: &[u8],
    key_id: u8,
    pn: u64,
) -> Result<usize, FrameError> {
    validate_ccmp_tx_params(key_id, pn)?;
    let payload_off = 26usize + 8 + 8;
    let mic_off = payload_off
        .checked_add(eth_payload.len())
        .ok_or(FrameError::BufferTooSmall)?;
    let total_len = mic_off.checked_add(8).ok_or(FrameError::BufferTooSmall)?;
    if out_mpdu.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    let llc_snap = build_llc_snap(ethertype);
    let pn_bytes = pn.to_le_bytes();
    let ccmp_iv: [u8; 8] = [
        pn_bytes[0],
        pn_bytes[1],
        0x00,
        0x20 | ((key_id & 0x03) << 6),
        pn_bytes[2],
        pn_bytes[3],
        pn_bytes[4],
        pn_bytes[5],
    ];

    out_mpdu[0..26].copy_from_slice(qos_header);
    out_mpdu[26..34].copy_from_slice(&ccmp_iv);
    out_mpdu[34..42].copy_from_slice(&llc_snap);
    out_mpdu[42..mic_off].copy_from_slice(eth_payload);
    out_mpdu[mic_off..total_len].fill(0);
    Ok(total_len)
}

/// Formats split Ethernet-II fields into a plaintext 802.11 QoS Data MPDU with
/// explicit WMM TID (`0..=7`), an 8-byte CCMP IV header, and 8 trailing zero MIC
/// placeholder bytes for hardware CCMP TX encryption (`MicState::Short`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn eth_parts_to_80211_data_hw_ccmp_tid(
    out_mpdu: &mut [u8],
    eth: EthTxHeader,
    eth_payload: &[u8],
    bssid: [u8; 6],
    seq: u16,
    tid: u8,
    key_id: u8,
    pn: u64,
) -> Result<usize, FrameError> {
    let qos_header = build_sta_qos_data_header_tid(bssid, eth.sa, eth.da, seq, tid);
    write_hw_ccmp_qos_mpdu(
        out_mpdu,
        &qos_header,
        eth.ethertype,
        eth_payload,
        key_id,
        pn,
    )
}

/// Formats a SoftAP (`FromDS=1, ToDS=0`) Ethernet-II frame into a plaintext
/// 802.11 QoS Data MPDU prepared for hardware CCMP TX encryption.
#[allow(clippy::too_many_arguments)]
pub(crate) fn eth_to_80211_data_ap_hw_ccmp_tid(
    out_mpdu: &mut [u8],
    eth_frame: &[u8],
    ap_mac: [u8; 6],
    seq: u16,
    tid: u8,
    key_id: u8,
    pn: u64,
) -> Result<usize, FrameError> {
    let (eth, eth_payload) = parse_eth_tx_parts(eth_frame)?;
    let qos_header = build_ap_qos_data_header_tid(ap_mac, eth.sa, eth.da, seq, tid);
    write_hw_ccmp_qos_mpdu(
        out_mpdu,
        &qos_header,
        eth.ethertype,
        eth_payload,
        key_id,
        pn,
    )
}

/// Encapsulates Ethernet-II into 802.11 Data MPDU with explicit WMM TID (`0..=7`),
/// encrypting with a pre-expanded [`Aes128Key`] when `tx_key` is `Some`.
pub(crate) fn eth_to_80211_data_tid_with_key(
    out_mpdu: &mut [u8],
    eth_frame: &[u8],
    bssid: [u8; 6],
    seq: u16,
    tid: u8,
    tx_key: Option<(&Aes128Key, u8, u64)>,
) -> Result<usize, FrameError> {
    let (hdr, eth_payload) = parse_eth_tx_parts(eth_frame)?;
    eth_parts_to_80211_data_tid_with_key(out_mpdu, hdr, eth_payload, bssid, seq, tid, tx_key)
}

/// Encapsulates Ethernet-II into 802.11 Data MPDU with explicit WMM TID (`0..=7`),
/// optionally with CCMP.
pub fn eth_to_80211_data_tid(
    out_mpdu: &mut [u8],
    eth_frame: &[u8],
    bssid: [u8; 6],
    seq: u16,
    tid: u8,
    tx_key: Option<(&[u8; 16], u8, u64)>,
) -> Result<usize, FrameError> {
    let (hdr, eth_payload) = parse_eth_tx_parts(eth_frame)?;
    eth_parts_to_80211_data_tid(out_mpdu, hdr, eth_payload, bssid, seq, tid, tx_key)
}

/// Encapsulates Ethernet-II into 802.11 Data MPDU, optionally with CCMP.
pub fn eth_to_80211_data(
    out_mpdu: &mut [u8],
    eth_frame: &[u8],
    bssid: [u8; 6],
    seq: u16,
    tx_key: Option<(&[u8; 16], u8, u64)>,
) -> Result<usize, FrameError> {
    eth_to_80211_data_tid(out_mpdu, eth_frame, bssid, seq, 0, tx_key)
}

/// Encapsulates an Ethernet-II frame into an 802.11 QoS Data MPDU prepared for
/// hardware CCMP encryption (`26B` QoS header + `8B` CCMP IV + plaintext `8B`
/// LLC/SNAP + payload + `8B` zero MIC placeholder) with explicit WMM TID (`0..=7`).
#[allow(clippy::too_many_arguments)]
pub fn eth_to_80211_data_hw_ccmp_tid(
    out: &mut [u8],
    eth: &[u8],
    bssid: &[u8; 6],
    src_mac: &[u8; 6],
    seq: u16,
    tid: u8,
    key_id: u8,
    pn: u64,
) -> Result<usize, FrameError> {
    let (mut hdr, eth_payload) = parse_eth_tx_parts(eth)?;
    hdr.sa = *src_mac;
    eth_parts_to_80211_data_hw_ccmp_tid(out, hdr, eth_payload, *bssid, seq, tid, key_id, pn)
}

/// Encapsulates an Ethernet-II frame into an 802.11 QoS Data MPDU prepared for
/// hardware CCMP encryption (`26B` QoS header + `8B` CCMP IV + plaintext `8B`
/// LLC/SNAP + payload + `8B` zero MIC placeholder).
pub fn eth_to_80211_data_hw_ccmp(
    out: &mut [u8],
    eth: &[u8],
    bssid: &[u8; 6],
    src_mac: &[u8; 6],
    seq: u16,
    key_id: u8,
    pn: u64,
) -> Result<usize, FrameError> {
    eth_to_80211_data_hw_ccmp_tid(out, eth, bssid, src_mac, seq, 0, key_id, pn)
}

/// Decapsulates an 802.11 Data MPDU into an Ethernet-II frame or EAPOL packet.
#[allow(clippy::too_many_arguments)]
pub fn rx_80211_data_to_eth(
    raw_mpdu: &[u8],
    scratch_plain: &mut [u8],
    out_eth: &mut [u8],
    ptk: Option<&[u8; 16]>,
    gtk: Option<(u8, &[u8; 16])>,
    expected_bssid: &[u8; 6],
    sta_mac: &[u8; 6],
    bss_protected: bool,
) -> Result<RxDataOutcome, FrameError> {
    let ctx = RxDataContext {
        ptk,
        gtk,
        expected_bssid,
        sta_mac,
        bss_protected,
        hw_ccmp_decrypted: false,
    };
    rx_80211_data_to_eth_ext(raw_mpdu, scratch_plain, out_eth, &ctx)
}

#[derive(Clone, Copy)]
enum CcmpDecryptKey<'a> {
    Raw(&'a [u8; 16]),
    Expanded(&'a Aes128Key),
}

/// Validates and decrypts an 802.11 Data MPDU using pre-expanded
/// [`Aes128Key`] schedules (zero per-packet key expansion).
pub(crate) fn rx_80211_data_decapsulate_with_keys<'a>(
    raw_mpdu: &'a [u8],
    scratch_plain: &'a mut [u8],
    ctx: &RxDataContextWithKeys<'_>,
) -> Result<RxDecapSlice<'a>, FrameError> {
    rx_80211_data_decapsulate_inner(
        raw_mpdu,
        scratch_plain,
        ctx.ptk.map(CcmpDecryptKey::Expanded),
        ctx.gtk.map(|(kid, k)| (kid, CcmpDecryptKey::Expanded(k))),
        ctx.expected_bssid,
        ctx.sta_mac,
        ctx.bss_protected,
        ctx.hw_ccmp_decrypted,
    )
}

/// Validates and decrypts an 802.11 Data MPDU without requiring an Ethernet
/// destination buffer for EAPOL (`0x888E`) frames.
pub(crate) fn rx_80211_data_decapsulate<'a>(
    raw_mpdu: &'a [u8],
    scratch_plain: &'a mut [u8],
    ctx: &RxDataContext<'_>,
) -> Result<RxDecapSlice<'a>, FrameError> {
    rx_80211_data_decapsulate_inner(
        raw_mpdu,
        scratch_plain,
        ctx.ptk.map(CcmpDecryptKey::Raw),
        ctx.gtk.map(|(kid, k)| (kid, CcmpDecryptKey::Raw(k))),
        ctx.expected_bssid,
        ctx.sta_mac,
        ctx.bss_protected,
        ctx.hw_ccmp_decrypted,
    )
}

struct ParsedRxDataHeader {
    is_protected: bool,
    hdr_len: usize,
    qos_tid: Option<u8>,
    da: [u8; 6],
    sa: [u8; 6],
    is_group: bool,
}

fn parse_rx_data_header(
    raw_mpdu: &[u8],
    expected_bssid: &[u8; 6],
    sta_mac: &[u8; 6],
) -> Result<ParsedRxDataHeader, FrameError> {
    if raw_mpdu.len() < 24 {
        return Err(FrameError::MalformedHeader);
    }
    let fc = u16::from_le_bytes([raw_mpdu[0], raw_mpdu[1]]);
    // Enforce Protocol Version == 0.
    if (fc & 0x0003) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    let type_val = (fc >> 2) & 0x03;
    let subtype = ((fc >> 4) & 0x0F) as u8;
    // Accept only Data (0x0) and QoS Data (0x8) subtypes (reject Null/CF-Ack).
    if type_val != 2 || (subtype != 0x00 && subtype != 0x08) {
        return Err(FrameError::UnsupportedSubtype);
    }
    // Enforce infrastructure AP-to-STA framing: FromDS == 1, ToDS == 0.
    if (fc & 0x0300) != 0x0200 {
        return Err(FrameError::MalformedHeader);
    }
    // FragAttacks (CVE-2020-26142/26146/26147): reject fragmented MPDUs.
    if (fc & 0x0400) != 0 || (raw_mpdu[22] & 0x0F) != 0 {
        return Err(FrameError::UnsupportedSubtype);
    }

    let is_protected = (fc & 0x4000) != 0;
    let is_qos = subtype == 0x08;
    let has_htc = is_qos && (fc & 0x8000) != 0;
    let hdr_len = 24 + if is_qos { 2 } else { 0 } + if has_htc { 4 } else { 0 };
    if raw_mpdu.len() < hdr_len {
        return Err(FrameError::MalformedHeader);
    }

    let qos_tid = if is_qos {
        // FragAttacks (CVE-2020-24588): reject QoS A-MSDU Present frames.
        if (raw_mpdu[24] & 0x80) != 0 {
            return Err(FrameError::UnsupportedSubtype);
        }
        Some(raw_mpdu[24] & 0x0F)
    } else {
        None
    };

    // Verify Addr2 matches expected BSSID for AP-to-STA (FromDS=1) frames.
    if raw_mpdu[10..16] != *expected_bssid {
        return Err(FrameError::MalformedHeader);
    }

    let mut da = [0u8; 6];
    da.copy_from_slice(&raw_mpdu[4..10]); // Addr1: DA
    let mut sa = [0u8; 6];
    sa.copy_from_slice(&raw_mpdu[16..22]); // Addr3: SA
    let is_group = (da[0] & 0x01) != 0;
    // Enforce unicast DA == sta_mac.
    if !is_group && da != *sta_mac {
        return Err(FrameError::MalformedHeader);
    }

    Ok(ParsedRxDataHeader {
        is_protected,
        hdr_len,
        qos_tid,
        da,
        sa,
        is_group,
    })
}

fn validate_sw_ccmp_meta(
    dec_len: usize,
    pt_len: usize,
    key_id: u8,
    expected_key_id: u8,
    pn: u64,
    llc_prefix: &[u8],
) -> Result<(), FrameError> {
    if dec_len != pt_len {
        return Err(FrameError::BufferTooSmall);
    }
    if key_id != expected_key_id {
        return Err(FrameError::KeyIdMismatch);
    }
    if pn == 0 || pn > MAX_CCMP_PN {
        return Err(FrameError::InvalidPacketNumber);
    }
    if llc_prefix != [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
        return Err(FrameError::InvalidPayload);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rx_80211_data_decapsulate_inner<'a>(
    raw_mpdu: &'a [u8],
    scratch_plain: &'a mut [u8],
    ptk: Option<CcmpDecryptKey<'_>>,
    gtk: Option<(u8, CcmpDecryptKey<'_>)>,
    expected_bssid: &[u8; 6],
    sta_mac: &[u8; 6],
    bss_protected: bool,
    hw_ccmp_decrypted: bool,
) -> Result<RxDecapSlice<'a>, FrameError> {
    let ParsedRxDataHeader {
        is_protected,
        hdr_len,
        qos_tid,
        da,
        sa,
        is_group,
    } = parse_rx_data_header(raw_mpdu, expected_bssid, sta_mac)?;

    let (plain_payload, plain_in_scratch, plain_base_off, ccmp_meta): (
        &[u8],
        bool,
        usize,
        Option<CcmpRxMeta>,
    ) = if is_protected {
        let (key, expected_key_id) = if is_group {
            let (kid, k) = gtk.ok_or(FrameError::MissingKey)?;
            (k, kid)
        } else {
            (ptk.ok_or(FrameError::MissingKey)?, 0u8)
        };

        // Minimum CCMP-128 Data MPDU: MAC header + 8B CCMP IV + 8B LLC/SNAP + 8B MIC.
        let min_ccmp_len = hdr_len
            .checked_add(if hw_ccmp_decrypted { 16 } else { 24 })
            .ok_or(FrameError::MalformedHeader)?;
        if raw_mpdu.len() < min_ccmp_len {
            return Err(FrameError::CryptoError);
        }

        if hw_ccmp_decrypted {
            let iv = &raw_mpdu[hdr_len..hdr_len + 8];
            if iv[2] != 0 || (iv[3] & 0x20) == 0 || (iv[3] & 0x1F) != 0 {
                return Err(FrameError::CryptoError);
            }
            let key_id = (iv[3] >> 6) & 0x03;
            if key_id != expected_key_id {
                return Err(FrameError::KeyIdMismatch);
            }
            let pn = u64::from(iv[0])
                | (u64::from(iv[1]) << 8)
                | (u64::from(iv[4]) << 16)
                | (u64::from(iv[5]) << 24)
                | (u64::from(iv[6]) << 32)
                | (u64::from(iv[7]) << 40);
            if pn == 0 || pn > MAX_CCMP_PN {
                return Err(FrameError::InvalidPacketNumber);
            }

            // On ESP32 silicon (`rx_state == 0`), hardware CCMP decryption
            // verifies and strips the 8-byte trailing MIC while retaining the
            // 8-byte CCMP IV and decrypted LLC/SNAP + payload. Borrow the
            // decrypted payload slice directly without copying into `scratch_plain`.
            let _ = key;
            let body_start = hdr_len + 8;
            (
                &raw_mpdu[body_start..],
                false,
                body_start,
                Some(CcmpRxMeta {
                    pn,
                    key_id,
                    qos_tid,
                }),
            )
        } else {
            let (pt_len, key_id, pn) = match key {
                CcmpDecryptKey::Raw(raw_key) => ccmp_decrypt_mpdu(raw_key, raw_mpdu, scratch_plain),
                CcmpDecryptKey::Expanded(aes_key) => {
                    ccmp_decrypt_mpdu_with_key(aes_key, raw_mpdu, scratch_plain)
                }
            }
            .map_err(|_| FrameError::CryptoError)?;
            if key_id != expected_key_id {
                return Err(FrameError::KeyIdMismatch);
            }
            if pn == 0 || pn > MAX_CCMP_PN {
                return Err(FrameError::InvalidPacketNumber);
            }
            let pt = scratch_plain
                .get(..pt_len)
                .ok_or(FrameError::BufferTooSmall)?;
            (
                pt,
                true,
                0,
                Some(CcmpRxMeta {
                    pn,
                    key_id,
                    qos_tid,
                }),
            )
        }
    } else {
        // FragAttacks (CVE-2020-26140): once PTK is installed, reject ALL
        // unencrypted frames, including EAPOL.
        if ptk.is_some() {
            return Err(FrameError::UnencryptedPayloadRejected);
        }
        let payload = &raw_mpdu[hdr_len..];
        let is_eapol = payload.len() >= 8
            && payload[0..6] == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]
            && payload[6..8] == [0x88, 0x8E];
        // On a protected BSS (or when GTK is active), reject pre-key plaintext
        // non-EAPOL data frames.
        if (bss_protected || gtk.is_some()) && !is_eapol {
            return Err(FrameError::UnencryptedPayloadRejected);
        }
        (payload, false, hdr_len, None)
    };

    if plain_payload.len() < 8 {
        return Err(FrameError::InvalidPayload);
    }

    // Verify LLC/SNAP header: AA AA 03 00 00 00.
    if plain_payload[0..6] != [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
        return Err(FrameError::InvalidPayload);
    }

    let ethertype = [plain_payload[6], plain_payload[7]];
    let body = &plain_payload[8..];

    // EtherType 0x888E demux: EAPOL must be unicast to sta_mac.
    if ethertype == [0x88, 0x8E] {
        if is_group || da != *sta_mac {
            return Err(FrameError::MalformedHeader);
        }
        Ok(RxDecapSlice::Eapol {
            from_scratch: plain_in_scratch,
            start: plain_base_off + 8,
            len: body.len(),
            ccmp: ccmp_meta,
        })
    } else {
        Ok(RxDecapSlice::Ethernet {
            da,
            sa,
            ethertype,
            body,
            ccmp: ccmp_meta,
        })
    }
}

/// Zero-copy software-CCMP RX path that decrypts `[6B LLC | 2B EtherType | body]`
/// directly into `out_eth[6..]`, landing EtherType at `[12..14]` and body at
/// `[14..]` in place so Ethernet-II output avoids a second 1,500-byte copy.
///
/// Returns `None` when `out_eth` cannot fit `6 + pt_len` (for example a tight
/// EAPOL-only output buffer), letting the caller fall back to `scratch_plain`.
fn try_rx_80211_sw_ccmp_inplace(
    raw_mpdu: &[u8],
    out_eth: &mut [u8],
    ctx: &RxDataContext<'_>,
) -> Option<Result<RxDataOutcome, FrameError>> {
    if ctx.hw_ccmp_decrypted || raw_mpdu.len() < 24 {
        return None;
    }
    if (u16::from_le_bytes([raw_mpdu[0], raw_mpdu[1]]) & 0x4000) == 0 {
        return None;
    }
    let hdr = match parse_rx_data_header(raw_mpdu, ctx.expected_bssid, ctx.sta_mac) {
        Ok(h) => h,
        Err(err) => return Some(Err(err)),
    };
    let (raw_key, expected_key_id) = if hdr.is_group {
        let Some((kid, k)) = ctx.gtk else {
            return Some(Err(FrameError::MissingKey));
        };
        (k, kid)
    } else {
        let Some(k) = ctx.ptk else {
            return Some(Err(FrameError::MissingKey));
        };
        (k, 0u8)
    };
    let Some(min_ccmp_len) = hdr.hdr_len.checked_add(24) else {
        return Some(Err(FrameError::MalformedHeader));
    };
    if raw_mpdu.len() < min_ccmp_len {
        return Some(Err(FrameError::CryptoError));
    }
    let pt_len = raw_mpdu.len() - (hdr.hdr_len + 16);
    let total_eth_len = 6usize.checked_add(pt_len)?;
    if out_eth.len() < total_eth_len {
        return None;
    }
    let (dec_len, key_id, pn) =
        match ccmp_decrypt_mpdu(raw_key, raw_mpdu, &mut out_eth[6..total_eth_len]) {
            Ok(v) => v,
            Err(_) => return Some(Err(FrameError::CryptoError)),
        };
    if let Err(err) = validate_sw_ccmp_meta(
        dec_len,
        pt_len,
        key_id,
        expected_key_id,
        pn,
        &out_eth[6..12],
    ) {
        esp32_cam_wpa2::crypto::hash::zeroize_bytes(&mut out_eth[6..total_eth_len]);
        return Some(Err(err));
    }
    let ccmp = Some(CcmpRxMeta {
        pn,
        key_id,
        qos_tid: hdr.qos_tid,
    });
    let body_len = pt_len - 8;
    if out_eth[12] == 0x88 && out_eth[13] == 0x8E {
        if hdr.is_group || hdr.da != *ctx.sta_mac {
            esp32_cam_wpa2::crypto::hash::zeroize_bytes(&mut out_eth[6..total_eth_len]);
            return Some(Err(FrameError::MalformedHeader));
        }
        out_eth.copy_within(14..14 + body_len, 0);
        esp32_cam_wpa2::crypto::hash::zeroize_bytes(&mut out_eth[body_len..total_eth_len]);
        return Some(Ok(RxDataOutcome::Eapol {
            len: body_len,
            ccmp,
        }));
    }
    out_eth[0..6].copy_from_slice(&hdr.da);
    out_eth[6..12].copy_from_slice(&hdr.sa);
    Some(Ok(RxDataOutcome::Ethernet {
        len: total_eth_len,
        ccmp,
    }))
}

/// Decapsulates an 802.11 Data MPDU into an Ethernet-II frame or EAPOL packet,
/// optionally accepting hardware-decrypted CCMP payloads (`ctx.hw_ccmp_decrypted`).
pub fn rx_80211_data_to_eth_ext(
    raw_mpdu: &[u8],
    scratch_plain: &mut [u8],
    out_eth: &mut [u8],
    ctx: &RxDataContext<'_>,
) -> Result<RxDataOutcome, FrameError> {
    if let Some(res) = try_rx_80211_sw_ccmp_inplace(raw_mpdu, out_eth, ctx) {
        return res;
    }
    match rx_80211_data_decapsulate(raw_mpdu, scratch_plain, ctx)? {
        RxDecapSlice::Eapol {
            from_scratch,
            start,
            len,
            ccmp,
        } => {
            let body = if from_scratch {
                &scratch_plain[start..start + len]
            } else {
                &raw_mpdu[start..start + len]
            };
            if out_eth.len() < body.len() {
                return Err(FrameError::BufferTooSmall);
            }
            out_eth[..body.len()].copy_from_slice(body);
            Ok(RxDataOutcome::Eapol {
                len: body.len(),
                ccmp,
            })
        }
        RxDecapSlice::Ethernet {
            da,
            sa,
            ethertype,
            body,
            ccmp,
        } => {
            // Standard Ethernet-II frame: DA (6) + SA (6) + EtherType (2) + Body.
            let total_eth_len = 14usize
                .checked_add(body.len())
                .ok_or(FrameError::BufferTooSmall)?;
            if out_eth.len() < total_eth_len {
                return Err(FrameError::BufferTooSmall);
            }
            out_eth[0..6].copy_from_slice(&da);
            out_eth[6..12].copy_from_slice(&sa);
            out_eth[12..14].copy_from_slice(&ethertype);
            out_eth[14..total_eth_len].copy_from_slice(body);
            Ok(RxDataOutcome::Ethernet {
                len: total_eth_len,
                ccmp,
            })
        }
    }
}

/// Open SoftAP capability flags: ESS (`0x0001`) + Short Slot (`0x0400`),
/// with Privacy disabled.
const AP_OPEN_CAPABILITY: u16 = 0x0401;

/// Supported Rates IE (Tag 1): 1B, 2B, 5.5B, 11B, 6, 9, 12, 18 Mbps.
const AP_SUPPORTED_RATES_IE: [u8; 10] =
    [0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24];

/// Standard IEEE 802.2 LLC/SNAP header prefix for Ethernet-II encapsulation.
const AP_LLC_SNAP_HDR: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

/// Information extracted from a received 802.11 Probe Request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeReqInfo<'a> {
    /// Requested SSID slice, or `None` for a wildcard (empty or absent) SSID.
    pub ssid: Option<&'a [u8]>,
}

/// Information extracted from a received 802.11 Association Request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssocReqInfo<'a> {
    /// Capability Information field from the Association Request fixed body.
    pub capability: u16,
    /// Listen Interval field in Beacon intervals.
    pub listen_interval: u16,
    /// Requested SSID bytes from the SSID Information Element.
    pub ssid: &'a [u8],
    /// Optional RFC 8110 OWE Diffie-Hellman public key bytes (Tag 255, Ext ID 32, Group 19).
    pub owe_dh_pubkey: Option<&'a [u8]>,
    /// Optional RSN Information Element (Tag 48, full TLV bytes).
    pub rsn_ie: Option<&'a [u8]>,
}

/// Writes a 24-byte 802.11 AP Management header with `Addr1 = da`,
/// `Addr2 = bssid`, and `Addr3 = bssid`.
fn write_ap_mgmt_header(out: &mut [u8], fc_lo: u8, da: &[u8; 6], bssid: &[u8; 6], seq: u16) {
    out[0] = fc_lo;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..10].copy_from_slice(da);
    out[10..16].copy_from_slice(bssid);
    out[16..22].copy_from_slice(bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
}

/// Builds a dynamic IEEE 802.11 Traffic Indication Map (TIM) IE (Tag 5).
///
/// Encodes `dtim_count`, `dtim_period`, the DTIM group-traffic bit (`bitmap_ctrl & 0x01`
/// when `dtim_count == 0 && bcast_queued`), and the Partial Virtual Bitmap for
/// sleeping AIDs `1..=15` in `aid_sleeping_bitmap` (bit `aid` -> PVB bit `aid`).
/// Returns the number of bytes written (`6` or `7`), or `0` if `out` is too small.
#[must_use]
pub fn build_dynamic_tim_ie(
    dtim_count: u8,
    dtim_period: u8,
    bcast_queued: bool,
    aid_sleeping_bitmap: u16,
    out: &mut [u8],
) -> usize {
    let lo = (aid_sleeping_bitmap & 0x00FE) as u8;
    let hi = ((aid_sleeping_bitmap >> 8) & 0x00FF) as u8;
    let pvb_len = if hi != 0 { 2 } else { 1 };
    let total_len = 5 + pvb_len;
    if out.len() < total_len {
        return 0;
    }
    out[0] = 0x05;
    out[1] = (3 + pvb_len) as u8;
    out[2] = dtim_count;
    out[3] = dtim_period.max(1);
    out[4] = if dtim_count == 0 && bcast_queued {
        0x01
    } else {
        0x00
    };
    out[5] = lo;
    if pvb_len == 2 {
        out[6] = hi;
    }
    total_len
}

/// Appends an optional raw IE slice to `out` at `pos` if it fits, returning the updated length.
#[inline]
pub fn append_vendor_ie(out: &mut [u8], pos: usize, ie: Option<&[u8]>) -> usize {
    if let Some(bytes) = ie {
        if let Some(end) = pos.checked_add(bytes.len()) {
            if end <= out.len() {
                out[pos..end].copy_from_slice(bytes);
                return end;
            }
        }
    }
    pos
}

/// Scans TLV information elements in `ies`, invoking `f` for each Vendor Specific IE (`0xDD`).
pub fn scan_vendor_ies(ies: &[u8], mut f: impl FnMut(&[u8])) {
    let mut pos = 0usize;
    while pos + 2 <= ies.len() {
        let tag = ies[pos];
        let len = usize::from(ies[pos + 1]);
        let Some(end) = pos.checked_add(2 + len) else {
            break;
        };
        if end > ies.len() {
            break;
        }
        if tag == 0xDD {
            f(&ies[pos..end]);
        }
        pos = end;
    }
}

/// Returns the Best Effort EDCA parameters from the WMM Parameter Element of
/// the AP (`libpp.a::lmacSetAcParam`), or `None` when `ies` has no valid
/// element.
#[must_use]
pub fn parse_wmm_be_edca(ies: &[u8]) -> Option<crate::regs::EdcaParams> {
    const ACI_BE: u8 = 0;
    let mut found = None;
    scan_vendor_ies(ies, |ie| {
        // Tag, length, OUI + type, subtype 1 (Parameter), version 1.
        if found.is_some() || ie.len() < 26 || ie[2..8] != [0x00, 0x50, 0xF2, 0x02, 0x01, 0x01] {
            return;
        }
        for record in ie[10..26].as_chunks::<4>().0 {
            if (record[0] >> 5) & 0x03 != ACI_BE {
                continue;
            }
            let aifsn = record[0] & 0x0F;
            let ecw_min = record[1] & 0x0F;
            let ecw_max = record[1] >> 4;
            // The hardware window field has 10 bits, and a station has AIFSN >= 2.
            if aifsn >= 2 && ecw_min <= ecw_max && ecw_min <= 10 {
                found = Some(crate::regs::EdcaParams {
                    aifsn,
                    cw_min: (1 << ecw_min) - 1,
                    cw_max: (1 << ecw_max.min(10)) - 1,
                    txop_limit_32us: u16::from_le_bytes([record[2], record[3]]),
                });
            }
            return;
        }
    });
    found
}

/// Builds an Open SoftAP 802.11 Beacon management frame (Subtype 8) with a dynamic TIM IE.
#[allow(clippy::too_many_arguments)]
pub fn build_beacon_with_tim(
    bssid: &[u8; 6],
    ssid: &[u8],
    channel: u8,
    interval_tu: u16,
    timestamp_us: u64,
    seq: u16,
    dtim_count: u8,
    dtim_period: u8,
    bcast_queued: bool,
    aid_sleeping_bitmap: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    if ssid.len() > 32 || !(1..=14).contains(&channel) {
        return Err(FrameError::InvalidPayload);
    }
    let tim_len = if (aid_sleeping_bitmap & 0xFF00) != 0 {
        7usize
    } else {
        6usize
    };
    let total_len = 36usize
        .checked_add(2)
        .and_then(|v| v.checked_add(ssid.len()))
        .and_then(|v| v.checked_add(AP_SUPPORTED_RATES_IE.len()))
        .and_then(|v| v.checked_add(3))
        .and_then(|v| v.checked_add(tim_len))
        .and_then(|v| v.checked_add(EXT_SUPPORTED_RATES_IE.len()))
        .ok_or(FrameError::BufferTooSmall)?;
    if out.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    write_ap_mgmt_header(out, 0x80, &[0xFF; 6], bssid, seq);
    out[24..32].copy_from_slice(&timestamp_us.to_le_bytes());
    out[32..34].copy_from_slice(&interval_tu.to_le_bytes());
    out[34..36].copy_from_slice(&AP_OPEN_CAPABILITY.to_le_bytes());

    let mut pos = 36;
    out[pos] = 0x00;
    out[pos + 1] = ssid.len() as u8;
    out[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();

    out[pos..pos + AP_SUPPORTED_RATES_IE.len()].copy_from_slice(&AP_SUPPORTED_RATES_IE);
    pos += AP_SUPPORTED_RATES_IE.len();

    out[pos..pos + 3].copy_from_slice(&[0x03, 0x01, channel]);
    pos += 3;

    let written_tim = build_dynamic_tim_ie(
        dtim_count,
        dtim_period,
        bcast_queued,
        aid_sleeping_bitmap,
        &mut out[pos..],
    );
    if written_tim == 0 {
        return Err(FrameError::BufferTooSmall);
    }
    pos += written_tim;

    out[pos..pos + EXT_SUPPORTED_RATES_IE.len()].copy_from_slice(&EXT_SUPPORTED_RATES_IE);
    pos += EXT_SUPPORTED_RATES_IE.len();

    Ok(pos)
}

/// Builds an Open SoftAP 802.11 Beacon management frame (Subtype 8).
pub fn build_beacon(
    bssid: &[u8; 6],
    ssid: &[u8],
    channel: u8,
    interval_tu: u16,
    timestamp_us: u64,
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    build_beacon_with_tim(
        bssid,
        ssid,
        channel,
        interval_tu,
        timestamp_us,
        seq,
        0,
        1,
        false,
        0,
        out,
    )
}

/// WMM Parameter Element (Tag 221, OUI 00:50:F2:02, Subtype 1 = WMM Parameter).
pub const WMM_PARAM_IE: [u8; 26] = [
    0xDD, 24, // Tag 221, Len 24
    0x00, 0x50, 0xF2, 0x02, // WMM OUI + Type 2
    0x01, 0x01, 0x80, 0x00, // Subtype 1 (Param), Version 1, QoS Info (U-APSD), Reserved
    0x03, 0xA4, 0x00, 0x00, // AC_BE: AIFSN=3, ECWmin=4, ECWmax=10, TXOP=0
    0x27, 0xA4, 0x00, 0x00, // AC_BK: AIFSN=7, ECWmin=4, ECWmax=10, TXOP=0
    0x42, 0x43, 0x5E, 0x00, // AC_VI: AIFSN=2, ECWmin=3, ECWmax=4, TXOP=94 (3008 us)
    0x62, 0x32, 0x2F, 0x00, // AC_VO: AIFSN=2, ECWmin=2, ECWmax=3, TXOP=47 (1504 us)
];

/// Appends HT Capabilities (Tag 45), HT Operation (Tag 61), and WMM Parameter
/// IE (Tag 221) to `out` starting at `pos`.
pub fn append_ht_wmm_ies(
    out: &mut [u8],
    pos: usize,
    channel: u8,
    ht40: bool,
    sec_offset: crate::phy_bridge::HtSecondaryOffset,
) -> Result<usize, FrameError> {
    let needed = HT_CAPABILITIES_IE.len() + 24 + WMM_PARAM_IE.len();
    if out.len() < pos.saturating_add(needed) {
        return Err(FrameError::BufferTooSmall);
    }
    let mut ht_cap = HT_CAPABILITIES_IE;
    if ht40 && sec_offset != crate::phy_bridge::HtSecondaryOffset::None {
        // Set Supported Channel Width (bit 1 = 0x02) and SGI40 (bit 6 = 0x40).
        ht_cap[2] |= 0x42;
    }
    out[pos..pos + ht_cap.len()].copy_from_slice(&ht_cap);
    let mut p = pos + ht_cap.len();

    // HT Operation IE (Tag 61, Len 22).
    out[p..p + 24].fill(0);
    out[p] = 61;
    out[p + 1] = 22;
    out[p + 2] = channel;
    let sec_bits = match sec_offset {
        crate::phy_bridge::HtSecondaryOffset::None => 0x00,
        crate::phy_bridge::HtSecondaryOffset::Above => 0x01 | if ht40 { 0x04 } else { 0x00 },
        crate::phy_bridge::HtSecondaryOffset::Below => 0x03 | if ht40 { 0x04 } else { 0x00 },
    };
    out[p + 3] = sec_bits;
    p += 24;

    out[p..p + WMM_PARAM_IE.len()].copy_from_slice(&WMM_PARAM_IE);
    p += WMM_PARAM_IE.len();
    Ok(p)
}

/// Builds a SoftAP 802.11 Beacon frame with HT Capabilities (Tag 45),
/// HT Operation (Tag 61), and WMM Parameter IE.
#[allow(clippy::too_many_arguments)]
pub fn build_beacon_ht_wmm(
    bssid: &[u8; 6],
    ssid: &[u8],
    channel: u8,
    interval_tu: u16,
    timestamp_us: u64,
    seq: u16,
    ht40: bool,
    sec_offset: crate::phy_bridge::HtSecondaryOffset,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let base_len = build_beacon(bssid, ssid, channel, interval_tu, timestamp_us, seq, out)?;
    append_ht_wmm_ies(out, base_len, channel, ht40, sec_offset)
}

/// Builds a SoftAP 802.11 Probe Response frame with HT Capabilities (Tag 45),
/// HT Operation (Tag 61), and WMM Parameter IE.
#[allow(clippy::too_many_arguments)]
pub fn build_probe_resp_ht_wmm(
    da: &[u8; 6],
    bssid: &[u8; 6],
    ssid: &[u8],
    channel: u8,
    interval_tu: u16,
    timestamp_us: u64,
    seq: u16,
    ht40: bool,
    sec_offset: crate::phy_bridge::HtSecondaryOffset,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let base_len = build_probe_resp(
        da,
        bssid,
        ssid,
        channel,
        interval_tu,
        timestamp_us,
        seq,
        out,
    )?;
    append_ht_wmm_ies(out, base_len, channel, ht40, sec_offset)
}

/// Builds an Open SoftAP 802.11 Probe Response management frame (Subtype 5).
#[allow(clippy::too_many_arguments)]
pub fn build_probe_resp(
    da: &[u8; 6],
    bssid: &[u8; 6],
    ssid: &[u8],
    channel: u8,
    interval_tu: u16,
    timestamp_us: u64,
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    if ssid.len() > 32 || !(1..=14).contains(&channel) {
        return Err(FrameError::InvalidPayload);
    }
    let total_len = 36usize
        .checked_add(2)
        .and_then(|v| v.checked_add(ssid.len()))
        .and_then(|v| v.checked_add(AP_SUPPORTED_RATES_IE.len()))
        .and_then(|v| v.checked_add(3))
        .and_then(|v| v.checked_add(EXT_SUPPORTED_RATES_IE.len()))
        .ok_or(FrameError::BufferTooSmall)?;
    if out.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    write_ap_mgmt_header(out, 0x50, da, bssid, seq);
    out[24..32].copy_from_slice(&timestamp_us.to_le_bytes());
    out[32..34].copy_from_slice(&interval_tu.to_le_bytes());
    out[34..36].copy_from_slice(&AP_OPEN_CAPABILITY.to_le_bytes());

    let mut pos = 36;
    out[pos] = 0x00;
    out[pos + 1] = ssid.len() as u8;
    out[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();

    out[pos..pos + AP_SUPPORTED_RATES_IE.len()].copy_from_slice(&AP_SUPPORTED_RATES_IE);
    pos += AP_SUPPORTED_RATES_IE.len();

    out[pos..pos + 3].copy_from_slice(&[0x03, 0x01, channel]);
    pos += 3;

    out[pos..pos + EXT_SUPPORTED_RATES_IE.len()].copy_from_slice(&EXT_SUPPORTED_RATES_IE);
    pos += EXT_SUPPORTED_RATES_IE.len();

    Ok(pos)
}

/// Parses an 802.11 Probe Request payload with strict TLV validation.
pub fn parse_probe_req(payload: &[u8]) -> Result<ProbeReqInfo<'_>, FrameError> {
    let mut ssid: Option<&[u8]> = None;
    let mut saw_ssid = false;
    let mut pos = 0usize;
    while pos < payload.len() {
        if pos + 2 > payload.len() {
            return Err(FrameError::InvalidPayload);
        }
        let tag = payload[pos];
        let len = usize::from(payload[pos + 1]);
        let end = pos
            .checked_add(2)
            .and_then(|v| v.checked_add(len))
            .ok_or(FrameError::InvalidPayload)?;
        if end > payload.len() {
            return Err(FrameError::InvalidPayload);
        }
        if tag == 0 && !saw_ssid {
            saw_ssid = true;
            let elem = &payload[pos + 2..end];
            if elem.len() > 32 {
                return Err(FrameError::InvalidPayload);
            }
            if !elem.is_empty() {
                ssid = Some(elem);
            }
        }
        pos = end;
    }
    Ok(ProbeReqInfo { ssid })
}

/// Parses an 802.11 Authentication Request body (`(auth_alg, auth_seq)`).
pub fn parse_open_auth_req(payload: &[u8]) -> Result<(u16, u16), FrameError> {
    if payload.len() < 6 {
        return Err(FrameError::InvalidPayload);
    }
    let auth_alg = u16::from_le_bytes([payload[0], payload[1]]);
    let auth_seq = u16::from_le_bytes([payload[2], payload[3]]);
    Ok((auth_alg, auth_seq))
}

/// Builds an Open System 802.11 Authentication Response frame (Subtype 11).
pub fn build_open_auth_resp(
    da: &[u8; 6],
    bssid: &[u8; 6],
    auth_seq: u16,
    status_code: u16,
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 6;
    if out.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    write_ap_mgmt_header(out, 0xB0, da, bssid, seq);
    out[24..26].copy_from_slice(&0u16.to_le_bytes());
    out[26..28].copy_from_slice(&auth_seq.to_le_bytes());
    out[28..30].copy_from_slice(&status_code.to_le_bytes());
    Ok(TOTAL_LEN)
}

fn parse_assoc_req_with_ie_offset(
    payload: &[u8],
    ie_offset: usize,
) -> Result<AssocReqInfo<'_>, FrameError> {
    if payload.len() < ie_offset {
        return Err(FrameError::InvalidPayload);
    }
    let capability = u16::from_le_bytes([payload[0], payload[1]]);
    let listen_interval = u16::from_le_bytes([payload[2], payload[3]]);

    let mut ssid: Option<&[u8]> = None;
    let mut owe_dh_pubkey: Option<&[u8]> = None;
    let mut rsn_ie: Option<&[u8]> = None;
    let mut pos = ie_offset;
    while pos < payload.len() {
        if pos + 2 > payload.len() {
            return Err(FrameError::InvalidPayload);
        }
        let tag = payload[pos];
        let len = usize::from(payload[pos + 1]);
        let end = pos
            .checked_add(2)
            .and_then(|v| v.checked_add(len))
            .ok_or(FrameError::InvalidPayload)?;
        if end > payload.len() {
            return Err(FrameError::InvalidPayload);
        }
        if tag == 0 && ssid.is_none() {
            let elem = &payload[pos + 2..end];
            if elem.len() > 32 {
                return Err(FrameError::InvalidPayload);
            }
            ssid = Some(elem);
        } else if tag == 48 && rsn_ie.is_none() {
            rsn_ie = Some(&payload[pos..end]);
        } else if tag == 255 && owe_dh_pubkey.is_none() {
            if let Ok((group, pubkey)) = parse_owe_dh_ie(&payload[pos..end]) {
                if group == SAE_GROUP_P256 {
                    owe_dh_pubkey = Some(pubkey);
                }
            }
        }
        pos = end;
    }

    let ssid = ssid.ok_or(FrameError::InvalidPayload)?;
    Ok(AssocReqInfo {
        capability,
        listen_interval,
        ssid,
        owe_dh_pubkey,
        rsn_ie,
    })
}

/// Parses an 802.11 Association Request payload with strict fixed-body and
/// TLV validation.
pub fn parse_assoc_req(payload: &[u8]) -> Result<AssocReqInfo<'_>, FrameError> {
    parse_assoc_req_with_ie_offset(payload, 4)
}

/// Parses an 802.11 Reassociation Request payload (10-byte fixed header
/// followed by IEs including SSID, RSN IE, and optional RFC 8110 OWE DH IE).
pub fn parse_reassoc_req(payload: &[u8]) -> Result<AssocReqInfo<'_>, FrameError> {
    parse_assoc_req_with_ie_offset(payload, 10)
}

/// Parses any 802.11 Authentication frame returning `(auth_alg, auth_seq, status_code, trailing_body)`.
pub fn parse_auth_frame(mpdu: &[u8]) -> Result<(u16, u16, u16, &[u8]), FrameError> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 6)?;
    if subtype != 0x0B {
        return Err(FrameError::UnsupportedSubtype);
    }
    let auth_alg = u16::from_le_bytes([mpdu[body_off], mpdu[body_off + 1]]);
    let auth_seq = u16::from_le_bytes([mpdu[body_off + 2], mpdu[body_off + 3]]);
    let status_code = u16::from_le_bytes([mpdu[body_off + 4], mpdu[body_off + 5]]);
    Ok((auth_alg, auth_seq, status_code, &mpdu[body_off + 6..]))
}

/// Builds an 802.11 SAE Commit Authentication frame (`auth_alg = 3`, `auth_seq = 1`).
#[allow(clippy::too_many_arguments)]
pub fn build_sae_commit_frame(
    buf: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    seq: u16,
    status_code: u16,
    token: Option<&[u8]>,
    commit: &SaeCommit,
) -> Result<usize, FrameError> {
    let tok_len = token.map_or(0, <[u8]>::len);
    let total = 24 + 8 + tok_len + 96;
    if buf.len() < total {
        return Err(FrameError::BufferTooSmall);
    }
    buf[0] = 0xB0;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&da);
    buf[10..16].copy_from_slice(&sa);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    buf[24..26].copy_from_slice(&3u16.to_le_bytes());
    buf[26..28].copy_from_slice(&1u16.to_le_bytes());
    buf[28..30].copy_from_slice(&status_code.to_le_bytes());
    buf[30..32].copy_from_slice(&SAE_GROUP_P256.to_le_bytes());
    let mut off = 32;
    if let Some(tok) = token {
        buf[off..off + tok.len()].copy_from_slice(tok);
        off += tok.len();
    }
    buf[off..off + 32].copy_from_slice(&commit.scalar);
    buf[off + 32..off + 64].copy_from_slice(&commit.element_x);
    buf[off + 64..off + 96].copy_from_slice(&commit.element_y);
    Ok(total)
}

/// Builds an 802.11 SAE Anti-Clogging Token Required response (`auth_alg = 3`, `status = 76`).
pub fn build_sae_anticlog_resp(
    buf: &mut [u8],
    da: [u8; 6],
    bssid: [u8; 6],
    seq: u16,
    token: &[u8],
) -> Result<usize, FrameError> {
    let total = 24 + 8 + token.len();
    if buf.len() < total {
        return Err(FrameError::BufferTooSmall);
    }
    write_ap_mgmt_header(buf, 0xB0, &da, &bssid, seq);
    buf[24..26].copy_from_slice(&3u16.to_le_bytes());
    buf[26..28].copy_from_slice(&1u16.to_le_bytes());
    buf[28..30].copy_from_slice(&SAE_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED.to_le_bytes());
    buf[30..32].copy_from_slice(&SAE_GROUP_P256.to_le_bytes());
    buf[32..32 + token.len()].copy_from_slice(token);
    Ok(total)
}

/// Builds an 802.11 SAE Confirm Authentication frame (`auth_alg = 3`, `auth_seq = 2`).
pub fn build_sae_confirm_frame(
    buf: &mut [u8],
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    seq: u16,
    confirm: &SaeConfirm,
) -> Result<usize, FrameError> {
    const TOTAL: usize = 24 + 6 + 2 + 32;
    if buf.len() < TOTAL {
        return Err(FrameError::BufferTooSmall);
    }
    buf[0] = 0xB0;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4..10].copy_from_slice(&da);
    buf[10..16].copy_from_slice(&sa);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    buf[24..26].copy_from_slice(&3u16.to_le_bytes());
    buf[26..28].copy_from_slice(&2u16.to_le_bytes());
    buf[28..30].copy_from_slice(&0u16.to_le_bytes());
    buf[30..32].copy_from_slice(&confirm.send_confirm.to_le_bytes());
    buf[32..64].copy_from_slice(&confirm.confirm);
    Ok(TOTAL)
}

/// Parses an RFC 8110 OWE Diffie-Hellman Parameter Element from an Association Response MPDU.
pub fn parse_assoc_resp_owe_dh(mpdu: &[u8]) -> Option<&[u8]> {
    let (subtype, body_off) = validate_mgmt_header(mpdu, 6).ok()?;
    if subtype != 0x01 && subtype != 0x03 {
        return None;
    }
    let mut pos = body_off + 6;
    while pos + 2 <= mpdu.len() {
        let tag = mpdu[pos];
        let len = usize::from(mpdu[pos + 1]);
        let end = pos.checked_add(2)?.checked_add(len)?;
        if end > mpdu.len() {
            return None;
        }
        if tag == 255 {
            if let Ok((group, pubkey)) = parse_owe_dh_ie(&mpdu[pos..end]) {
                if group == SAE_GROUP_P256 {
                    return Some(pubkey);
                }
            }
        }
        pos = end;
    }
    None
}

const ASSOC_RESP_BASE_LEN: usize =
    24 + 6 + AP_SUPPORTED_RATES_IE.len() + EXT_SUPPORTED_RATES_IE.len();

/// Builds an Association Response frame with an optional trailing IE (e.g. RFC 8110 OWE DH IE).
pub fn build_assoc_resp_with_ie(
    da: &[u8; 6],
    bssid: &[u8; 6],
    aid: u16,
    status_code: u16,
    seq: u16,
    trailing_ie: &[u8],
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let total = ASSOC_RESP_BASE_LEN
        .checked_add(trailing_ie.len())
        .ok_or(FrameError::BufferTooSmall)?;
    if out.len() < total {
        return Err(FrameError::BufferTooSmall);
    }
    let base_len = build_assoc_resp(da, bssid, aid, status_code, seq, out)?;
    out[base_len..total].copy_from_slice(trailing_ie);
    Ok(total)
}

/// Builds a Reassociation Response frame with an optional trailing IE (e.g. RFC 8110 OWE DH IE).
pub fn build_reassoc_resp_with_ie(
    da: &[u8; 6],
    bssid: &[u8; 6],
    aid: u16,
    status_code: u16,
    seq: u16,
    trailing_ie: &[u8],
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let total = ASSOC_RESP_BASE_LEN
        .checked_add(trailing_ie.len())
        .ok_or(FrameError::BufferTooSmall)?;
    if out.len() < total {
        return Err(FrameError::BufferTooSmall);
    }
    let base_len = build_reassoc_resp(da, bssid, aid, status_code, seq, out)?;
    out[base_len..total].copy_from_slice(trailing_ie);
    Ok(total)
}

/// Builds an Open SoftAP 802.11 Association (`fc_lo = 0x10`) or
/// Reassociation (`fc_lo = 0x30`) Response frame.
fn build_assoc_or_reassoc_resp(
    fc_lo: u8,
    da: &[u8; 6],
    bssid: &[u8; 6],
    aid: u16,
    status_code: u16,
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    if status_code == 0 && !(1..=2007).contains(&aid) {
        return Err(FrameError::InvalidPayload);
    }
    if out.len() < ASSOC_RESP_BASE_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    write_ap_mgmt_header(out, fc_lo, da, bssid, seq);
    out[24..26].copy_from_slice(&AP_OPEN_CAPABILITY.to_le_bytes());
    out[26..28].copy_from_slice(&status_code.to_le_bytes());
    out[28..30].copy_from_slice(&((aid & 0x3FFF) | 0xC000).to_le_bytes());

    let mut pos = 30;
    out[pos..pos + AP_SUPPORTED_RATES_IE.len()].copy_from_slice(&AP_SUPPORTED_RATES_IE);
    pos += AP_SUPPORTED_RATES_IE.len();
    out[pos..pos + EXT_SUPPORTED_RATES_IE.len()].copy_from_slice(&EXT_SUPPORTED_RATES_IE);
    pos += EXT_SUPPORTED_RATES_IE.len();

    Ok(pos)
}

/// Builds an Open SoftAP 802.11 Association Response frame (Subtype 1).
///
/// # Errors
/// Returns [`FrameError::InvalidPayload`] if `status_code == 0` and `aid` is
/// outside `1..=2007`, or [`FrameError::BufferTooSmall`] if `out` is too short.
pub fn build_assoc_resp(
    da: &[u8; 6],
    bssid: &[u8; 6],
    aid: u16,
    status_code: u16,
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    build_assoc_or_reassoc_resp(0x10, da, bssid, aid, status_code, seq, out)
}

/// Builds an Open SoftAP 802.11 Reassociation Response frame (Subtype 3,
/// IEEE 802.11 §9.3.3.8).
///
/// # Errors
/// Returns [`FrameError::InvalidPayload`] if `status_code == 0` and `aid` is
/// outside `1..=2007`, or [`FrameError::BufferTooSmall`] if `out` is too short.
pub fn build_reassoc_resp(
    da: &[u8; 6],
    bssid: &[u8; 6],
    aid: u16,
    status_code: u16,
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    build_assoc_or_reassoc_resp(0x30, da, bssid, aid, status_code, seq, out)
}

/// Builds an Open SoftAP 802.11 Deauthentication frame (Subtype 12).
pub fn build_ap_deauth(
    da: &[u8; 6],
    bssid: &[u8; 6],
    reason_code: u16,
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    const TOTAL_LEN: usize = 24 + 2;
    if out.len() < TOTAL_LEN {
        return Err(FrameError::BufferTooSmall);
    }

    write_ap_mgmt_header(out, 0xC0, da, bssid, seq);
    out[24..26].copy_from_slice(&reason_code.to_le_bytes());
    Ok(TOTAL_LEN)
}

/// Encapsulates an Ethernet-II frame into an unencrypted AP 802.11 QoS Data MPDU
/// (`ToDS = 0`, `FromDS = 1`) with explicit WMM TID (`0..=7`).
pub fn ap_eth_to_80211_qos_data(
    eth_frame: &[u8],
    bssid: &[u8; 6],
    seq: u16,
    tid: u8,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    if eth_frame.len() < 14 {
        return Err(FrameError::InvalidPayload);
    }
    let da = &eth_frame[0..6];
    let sa = &eth_frame[6..12];
    let ethertype = &eth_frame[12..14];
    let eth_payload = &eth_frame[14..];

    let total_len = 34usize
        .checked_add(eth_payload.len())
        .ok_or(FrameError::BufferTooSmall)?;
    if out.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=Data(2), Subtype=8 (QoS Data), ToDS=0, FromDS=1, Protected=0.
    out[0] = 0x88;
    out[1] = 0x02;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..10].copy_from_slice(da);
    out[10..16].copy_from_slice(bssid);
    out[16..22].copy_from_slice(sa);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    out[24] = tid & 0x07;
    out[25] = 0x00;

    out[26..32].copy_from_slice(&AP_LLC_SNAP_HDR);
    out[32..34].copy_from_slice(ethertype);
    out[34..total_len].copy_from_slice(eth_payload);
    Ok(total_len)
}

/// Encapsulates an Ethernet-II frame into an unencrypted AP 802.11 Data MPDU
/// (`ToDS = 0`, `FromDS = 1`).
pub fn ap_eth_to_80211_data(
    eth_frame: &[u8],
    bssid: &[u8; 6],
    seq: u16,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    if eth_frame.len() < 14 {
        return Err(FrameError::InvalidPayload);
    }
    let da = &eth_frame[0..6];
    let sa = &eth_frame[6..12];
    let ethertype = &eth_frame[12..14];
    let eth_payload = &eth_frame[14..];

    let total_len = 32usize
        .checked_add(eth_payload.len())
        .ok_or(FrameError::BufferTooSmall)?;
    if out.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    // Frame Control: Type=Data(2), Subtype=0, ToDS=0, FromDS=1, Protected=0.
    out[0] = 0x08;
    out[1] = 0x02;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..10].copy_from_slice(da);
    out[10..16].copy_from_slice(bssid);
    out[16..22].copy_from_slice(sa);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    out[24..30].copy_from_slice(&AP_LLC_SNAP_HDR);
    out[30..32].copy_from_slice(ethertype);
    out[32..total_len].copy_from_slice(eth_payload);
    Ok(total_len)
}

/// Decapsulates an unencrypted STA-to-AP 802.11 Data or QoS-Data MPDU
/// (`ToDS = 1`, `FromDS = 0`) into an Ethernet-II frame.
///
/// Enforces Protocol Version 0, `Addr1 == bssid`, `Addr2 == expected_sta_mac`,
/// and rejects Protected, Fragmented (`MF` / `FragNum != 0`), and QoS A-MSDU
/// frames.
pub fn ap_rx_80211_data_to_eth(
    raw_mpdu: &[u8],
    bssid: &[u8; 6],
    expected_sta_mac: &[u8; 6],
    eth_out: &mut [u8],
) -> Result<usize, FrameError> {
    if raw_mpdu.len() < 24 {
        return Err(FrameError::MalformedHeader);
    }
    let fc = u16::from_le_bytes([raw_mpdu[0], raw_mpdu[1]]);
    if (fc & 0x0003) != 0 {
        return Err(FrameError::MalformedHeader);
    }
    let type_val = (fc >> 2) & 0x03;
    let subtype = ((fc >> 4) & 0x0F) as u8;
    if type_val != 2 || (subtype != 0x00 && subtype != 0x08) {
        return Err(FrameError::UnsupportedSubtype);
    }
    // Enforce STA-to-AP infrastructure framing: ToDS == 1, FromDS == 0.
    if (fc & 0x0300) != 0x0100 {
        return Err(FrameError::MalformedHeader);
    }
    // Open SoftAP rejects Protected frames and FragAttacks fragments.
    if (fc & 0x4000) != 0 || (fc & 0x0400) != 0 || (raw_mpdu[22] & 0x0F) != 0 {
        return Err(FrameError::UnsupportedSubtype);
    }

    let is_qos = subtype == 0x08;
    let has_htc = is_qos && (fc & 0x8000) != 0;
    let hdr_len = 24 + if is_qos { 2 } else { 0 } + if has_htc { 4 } else { 0 };
    if raw_mpdu.len() < hdr_len {
        return Err(FrameError::MalformedHeader);
    }
    // FragAttacks (CVE-2020-24588): reject QoS A-MSDU Present frames.
    if is_qos && (raw_mpdu[24] & 0x80) != 0 {
        return Err(FrameError::UnsupportedSubtype);
    }

    if raw_mpdu[4..10] != *bssid || raw_mpdu[10..16] != *expected_sta_mac {
        return Err(FrameError::MalformedHeader);
    }

    let payload = &raw_mpdu[hdr_len..];
    if payload.len() < 8 || payload[0..6] != AP_LLC_SNAP_HDR {
        return Err(FrameError::InvalidPayload);
    }

    let ethertype = &payload[6..8];
    let body = &payload[8..];
    let total_eth_len = 14usize
        .checked_add(body.len())
        .ok_or(FrameError::BufferTooSmall)?;
    if eth_out.len() < total_eth_len {
        return Err(FrameError::BufferTooSmall);
    }

    eth_out[0..6].copy_from_slice(&raw_mpdu[16..22]);
    eth_out[6..12].copy_from_slice(&raw_mpdu[10..16]);
    eth_out[12..14].copy_from_slice(ethertype);
    eth_out[14..total_eth_len].copy_from_slice(body);
    Ok(total_eth_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu;

    #[test]
    fn test_build_and_parse_probe_req() {
        let mut buf = [0u8; 128];
        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let len =
            build_probe_req(&mut buf, sta_mac, Some(b"TestSsid"), 1).expect("valid probe req");
        assert!(len > 24);

        let parsed = parse_80211_header(&buf[..len]).expect("valid 802.11 header");
        assert_eq!(parsed.frame_type, FrameType::Mgmt);
        assert_eq!(parsed.subtype, 0x04);
        assert_eq!(parsed.addr2, sta_mac);

        // header + SSID IE + Supported Rates IE + Extended Supported Rates IE
        assert_eq!(len, 24 + (2 + 8) + 10 + 6);
        // Supported Rates (Tag 1) then Extended Supported Rates (Tag 50):
        // 24, 36, 48, 54 Mbps.
        assert_eq!(&buf[34..36], &[0x01, 0x08]);
        assert_eq!(&buf[44..50], &EXT_SUPPORTED_RATES_IE);
        assert_eq!(EXT_SUPPORTED_RATES_IE, [0x32, 0x04, 0x30, 0x48, 0x60, 0x6C]);
    }

    #[test]
    fn test_build_open_auth_req() {
        let mut buf = [0u8; 64];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let len = build_open_auth_req(&mut buf, bssid, sta, 2).expect("valid auth req");
        assert_eq!(len, 30);

        let (seq_num, status) = parse_auth_resp(&buf[..len]).expect("valid auth resp");
        assert_eq!(seq_num, 1);
        assert_eq!(status, 0);
    }

    #[test]
    fn test_build_assoc_req() {
        let mut buf = [0u8; 128];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let len =
            build_assoc_req(&mut buf, bssid, sta, b"MySsid", &[], 3, 10).expect("valid assoc req");
        assert!(len > 30);
        // header + caps/listen + SSID IE + Supported Rates + Ext Supported Rates + WMM Info IE
        assert_eq!(len, 24 + 4 + (2 + 6) + 10 + 6 + WMM_INFO_IE.len());
        assert_eq!(
            &buf[len - WMM_INFO_IE.len() - 6..len - WMM_INFO_IE.len()],
            &EXT_SUPPORTED_RATES_IE
        );
        assert_eq!(&buf[len - WMM_INFO_IE.len()..len], &WMM_INFO_IE);
    }

    #[test]
    fn test_parse_wmm_be_edca_reads_the_be_record_and_rejects_bad_elements() {
        let be = crate::regs::EdcaParams::for_slot(crate::regs::HwTxSlot::AcBe);
        // The element follows an unrelated IE and an unrelated vendor IE.
        let mut ies = [0u8; 3 + 6 + 26];
        ies[..9].copy_from_slice(&[0x01, 1, 0x82, 0xDD, 4, 0x00, 0x50, 0xF2, 0x01]);
        ies[9..].copy_from_slice(&WMM_PARAM_IE);
        assert_eq!(parse_wmm_be_edca(&ies), Some(be));

        // The AP can order the records freely and can tune them.
        let mut tuned = WMM_PARAM_IE;
        tuned[10..14].copy_from_slice(&[0x27, 0xA4, 0, 0]);
        tuned[14..18].copy_from_slice(&[0x02, 0x63, 0x20, 0x00]);
        assert_eq!(
            parse_wmm_be_edca(&tuned),
            Some(crate::regs::EdcaParams {
                aifsn: 2,
                cw_min: 7,
                cw_max: 63,
                txop_limit_32us: 32,
            })
        );

        for (idx, bad) in [(6usize, 0u8), (7, 2), (10, 0x01), (11, 0x45), (11, 0xFB)] {
            let mut ie = WMM_PARAM_IE;
            ie[idx] = bad;
            assert_eq!(parse_wmm_be_edca(&ie), None, "byte {idx} = {bad:#x}");
        }
        assert_eq!(parse_wmm_be_edca(&WMM_PARAM_IE[..25]), None);
        assert_eq!(parse_wmm_be_edca(&[]), None);
    }

    #[test]
    fn test_build_assoc_req_orders_ext_rates_before_rsn_ie() {
        let mut buf = [0u8; 128];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let rsn = [0x30, 0x02, 0x01, 0x00];
        let len =
            build_assoc_req(&mut buf, bssid, sta, b"MySsid", &rsn, 3, 10).expect("valid assoc req");

        // IEs start at 28: SSID (8), Supported Rates (10), Extended
        // Supported Rates (6), RSN, then WMM Info IE (9).
        assert_eq!(len, 28 + 8 + 10 + 6 + rsn.len() + WMM_INFO_IE.len());
        assert_eq!(&buf[36..38], &[0x01, 0x08]);
        assert_eq!(&buf[46..52], &EXT_SUPPORTED_RATES_IE);
        assert_eq!(&buf[52..52 + rsn.len()], &rsn);
        assert_eq!(&buf[52 + rsn.len()..len], &WMM_INFO_IE);
    }

    #[test]
    fn test_builders_reject_buffer_one_byte_short_of_ext_rates() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut buf = [0u8; 24 + 4 + 8 + 10 + 6 + WMM_INFO_IE.len() - 1];
        assert_eq!(
            build_assoc_req(&mut buf, bssid, sta, b"MySsid", &[], 3, 10),
            Err(FrameError::BufferTooSmall)
        );
        let mut probe = [0u8; 24 + 10 + 10 + 6 - 1];
        assert_eq!(
            build_probe_req(&mut probe, sta, Some(b"TestSsid"), 1),
            Err(FrameError::BufferTooSmall)
        );
    }

    #[test]
    fn test_build_addba_decline() {
        let mut buf = [0u8; 64];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let len = build_addba_decline(&mut buf, bssid, sta, 0x07, 0x1000, 5)
            .expect("valid addba decline");
        assert_eq!(len, 33);
        assert_eq!(buf[27..29], 37u16.to_le_bytes()); // Status Code 37
    }

    #[test]
    fn test_build_addba_resp() {
        let mut buf = [0u8; 64];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        // TID = 3 -> bits [5:2] = 0x000C; buf_size = 8 -> (8 << 6) = 0x0200; Immediate BA = 0x0002
        let len = build_addba_resp(&mut buf, bssid, sta, 0x09, 0x000C, 0, 8, 12)
            .expect("valid addba resp");
        assert_eq!(len, 33);
        assert_eq!(buf[24], 3);
        assert_eq!(buf[25], 1);
        assert_eq!(buf[26], 0x09);
        assert_eq!(buf[27..29], 0u16.to_le_bytes());
        assert_eq!(buf[29..31], 0x020Eu16.to_le_bytes());
        let (tok, status, param, timeout) =
            parse_addba_resp(&buf[..len]).expect("parse addba resp");
        assert_eq!(tok, 0x09);
        assert_eq!(status, 0);
        assert_eq!(param, 0x020E);
        assert_eq!(timeout, 0);
    }

    #[test]
    fn test_build_addba_req_and_parse_compressed_block_ack() {
        let mut buf = [0u8; 64];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let len = build_addba_req(&mut buf, bssid, sta, bssid, 0x11, 0, 8, 20, 7)
            .expect("valid addba req");
        assert_eq!(len, 33);
        let (tok, param, timeout, ssn) = parse_addba_req(&buf[..len]).expect("parse addba req");
        assert_eq!(tok, 0x11);
        assert_eq!((param >> 2) & 0x0F, 0);
        assert_eq!((param >> 6) & 0x03FF, 8);
        assert_eq!(timeout, 0);
        assert_eq!(ssn, 20);

        let mut ba = [0u8; 28];
        ba[0] = 0x94; // Control (1) | Subtype 9 (BlockAck) -> 0x94
        ba[16..18].copy_from_slice(&0x0004u16.to_le_bytes()); // TID 0, Compressed Bitmap
        ba[18..20].copy_from_slice(&(20u16 << 4).to_le_bytes());
        ba[20..28].copy_from_slice(&0b1011u64.to_le_bytes());
        let (tid, start_seq, bitmap) = parse_compressed_block_ack(&ba).expect("parse ba");
        assert_eq!(tid, 0);
        assert_eq!(start_seq, 20);
        assert_eq!(bitmap, 0b1011);
    }

    #[test]
    fn test_build_assoc_req_ht_and_parse_beacon_ht() {
        let mut buf = [0u8; 160];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let len = build_assoc_req_ht(&mut buf, bssid, sta, b"HtNet", &[], 2, 10, true)
            .expect("valid assoc req ht");
        let ht_ie = &buf[len - HT_CAPABILITIES_IE.len()..len];
        assert_eq!(ht_ie[0], 45);
        assert_eq!(ht_ie[1], 26);
        assert_eq!(ht_ie[5], 0xFF); // MCS 0..=7

        // Build a minimal Beacon with SSID and Tag 45 (HT Capabilities).
        let mut bcn = [0u8; 128];
        bcn[0] = 0x80; // Beacon
        bcn[16..22].copy_from_slice(&bssid);
        let mut p = 24 + 12;
        bcn[p] = 0;
        bcn[p + 1] = 5;
        bcn[p + 2..p + 7].copy_from_slice(b"HtNet");
        p += 7;
        bcn[p..p + HT_CAPABILITIES_IE.len()].copy_from_slice(&HT_CAPABILITIES_IE);
        p += HT_CAPABILITIES_IE.len();

        let info = parse_beacon_or_probe_resp(&bcn[..p], -42).expect("valid ht beacon");
        assert!(info.ht_capable);
        assert!(info.ht_sgi_20);
        assert_eq!(info.ht_mcs_mask, 0xFF);
        assert_eq!(info.ht_cap_info, 0x002C);
        assert_eq!(info.ht_ampdu_params, 0x17);
    }

    #[test]
    fn test_build_null_data() {
        let mut buf = [0u8; 32];
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let len = build_null_data_keepalive(&mut buf, bssid, sta, 10, true)
            .expect("valid null data keepalive");
        assert_eq!(len, 24);
        assert_eq!(buf[0], 0x48);
        assert_eq!(buf[1] & 0x10, 0x10); // Power Management bit set
    }

    #[test]
    fn test_ccmp_roundtrip_and_eapol_demux() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let tk = [0x55u8; 16];

        // 1. Construct Ethernet-II frame and encrypt ToDS=1 via eth_to_80211_data
        let mut eth_tx = [0u8; 64];
        eth_tx[0..6].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]); // DA
        eth_tx[6..12].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]); // SA
        eth_tx[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4
        eth_tx[14..24].copy_from_slice(b"Hello IP!!");

        let mut to_ds_mpdu = [0u8; 256];
        let to_ds_len = eth_to_80211_data(
            &mut to_ds_mpdu,
            &eth_tx[..24],
            bssid,
            1,
            Some((&tk, 0, 100)),
        )
        .expect("eth_to_80211_data failed");
        assert_eq!(to_ds_mpdu[0], 0x88);
        assert_eq!(to_ds_mpdu[1], 0x41);
        assert_eq!(&to_ds_mpdu[24..26], &[0x00, 0x00]);

        // Verify eth_to_80211_data (ToDS=1) with ccmp_decrypt_mpdu
        let mut to_ds_plain = [0u8; 256];
        let (pt_len, key_id, pn) =
            ccmp_decrypt_mpdu(&tk, &to_ds_mpdu[..to_ds_len], &mut to_ds_plain)
                .expect("ccmp_decrypt_mpdu failed on ToDS frame");
        assert_eq!(key_id, 0);
        assert_eq!(pn, 100);
        assert_eq!(pt_len, 18);
        assert_eq!(&to_ds_plain[0..6], &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(&to_ds_plain[6..8], &[0x08, 0x00]);
        assert_eq!(&to_ds_plain[8..pt_len], b"Hello IP!!");

        // 2. Encrypt a genuine FromDS=1 MPDU and verify rx_80211_data_to_eth
        let mut from_ds_mac_hdr = [0u8; 24];
        from_ds_mac_hdr[0] = 0x08; // Type=Data, Subtype=0
        from_ds_mac_hdr[1] = 0x42; // FromDS=1, Protected=1
        from_ds_mac_hdr[2..4].copy_from_slice(&[0x00, 0x00]);
        from_ds_mac_hdr[4..10].copy_from_slice(&eth_tx[0..6]); // Addr1: DA
        from_ds_mac_hdr[10..16].copy_from_slice(&bssid); // Addr2: BSSID (TA)
        from_ds_mac_hdr[16..22].copy_from_slice(&eth_tx[6..12]); // Addr3: SA
        from_ds_mac_hdr[22..24].copy_from_slice(&(2u16 << 4).to_le_bytes()); // Seq

        let mut from_ds_plain = [0u8; 18];
        from_ds_plain[0..6].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        from_ds_plain[6..8].copy_from_slice(&[0x08, 0x00]);
        from_ds_plain[8..18].copy_from_slice(b"Hello IP!!");

        let mut from_ds_mpdu = [0u8; 256];
        let from_ds_len = ccmp_encrypt_mpdu(
            &tk,
            0,
            101,
            &from_ds_mac_hdr,
            &from_ds_plain,
            &mut from_ds_mpdu,
        )
        .expect("ccmp_encrypt_mpdu for FromDS frame failed");

        let mut scratch = [0u8; 256];
        let mut eth_rx = [0u8; 256];
        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];

        let outcome = rx_80211_data_to_eth(
            &from_ds_mpdu[..from_ds_len],
            &mut scratch,
            &mut eth_rx,
            Some(&tk),
            None,
            &bssid,
            &sta_mac,
            true,
        )
        .expect("rx_80211_data_to_eth failed on valid FromDS frame");

        match outcome {
            RxDataOutcome::Ethernet { len: rx_len, ccmp } => {
                assert_eq!(rx_len, 24);
                assert_eq!(&eth_rx[..rx_len], &eth_tx[..24]);
                let meta = ccmp.expect("CCMP metadata must be present");
                assert_eq!(meta.pn, 101);
                assert_eq!(meta.key_id, 0);
                assert_eq!(meta.qos_tid, None);
            }
            RxDataOutcome::Eapol { .. } => panic!("expected Ethernet outcome"),
        }

        // 3. Tampered MPDU rejection test
        from_ds_mpdu[from_ds_len - 1] ^= 0xFF; // corrupt MIC
        let err = rx_80211_data_to_eth(
            &from_ds_mpdu[..from_ds_len],
            &mut scratch,
            &mut eth_rx,
            Some(&tk),
            None,
            &bssid,
            &sta_mac,
            true,
        );
        assert_eq!(err, Err(FrameError::CryptoError));

        // 4. Pre-key EAPOL frame test (unicast to sta_mac)
        let mut eapol_tx = [0u8; 40];
        eapol_tx[0..6].copy_from_slice(&sta_mac);
        eapol_tx[6..12].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        eapol_tx[12..14].copy_from_slice(&[0x88, 0x8E]); // EAPOL
        eapol_tx[14..24].copy_from_slice(b"EAPOL_TEST");

        let mut eapol_mpdu = [0u8; 128];
        let eapol_len = eth_to_80211_data(
            &mut eapol_mpdu,
            &eapol_tx[..24],
            bssid,
            2,
            None, // unencrypted EAPOL before keys
        )
        .expect("valid eapol mpdu");

        eapol_mpdu[1] = 0x02; // FromDS=1
        eapol_mpdu[4..10].copy_from_slice(&sta_mac);
        eapol_mpdu[10..16].copy_from_slice(&bssid);
        eapol_mpdu[16..22].copy_from_slice(&eapol_tx[6..12]);

        let eapol_outcome = rx_80211_data_to_eth(
            &eapol_mpdu[..eapol_len],
            &mut scratch,
            &mut eth_rx,
            None,
            None,
            &bssid,
            &sta_mac,
            true,
        )
        .expect("valid rx eapol");

        match eapol_outcome {
            RxDataOutcome::Eapol { len: e_len, ccmp } => {
                assert_eq!(e_len, 10);
                assert_eq!(ccmp, None);
                assert_eq!(&eth_rx[..e_len], b"EAPOL_TEST");
            }
            RxDataOutcome::Ethernet { .. } => panic!("expected Eapol outcome"),
        }
    }

    #[test]
    fn test_eth_to_80211_qos_ccmp_roundtrip_to_rx_ext() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let peer_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let tk = [0x66u8; 16];

        let mut eth_tx = [0u8; 24];
        eth_tx[0..6].copy_from_slice(&peer_mac);
        eth_tx[6..12].copy_from_slice(&sta_mac);
        eth_tx[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_tx[14..24].copy_from_slice(b"WMM_QOS_TX");

        let mut to_ds_mpdu = [0u8; 256];
        let to_ds_len = eth_to_80211_data(&mut to_ds_mpdu, &eth_tx, bssid, 7, Some((&tk, 0, 42)))
            .expect("QoS CCMP TX should succeed");
        // 26B QoS header + 8B CCMP IV + 18B LLC/payload + 8B MIC = 60B
        assert_eq!(to_ds_len, 60);
        assert_eq!(to_ds_mpdu[0], 0x88);
        assert_eq!(to_ds_mpdu[1], 0x41);
        assert_eq!(&to_ds_mpdu[24..26], &[0x00, 0x00]);

        let mut plain = [0u8; 64];
        let (pt_len, key_id, pn) =
            ccmp_decrypt_mpdu(&tk, &to_ds_mpdu[..to_ds_len], &mut plain).expect("decrypt QoS TX");
        assert_eq!((pt_len, key_id, pn), (18, 0, 42));

        // Relay decrypted payload as FromDS=1 QoS Data (0x88, 0x42) into rx_80211_data_to_eth_ext.
        let mut from_ds_hdr = [0u8; 26];
        from_ds_hdr[0] = 0x88;
        from_ds_hdr[1] = 0x42;
        from_ds_hdr[4..10].copy_from_slice(&sta_mac);
        from_ds_hdr[10..16].copy_from_slice(&bssid);
        from_ds_hdr[16..22].copy_from_slice(&peer_mac);
        from_ds_hdr[22..24].copy_from_slice(&(8u16 << 4).to_le_bytes());
        from_ds_hdr[24..26].copy_from_slice(&[0x00, 0x00]);

        let mut from_ds_mpdu = [0u8; 256];
        let from_ds_len = ccmp_encrypt_mpdu(
            &tk,
            0,
            43,
            &from_ds_hdr,
            &plain[..pt_len],
            &mut from_ds_mpdu,
        )
        .expect("encrypt FromDS QoS RX");

        let mut scratch = [0u8; 256];
        let mut eth_rx = [0u8; 256];
        let outcome = rx_80211_data_to_eth_ext(
            &from_ds_mpdu[..from_ds_len],
            &mut scratch,
            &mut eth_rx,
            &RxDataContext {
                ptk: Some(&tk),
                gtk: None,
                expected_bssid: &bssid,
                sta_mac: &sta_mac,
                bss_protected: true,
                hw_ccmp_decrypted: false,
            },
        )
        .expect("rx_80211_data_to_eth_ext QoS roundtrip");
        assert_eq!(
            outcome,
            RxDataOutcome::Ethernet {
                len: 24,
                ccmp: Some(CcmpRxMeta {
                    pn: 43,
                    key_id: 0,
                    qos_tid: Some(0),
                }),
            }
        );
        assert_eq!(&eth_rx[0..6], &sta_mac);
        assert_eq!(&eth_rx[6..12], &peer_mac);
        assert_eq!(&eth_rx[12..24], &eth_tx[12..24]);

        // Unencrypted EAPOL path remains 24-byte 0x08/0x01.
        let mut eapol_eth = [0u8; 24];
        eapol_eth[0..6].copy_from_slice(&bssid);
        eapol_eth[6..12].copy_from_slice(&sta_mac);
        eapol_eth[12..14].copy_from_slice(&[0x88, 0x8E]);
        eapol_eth[14..24].copy_from_slice(b"EAPOL_KEY!");
        let eapol_len = eth_to_80211_data(&mut to_ds_mpdu, &eapol_eth, bssid, 9, None)
            .expect("plaintext EAPOL");
        assert_eq!(eapol_len, 42);
        assert_eq!(to_ds_mpdu[0], 0x08);
        assert_eq!(to_ds_mpdu[1], 0x01);
    }

    #[test]
    fn test_fragattacks_and_frame_validation() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let sa = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let tk = [0x42u8; 16];
        let gtk = [0x77u8; 16];
        let mut scratch = [0u8; 256];
        let mut out = [0u8; 256];

        // Build plaintext FromDS=1 EAPOL frame
        let mut eapol_mpdu = [0u8; 42];
        eapol_mpdu[0] = 0x08;
        eapol_mpdu[1] = 0x02; // FromDS=1, Protected=0
        eapol_mpdu[4..10].copy_from_slice(&sta_mac);
        eapol_mpdu[10..16].copy_from_slice(&bssid);
        eapol_mpdu[16..22].copy_from_slice(&sa);
        eapol_mpdu[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        eapol_mpdu[32..42].copy_from_slice(b"EAPOL_BODY");

        // CVE-2020-26140: Plaintext EAPOL MUST be rejected once PTK is active.
        assert_eq!(
            rx_80211_data_to_eth(
                &eapol_mpdu,
                &mut scratch,
                &mut out,
                Some(&tk),
                None,
                &bssid,
                &sta_mac,
                true,
            ),
            Err(FrameError::UnencryptedPayloadRejected)
        );

        // Broadcast EAPOL MUST be rejected even pre-key.
        let mut mcast_eapol = eapol_mpdu;
        mcast_eapol[4..10].fill(0xFF);
        assert_eq!(
            rx_80211_data_to_eth(
                &mcast_eapol,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                true,
            ),
            Err(FrameError::MalformedHeader)
        );

        // Pre-key plaintext IP data on a protected BSS MUST be rejected.
        let mut ip_mpdu = eapol_mpdu;
        ip_mpdu[30..32].copy_from_slice(&[0x08, 0x00]);
        assert_eq!(
            rx_80211_data_to_eth(
                &ip_mpdu,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                true,
            ),
            Err(FrameError::UnencryptedPayloadRejected)
        );

        // Fragmented MPDU (More Fragments bit or non-zero Frag Num) rejected.
        let mut frag_mf = eapol_mpdu;
        frag_mf[1] |= 0x04;
        assert_eq!(
            rx_80211_data_to_eth(
                &frag_mf,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                false,
            ),
            Err(FrameError::UnsupportedSubtype)
        );
        let mut frag_num = eapol_mpdu;
        frag_num[22] = 0x01;
        assert_eq!(
            rx_80211_data_to_eth(
                &frag_num,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                false,
            ),
            Err(FrameError::UnsupportedSubtype)
        );

        // QoS A-MSDU Present rejected.
        let mut amsdu = [0u8; 44];
        amsdu[0] = 0x88; // QoS Data
        amsdu[1] = 0x02; // FromDS=1
        amsdu[4..10].copy_from_slice(&sta_mac);
        amsdu[10..16].copy_from_slice(&bssid);
        amsdu[16..22].copy_from_slice(&sa);
        amsdu[24] = 0x80; // A-MSDU Present
        assert_eq!(
            rx_80211_data_to_eth(
                &amsdu,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                false,
            ),
            Err(FrameError::UnsupportedSubtype)
        );

        // Null-Data subtype rejected.
        let mut null_data = eapol_mpdu;
        null_data[0] = 0x48;
        assert_eq!(
            rx_80211_data_to_eth(
                &null_data,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                false,
            ),
            Err(FrameError::UnsupportedSubtype)
        );

        // Protocol Version != 0, ToDS=1, and wrong unicast DA rejected.
        let mut bad_ver = eapol_mpdu;
        bad_ver[0] |= 0x01;
        assert_eq!(
            rx_80211_data_to_eth(
                &bad_ver,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                false,
            ),
            Err(FrameError::MalformedHeader)
        );
        let mut to_ds = eapol_mpdu;
        to_ds[1] = 0x01;
        assert_eq!(
            rx_80211_data_to_eth(
                &to_ds,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                false,
            ),
            Err(FrameError::MalformedHeader)
        );
        let mut wrong_da = eapol_mpdu;
        wrong_da[4] ^= 0x02;
        assert_eq!(
            rx_80211_data_to_eth(
                &wrong_da,
                &mut scratch,
                &mut out,
                None,
                None,
                &bssid,
                &sta_mac,
                false,
            ),
            Err(FrameError::MalformedHeader)
        );

        // CCMP Key ID mismatch rejected (encrypted with key_id 2 vs expected GTK id 1).
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08;
        hdr[1] = 0x42;
        hdr[4..10].fill(0xFF);
        hdr[10..16].copy_from_slice(&bssid);
        hdr[16..22].copy_from_slice(&sa);
        let pt = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x11, 0x22];
        let mut enc = [0u8; 128];
        let enc_len = ccmp_encrypt_mpdu(&gtk, 2, 1, &hdr, &pt, &mut enc).expect("encrypt");
        assert_eq!(
            rx_80211_data_to_eth(
                &enc[..enc_len],
                &mut scratch,
                &mut out,
                Some(&tk),
                Some((1, &gtk)),
                &bssid,
                &sta_mac,
                true,
            ),
            Err(FrameError::KeyIdMismatch)
        );
    }

    #[test]
    fn test_builders_and_mgmt_parsers_hardening() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut buf = [0u8; 256];

        // Overlong SSID rejected in probe_req and assoc_req.
        assert_eq!(
            build_probe_req(&mut buf, sta, Some(&[b'A'; 33]), 1),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            build_assoc_req(&mut buf, bssid, sta, &[b'A'; 33], &[], 1, 10),
            Err(FrameError::InvalidPayload)
        );
        // Malformed RSN IE TLV rejected in assoc_req.
        assert_eq!(
            build_assoc_req(&mut buf, bssid, sta, b"Ok", &[0x30, 0x05, 0x01], 1, 10),
            Err(FrameError::InvalidPayload)
        );

        // TX PN == 0 or > MAX_CCMP_PN rejected in eth_to_80211_data.
        let mut eth = [0u8; 24];
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        let tk = [0x11u8; 16];
        assert_eq!(
            eth_to_80211_data(&mut buf, &eth, bssid, 1, Some((&tk, 0, 0))),
            Err(FrameError::InvalidPacketNumber)
        );
        assert_eq!(
            eth_to_80211_data(&mut buf, &eth, bssid, 1, Some((&tk, 0, MAX_CCMP_PN + 1))),
            Err(FrameError::InvalidPacketNumber)
        );

        // Auth resp with non-Open algorithm rejected.
        let mut auth = [0u8; 30];
        auth[0] = 0xB0;
        auth[24] = 0x01; // Shared Key
        auth[26] = 0x02;
        assert_eq!(parse_auth_resp(&auth), Err(FrameError::UnsupportedSubtype));

        // Assoc resp missing 0xC000 bits or AID == 0 rejected on status 0.
        let mut assoc = [0u8; 30];
        assoc[0] = 0x10;
        assoc[28..30].copy_from_slice(&1u16.to_le_bytes()); // missing 0xC000
        assert_eq!(parse_assoc_resp(&assoc), Err(FrameError::MalformedHeader));
        assoc[28..30].copy_from_slice(&0xC000u16.to_le_bytes()); // AID == 0
        assert_eq!(parse_assoc_resp(&assoc), Err(FrameError::MalformedHeader));

        // Beacon first-wins IE + Option channel (channel 1 preserved over Tag 61).
        let mut bcn = [0u8; 64];
        bcn[0] = 0x80;
        bcn[16..22].copy_from_slice(&bssid);
        bcn[34] = 0x11;
        let mut p = 36;
        bcn[p..p + 4].copy_from_slice(&[0, 2, b'O', b'K']);
        p += 4;
        bcn[p..p + 3].copy_from_slice(&[3, 1, 1]); // DS channel 1
        p += 3;
        bcn[p..p + 3].copy_from_slice(&[61, 1, 11]); // HT channel 11 must not overwrite DS ch 1
        p += 3;
        bcn[p..p + 5].copy_from_slice(&[0, 3, b'B', b'A', b'D']); // duplicate SSID ignored
        p += 5;
        let info = parse_beacon_or_probe_resp(&bcn[..p], -50).expect("valid beacon");
        assert_eq!(info.ssid, b"OK");
        assert_eq!(info.channel, Some(1));

        // Control frame (10-byte ACK) parsed without reading past bounds.
        let mut ack = [0u8; 10];
        ack[0] = 0xD4; // Type=Control (1), Subtype=ACK (0xD)
        ack[4..10].copy_from_slice(&sta);
        let parsed_ack = parse_80211_header(&ack).expect("valid control ACK");
        assert_eq!(parsed_ack.frame_type, FrameType::Control);
        assert_eq!(parsed_ack.addr1, sta);
        assert_eq!(parsed_ack.addr2, [0u8; 6]);
    }

    #[test]
    fn test_ap_beacon_and_probe_resp_roundtrip() {
        let bssid = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let sta = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let ssid = b"KlipperCam-Setup-D4EC";
        let mut buf = [0u8; 128];

        let bcn_len = build_beacon(&bssid, ssid, 1, 100, 0x1122_3344_5566_7788, 7, &mut buf)
            .expect("valid beacon");
        assert_eq!(bcn_len, 24 + 12 + (2 + ssid.len()) + 10 + 3 + 6 + 6);
        let bcn_hdr = parse_80211_header(&buf[..bcn_len]).expect("valid beacon hdr");
        assert_eq!(bcn_hdr.frame_type, FrameType::Mgmt);
        assert_eq!(bcn_hdr.subtype, 0x08);
        assert_eq!(bcn_hdr.addr1, [0xFF; 6]);
        assert_eq!(bcn_hdr.addr2, bssid);
        assert_eq!(bcn_hdr.addr3, bssid);
        assert_eq!(bcn_hdr.seq_ctrl, 7u16 << 4);
        assert_eq!(&buf[24..32], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&buf[32..34], &100u16.to_le_bytes());
        assert_eq!(&buf[34..36], &0x0401u16.to_le_bytes());

        let parsed_bcn = parse_beacon_or_probe_resp(&buf[..bcn_len], -40).expect("parse beacon");
        assert_eq!(parsed_bcn.bssid, bssid);
        assert_eq!(parsed_bcn.ssid, ssid);
        assert_eq!(parsed_bcn.channel, Some(1));
        assert!(!parsed_bcn.privacy);
        assert_eq!(parsed_bcn.rsn_ie, None);
        assert_eq!(parsed_bcn.wpa_ie, None);
        assert!(!parsed_bcn.has_ccmp);
        assert!(!parsed_bcn.has_psk);

        let pr_len = build_probe_resp(&sta, &bssid, ssid, 6, 100, 999, 8, &mut buf)
            .expect("valid probe resp");
        assert_eq!(pr_len, 24 + 12 + (2 + ssid.len()) + 10 + 3 + 6);
        let pr_hdr = parse_80211_header(&buf[..pr_len]).expect("valid probe resp hdr");
        assert_eq!(pr_hdr.frame_type, FrameType::Mgmt);
        assert_eq!(pr_hdr.subtype, 0x05);
        assert_eq!(pr_hdr.addr1, sta);
        assert_eq!(pr_hdr.addr2, bssid);
        assert_eq!(pr_hdr.addr3, bssid);
        let parsed_pr = parse_beacon_or_probe_resp(&buf[..pr_len], -45).expect("parse probe resp");
        assert_eq!(parsed_pr.bssid, bssid);
        assert_eq!(parsed_pr.ssid, ssid);
        assert_eq!(parsed_pr.channel, Some(6));
        assert!(!parsed_pr.privacy);

        // Reject SSID > 32 B, invalid channel, and undersized buffer.
        assert_eq!(
            build_beacon(&bssid, &[b'X'; 33], 1, 100, 0, 0, &mut buf),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            build_probe_resp(&sta, &bssid, &[b'X'; 33], 1, 100, 0, 0, &mut buf),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            build_beacon(&bssid, ssid, 0, 100, 0, 0, &mut buf),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            build_probe_resp(&sta, &bssid, ssid, 15, 100, 0, 0, &mut buf),
            Err(FrameError::InvalidPayload)
        );
        let mut short_bcn = [0u8; 63 + 21 - 1];
        assert_eq!(
            build_beacon(&bssid, ssid, 1, 100, 0, 0, &mut short_bcn),
            Err(FrameError::BufferTooSmall)
        );
        let mut short_pr = [0u8; 57 + 21 - 1];
        assert_eq!(
            build_probe_resp(&sta, &bssid, ssid, 1, 100, 0, 0, &mut short_pr),
            Err(FrameError::BufferTooSmall)
        );
    }

    #[test]
    fn test_ap_parse_probe_req_wildcard_exact_and_malformed() {
        let sta = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let mut buf = [0u8; 128];

        let wc_len = build_probe_req(&mut buf, sta, None, 1).expect("wildcard probe req");
        let wc_hdr = parse_80211_header(&buf[..wc_len]).expect("wc hdr");
        assert_eq!(
            parse_probe_req(wc_hdr.payload),
            Ok(ProbeReqInfo { ssid: None })
        );

        let ex_len = build_probe_req(&mut buf, sta, Some(b"KlipperCam-Setup-D4EC"), 2)
            .expect("exact probe req");
        let ex_hdr = parse_80211_header(&buf[..ex_len]).expect("ex hdr");
        assert_eq!(
            parse_probe_req(ex_hdr.payload),
            Ok(ProbeReqInfo {
                ssid: Some(b"KlipperCam-Setup-D4EC"),
            })
        );

        assert_eq!(parse_probe_req(&[]), Ok(ProbeReqInfo { ssid: None }));

        // Review Focus #4: reject SSID > 32 B and truncated TLVs.
        let mut long_ssid = [0u8; 35];
        long_ssid[0] = 0;
        long_ssid[1] = 33;
        assert_eq!(parse_probe_req(&long_ssid), Err(FrameError::InvalidPayload));
        assert_eq!(parse_probe_req(&[0x00]), Err(FrameError::InvalidPayload));
        assert_eq!(
            parse_probe_req(&[0x00, 0x04, b'A', b'B']),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            parse_probe_req(&[0x00, 0x02, b'O', b'K', 0x01, 0x04, 0x82]),
            Err(FrameError::InvalidPayload)
        );
    }

    #[test]
    fn test_ap_auth_assoc_and_deauth_roundtrip() {
        let bssid = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let ssid = b"KlipperCam-Setup-D4EC";
        let mut buf = [0u8; 128];

        // Open Auth request parse & response build roundtrip.
        let auth_req_len = build_open_auth_req(&mut buf, bssid, sta, 1).expect("auth req");
        let auth_hdr = parse_80211_header(&buf[..auth_req_len]).expect("auth hdr");
        assert_eq!(parse_open_auth_req(auth_hdr.payload), Ok((0, 1)));
        assert_eq!(
            parse_open_auth_req(&[0x01, 0x00, 0x01, 0x00, 0x00, 0x00]),
            Ok((1, 1))
        );
        assert_eq!(
            parse_open_auth_req(&[0x00, 0x00, 0x01, 0x00, 0x00]),
            Err(FrameError::InvalidPayload)
        );

        let auth_resp_len =
            build_open_auth_resp(&sta, &bssid, 2, 0, 9, &mut buf).expect("auth resp");
        assert_eq!(auth_resp_len, 30);
        assert_eq!(parse_auth_resp(&buf[..auth_resp_len]), Ok((2, 0)));
        let ar_hdr = parse_80211_header(&buf[..auth_resp_len]).expect("ar hdr");
        assert_eq!(ar_hdr.addr1, sta);
        assert_eq!(ar_hdr.addr2, bssid);
        assert_eq!(ar_hdr.addr3, bssid);
        let mut small = [0u8; 29];
        assert_eq!(
            build_open_auth_resp(&sta, &bssid, 2, 13, 9, &mut small),
            Err(FrameError::BufferTooSmall)
        );

        // Assoc request parse & response build roundtrip.
        let assoc_req_len =
            build_assoc_req(&mut buf, bssid, sta, ssid, &[], 3, 10).expect("assoc req");
        let assoc_hdr = parse_80211_header(&buf[..assoc_req_len]).expect("assoc hdr");
        assert_eq!(
            parse_assoc_req(assoc_hdr.payload),
            Ok(AssocReqInfo {
                capability: 0x0431,
                listen_interval: 10,
                ssid,
                owe_dh_pubkey: None,
                rsn_ie: None,
            })
        );
        assert_eq!(
            parse_assoc_req(&[0x31, 0x04, 0x0A]),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            parse_assoc_req(&[0x31, 0x04, 0x0A, 0x00, 0x01, 0x01, 0x82]),
            Err(FrameError::InvalidPayload)
        );
        let mut bad_assoc_ssid = [0u8; 4 + 2 + 33];
        bad_assoc_ssid[4] = 0;
        bad_assoc_ssid[5] = 33;
        assert_eq!(
            parse_assoc_req(&bad_assoc_ssid),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            parse_assoc_req(&[0x31, 0x04, 0x0A, 0x00, 0x00, 0x05, b'A']),
            Err(FrameError::InvalidPayload)
        );

        let assoc_resp_len =
            build_assoc_resp(&sta, &bssid, 3, 0, 10, &mut buf).expect("assoc resp");
        assert_eq!(assoc_resp_len, 46);
        assert_eq!(&buf[24..26], &0x0401u16.to_le_bytes());
        assert_eq!(&buf[28..30], &(3u16 | 0xC000).to_le_bytes());
        assert_eq!(parse_assoc_resp(&buf[..assoc_resp_len]), Ok((0, 3)));
        let assoc_fail_len =
            build_assoc_resp(&sta, &bssid, 0, 17, 11, &mut buf).expect("assoc fail resp");
        assert_eq!(parse_assoc_resp(&buf[..assoc_fail_len]), Ok((17, 0)));
        assert_eq!(
            build_assoc_resp(&sta, &bssid, 0, 0, 11, &mut buf),
            Err(FrameError::InvalidPayload)
        );
        let mut short_assoc = [0u8; 45];
        assert_eq!(
            build_assoc_resp(&sta, &bssid, 1, 0, 11, &mut short_assoc),
            Err(FrameError::BufferTooSmall)
        );

        // Reassoc response build roundtrip (fc_lo == 0x30, subtype == 0x03).
        let reassoc_resp_len =
            build_reassoc_resp(&sta, &bssid, 4, 0, 13, &mut buf).expect("reassoc resp");
        assert_eq!(reassoc_resp_len, 46);
        assert_eq!(buf[0], 0x30);
        let reassoc_hdr = parse_80211_header(&buf[..reassoc_resp_len]).expect("reassoc hdr");
        assert_eq!(reassoc_hdr.frame_type, FrameType::Mgmt);
        assert_eq!(reassoc_hdr.subtype, 0x03);
        assert_eq!(reassoc_hdr.addr1, sta);
        assert_eq!(reassoc_hdr.addr2, bssid);
        assert_eq!(reassoc_hdr.addr3, bssid);
        assert_eq!(reassoc_hdr.seq_ctrl, 13u16 << 4);
        assert_eq!(parse_reassoc_resp(&buf[..reassoc_resp_len]), Ok((0, 4)));
        assert_eq!(
            parse_assoc_resp(&buf[..reassoc_resp_len]),
            Err(FrameError::UnsupportedSubtype)
        );
        assert_eq!(
            build_reassoc_resp(&sta, &bssid, 0, 0, 13, &mut buf),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            build_reassoc_resp(&sta, &bssid, 1, 0, 13, &mut short_assoc),
            Err(FrameError::BufferTooSmall)
        );

        // AP Deauth build roundtrip.
        let deauth_len = build_ap_deauth(&sta, &bssid, 7, 12, &mut buf).expect("ap deauth");
        assert_eq!(deauth_len, 26);
        let d_hdr = parse_80211_header(&buf[..deauth_len]).expect("deauth hdr");
        assert_eq!(d_hdr.addr1, sta);
        assert_eq!(d_hdr.addr2, bssid);
        assert_eq!(d_hdr.addr3, bssid);
        assert_eq!(parse_deauth_or_disassoc(&buf[..deauth_len]), Ok((0x0C, 7)));
        let mut short_deauth = [0u8; 25];
        assert_eq!(
            build_ap_deauth(&sta, &bssid, 7, 12, &mut short_deauth),
            Err(FrameError::BufferTooSmall)
        );
    }

    #[test]
    fn test_ap_data_bridge_and_review_focus_4_rejections() {
        let bssid = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let sta = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let peer_da = [0xFF; 6];
        let mut mpdu = [0u8; 128];
        let mut eth_out = [0u8; 128];

        // 1. AP TX (ToDS=0, FromDS=1) roundtrip via STA rx_80211_data_to_eth.
        let mut eth_down = [0u8; 24];
        eth_down[0..6].copy_from_slice(&sta);
        eth_down[6..12].copy_from_slice(&bssid);
        eth_down[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_down[14..24].copy_from_slice(b"AP_TO_STA!");
        let tx_len = ap_eth_to_80211_data(&eth_down, &bssid, 4, &mut mpdu).expect("ap tx");
        assert_eq!(tx_len, 32 + 10);
        let tx_hdr = parse_80211_header(&mpdu[..tx_len]).expect("tx hdr");
        assert!(!tx_hdr.to_ds);
        assert!(tx_hdr.from_ds);
        assert!(!tx_hdr.is_protected);
        assert_eq!(tx_hdr.addr1, sta);
        assert_eq!(tx_hdr.addr2, bssid);
        assert_eq!(tx_hdr.addr3, bssid);
        let mut scratch = [0u8; 128];
        assert_eq!(
            rx_80211_data_to_eth(
                &mpdu[..tx_len],
                &mut scratch,
                &mut eth_out,
                None,
                None,
                &bssid,
                &sta,
                false,
            ),
            Ok(RxDataOutcome::Ethernet {
                len: 24,
                ccmp: None,
            })
        );
        assert_eq!(&eth_out[..24], &eth_down);
        assert_eq!(
            ap_eth_to_80211_data(&eth_down[..13], &bssid, 4, &mut mpdu),
            Err(FrameError::InvalidPayload)
        );
        let mut short_mpdu = [0u8; 41];
        assert_eq!(
            ap_eth_to_80211_data(&eth_down, &bssid, 4, &mut short_mpdu),
            Err(FrameError::BufferTooSmall)
        );

        // 2. AP RX (ToDS=1, FromDS=0) roundtrip from STA eth_to_80211_data.
        let mut eth_up = [0u8; 24];
        eth_up[0..6].copy_from_slice(&peer_da);
        eth_up[6..12].copy_from_slice(&sta);
        eth_up[12..14].copy_from_slice(&[0x08, 0x06]);
        eth_up[14..24].copy_from_slice(b"STA_TO_AP!");
        let up_len =
            eth_to_80211_data(&mut mpdu, &eth_up, bssid, 5, None).expect("sta tx plaintext");
        let rx_len = ap_rx_80211_data_to_eth(&mpdu[..up_len], &bssid, &sta, &mut eth_out)
            .expect("ap rx valid");
        assert_eq!(rx_len, 24);
        assert_eq!(&eth_out[..rx_len], &eth_up);

        // QoS Data (ToDS=1, A-MSDU=0) accepted.
        let mut qos = [0u8; 44];
        qos[0] = 0x88;
        qos[1] = 0x01;
        qos[4..10].copy_from_slice(&bssid);
        qos[10..16].copy_from_slice(&sta);
        qos[16..22].copy_from_slice(&peer_da);
        qos[24..26].copy_from_slice(&[0x00, 0x00]);
        qos[26..34].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        qos[34..44].copy_from_slice(b"QOS_DATA!!");
        let qos_len =
            ap_rx_80211_data_to_eth(&qos, &bssid, &sta, &mut eth_out).expect("qos data ok");
        assert_eq!(qos_len, 24);
        assert_eq!(&eth_out[14..24], b"QOS_DATA!!");

        // Review Focus #4: reject Protected, Fragmented, A-MSDU, wrong addrs/DS.
        let mut protected = [0u8; 42];
        protected.copy_from_slice(&mpdu[..up_len]);
        protected[1] |= 0x40;
        assert!(ap_rx_80211_data_to_eth(&protected, &bssid, &sta, &mut eth_out).is_err());

        let mut frag_mf = [0u8; 42];
        frag_mf.copy_from_slice(&mpdu[..up_len]);
        frag_mf[1] |= 0x04;
        assert!(ap_rx_80211_data_to_eth(&frag_mf, &bssid, &sta, &mut eth_out).is_err());

        let mut frag_num = [0u8; 42];
        frag_num.copy_from_slice(&mpdu[..up_len]);
        frag_num[22] |= 0x01;
        assert!(ap_rx_80211_data_to_eth(&frag_num, &bssid, &sta, &mut eth_out).is_err());

        let mut amsdu = qos;
        amsdu[24] |= 0x80;
        assert!(ap_rx_80211_data_to_eth(&amsdu, &bssid, &sta, &mut eth_out).is_err());

        let mut wrong_addr1 = [0u8; 42];
        wrong_addr1.copy_from_slice(&mpdu[..up_len]);
        wrong_addr1[4] ^= 0x01;
        assert!(ap_rx_80211_data_to_eth(&wrong_addr1, &bssid, &sta, &mut eth_out).is_err());

        let mut wrong_addr2 = [0u8; 42];
        wrong_addr2.copy_from_slice(&mpdu[..up_len]);
        wrong_addr2[10] ^= 0x01;
        assert!(ap_rx_80211_data_to_eth(&wrong_addr2, &bssid, &sta, &mut eth_out).is_err());

        let mut from_ds = [0u8; 42];
        from_ds.copy_from_slice(&mpdu[..up_len]);
        from_ds[1] = 0x02;
        assert!(ap_rx_80211_data_to_eth(&from_ds, &bssid, &sta, &mut eth_out).is_err());

        let mut bad_llc = [0u8; 42];
        bad_llc.copy_from_slice(&mpdu[..up_len]);
        bad_llc[24] = 0x00;
        assert_eq!(
            ap_rx_80211_data_to_eth(&bad_llc, &bssid, &sta, &mut eth_out),
            Err(FrameError::InvalidPayload)
        );

        let mut small_eth = [0u8; 23];
        assert_eq!(
            ap_rx_80211_data_to_eth(&mpdu[..up_len], &bssid, &sta, &mut small_eth),
            Err(FrameError::BufferTooSmall)
        );
    }

    #[test]
    fn test_rx_80211_data_to_eth_ext_hw_ccmp_decrypted() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let sa = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let tk = [0x11u8; 16];
        let gtk = [0x77u8; 16];
        let mut scratch = [0u8; 256];
        let mut out = [0u8; 256];

        // Helper builder for a Protected=1 FromDS=1 MPDU with plaintext LLC/SNAP
        // and a genuine trailing CCMP-128 MIC (simulating ESP32 hardware CCMP
        // in-place decryption leaving IV + authenticated MIC intact).
        let build_hw_decrypted_mpdu = |key: &[u8; 16],
                                       da: [u8; 6],
                                       qos_tid: Option<u8>,
                                       key_id: u8,
                                       pn: u64,
                                       ext_iv: bool| {
            let hdr_len = if qos_tid.is_some() { 26 } else { 24 };
            let mut mpdu = [0u8; 64];
            mpdu[0] = if qos_tid.is_some() { 0x88 } else { 0x08 };
            mpdu[1] = 0x42; // FromDS=1, Protected=1
            mpdu[4..10].copy_from_slice(&da);
            mpdu[10..16].copy_from_slice(&bssid);
            mpdu[16..22].copy_from_slice(&sa);
            if let Some(tid) = qos_tid {
                mpdu[24] = tid & 0x0F;
            }
            // CCMP 8-byte IV
            mpdu[hdr_len] = (pn & 0xFF) as u8;
            mpdu[hdr_len + 1] = ((pn >> 8) & 0xFF) as u8;
            mpdu[hdr_len + 2] = 0;
            mpdu[hdr_len + 3] = ((key_id & 0x03) << 6) | if ext_iv { 0x20 } else { 0x00 };
            mpdu[hdr_len + 4] = ((pn >> 16) & 0xFF) as u8;
            mpdu[hdr_len + 5] = ((pn >> 24) & 0xFF) as u8;
            mpdu[hdr_len + 6] = ((pn >> 32) & 0xFF) as u8;
            mpdu[hdr_len + 7] = ((pn >> 40) & 0xFF) as u8;
            // Decrypted LLC/SNAP + EtherType 0x0800 + 6-byte payload (8B MIC
            // already stripped by ESP32 hardware when rx_state == 0).
            let snap_off = hdr_len + 8;
            mpdu[snap_off..snap_off + 8]
                .copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
            mpdu[snap_off + 8..snap_off + 14].copy_from_slice(b"HWCCMP");
            let total_len = snap_off + 14;
            let _ = key;
            (mpdu, total_len)
        };

        // 1. Valid unicast QoS decap with hw_ccmp_decrypted = true
        let pn_uni = 0x0001_0203_0405u64;
        let (uni_mpdu, uni_len) = build_hw_decrypted_mpdu(&tk, sta_mac, Some(3), 0, pn_uni, true);
        assert_eq!(
            rx_80211_data_to_eth_ext(
                &uni_mpdu[..uni_len],
                &mut scratch,
                &mut out,
                &RxDataContext {
                    ptk: Some(&tk),
                    gtk: None,
                    expected_bssid: &bssid,
                    sta_mac: &sta_mac,
                    bss_protected: true,
                    hw_ccmp_decrypted: true,
                },
            ),
            Ok(RxDataOutcome::Ethernet {
                len: 14 + 6,
                ccmp: Some(CcmpRxMeta {
                    pn: pn_uni,
                    key_id: 0,
                    qos_tid: Some(3),
                }),
            })
        );
        assert_eq!(&out[0..6], &sta_mac);
        assert_eq!(&out[6..12], &sa);
        assert_eq!(&out[12..14], &[0x08, 0x00]);
        assert_eq!(&out[14..20], b"HWCCMP");

        // 2. Valid group (GTK key_id = 1) decap with hw_ccmp_decrypted = true
        let (grp_mpdu, grp_len) = build_hw_decrypted_mpdu(&gtk, [0xFF; 6], None, 1, 42, true);
        assert_eq!(
            rx_80211_data_to_eth_ext(
                &grp_mpdu[..grp_len],
                &mut scratch,
                &mut out,
                &RxDataContext {
                    ptk: Some(&tk),
                    gtk: Some((1, &gtk)),
                    expected_bssid: &bssid,
                    sta_mac: &sta_mac,
                    bss_protected: true,
                    hw_ccmp_decrypted: true,
                },
            ),
            Ok(RxDataOutcome::Ethernet {
                len: 14 + 6,
                ccmp: Some(CcmpRxMeta {
                    pn: 42,
                    key_id: 1,
                    qos_tid: None,
                }),
            })
        );

        // 3. Bad KeyID rejected
        let (bad_kid_mpdu, bad_kid_len) =
            build_hw_decrypted_mpdu(&gtk, [0xFF; 6], None, 2, 42, true);
        assert_eq!(
            rx_80211_data_to_eth_ext(
                &bad_kid_mpdu[..bad_kid_len],
                &mut scratch,
                &mut out,
                &RxDataContext {
                    ptk: Some(&tk),
                    gtk: Some((1, &gtk)),
                    expected_bssid: &bssid,
                    sta_mac: &sta_mac,
                    bss_protected: true,
                    hw_ccmp_decrypted: true,
                },
            ),
            Err(FrameError::KeyIdMismatch)
        );

        // 4. pn == 0 rejected
        let (zero_pn_mpdu, zero_pn_len) = build_hw_decrypted_mpdu(&tk, sta_mac, None, 0, 0, true);
        assert_eq!(
            rx_80211_data_to_eth_ext(
                &zero_pn_mpdu[..zero_pn_len],
                &mut scratch,
                &mut out,
                &RxDataContext {
                    ptk: Some(&tk),
                    gtk: None,
                    expected_bssid: &bssid,
                    sta_mac: &sta_mac,
                    bss_protected: true,
                    hw_ccmp_decrypted: true,
                },
            ),
            Err(FrameError::InvalidPacketNumber)
        );

        // 5. Missing ExtIV bit rejected
        let (no_extiv_mpdu, no_extiv_len) =
            build_hw_decrypted_mpdu(&tk, sta_mac, None, 0, 7, false);
        assert_eq!(
            rx_80211_data_to_eth_ext(
                &no_extiv_mpdu[..no_extiv_len],
                &mut scratch,
                &mut out,
                &RxDataContext {
                    ptk: Some(&tk),
                    gtk: None,
                    expected_bssid: &bssid,
                    sta_mac: &sta_mac,
                    bss_protected: true,
                    hw_ccmp_decrypted: true,
                },
            ),
            Err(FrameError::CryptoError)
        );

        // 6. hw_ccmp_decrypted = false rejects unencrypted payload inside Protected=1
        assert_eq!(
            rx_80211_data_to_eth_ext(
                &uni_mpdu[..uni_len],
                &mut scratch,
                &mut out,
                &RxDataContext {
                    ptk: Some(&tk),
                    gtk: None,
                    expected_bssid: &bssid,
                    sta_mac: &sta_mac,
                    bss_protected: true,
                    hw_ccmp_decrypted: false,
                },
            ),
            Err(FrameError::CryptoError)
        );
    }

    #[test]
    fn test_rx_80211_data_to_eth_ext_rejects_forged_unencrypted_protected_and_underlength() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let sa = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let tk = [0x11u8; 16];
        let gtk = [0x77u8; 16];
        let mut scratch = [0u8; 256];
        let mut out = [0u8; 256];

        // 1. Forged unencrypted Protected=1 unicast Data MPDU with literal LLC/SNAP
        // prefix and zero/arbitrary trailing MIC MUST be rejected when
        // hw_ccmp_decrypted = false.
        let mut forged = [0u8; 24 + 8 + 14 + 8];
        forged[0] = 0x08;
        forged[1] = 0x42; // FromDS=1 | Protected=1
        forged[4..10].copy_from_slice(&sta_mac);
        forged[10..16].copy_from_slice(&bssid);
        forged[16..22].copy_from_slice(&sa);
        forged[24] = 1; // PN = 1
        forged[27] = 0x20; // ExtIV=1, KeyID=0
        forged[32..40].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        forged[40..46].copy_from_slice(b"FORGED");
        assert_eq!(
            rx_80211_data_to_eth_ext(
                &forged,
                &mut scratch,
                &mut out,
                &RxDataContext {
                    ptk: Some(&tk),
                    gtk: Some((1, &gtk)),
                    expected_bssid: &bssid,
                    sta_mac: &sta_mac,
                    bss_protected: true,
                    hw_ccmp_decrypted: false,
                },
            ),
            Err(FrameError::CryptoError)
        );

        // 3. Valid SW-encrypted frame rejects 1-bit tamper in ciphertext, header AAD, or MIC.
        let mut enc = [0u8; 64];
        let enc_len = ccmp_encrypt_mpdu(&tk, 0, 1, &forged[..24], &forged[32..46], &mut enc)
            .expect("encrypt valid frame");

        let sw_ctx = RxDataContext {
            ptk: Some(&tk),
            gtk: None,
            expected_bssid: &bssid,
            sta_mac: &sta_mac,
            bss_protected: true,
            hw_ccmp_decrypted: false,
        };
        let mut bad_payload = enc;
        bad_payload[40] ^= 0x01;
        assert_eq!(
            rx_80211_data_to_eth_ext(&bad_payload[..enc_len], &mut scratch, &mut out, &sw_ctx),
            Err(FrameError::CryptoError)
        );

        let mut bad_aad = enc;
        bad_aad[16] ^= 0x01; // Flip SA byte covered by CCMP AAD
        assert_eq!(
            rx_80211_data_to_eth_ext(&bad_aad[..enc_len], &mut scratch, &mut out, &sw_ctx),
            Err(FrameError::CryptoError)
        );

        let mut bad_mic = enc;
        bad_mic[enc_len - 1] ^= 0x01;
        assert_eq!(
            rx_80211_data_to_eth_ext(&bad_mic[..enc_len], &mut scratch, &mut out, &sw_ctx),
            Err(FrameError::CryptoError)
        );

        // 4. Genuine ciphertext MPDU passed with hw_ccmp_decrypted = true MUST NOT
        // silently fall back to software decryption (encrypted LLC/SNAP is rejected).
        let hw_ctx = RxDataContext {
            hw_ccmp_decrypted: true,
            ..sw_ctx
        };
        assert!(
            rx_80211_data_to_eth_ext(&enc[..enc_len], &mut scratch, &mut out, &hw_ctx).is_err()
        );

        // 5. Enforce minimum CCMP data MPDU length: `hdr_len + 24` for SW-decrypted
        // (8B IV + 8B LLC/SNAP + 8B MIC), `hdr_len + 16` for HW-decrypted (MIC stripped).
        for total_len in (24 + 16)..(24 + 24) {
            assert_eq!(
                rx_80211_data_to_eth_ext(&forged[..total_len], &mut scratch, &mut out, &sw_ctx),
                Err(FrameError::CryptoError)
            );
        }

        // Exact boundary `hdr_len + 24` (8B IV + 8B LLC/SNAP + 0B body + 8B valid MIC) succeeds.
        let mut min_hdr = [0u8; 24];
        min_hdr[0] = 0x08;
        min_hdr[1] = 0x42;
        min_hdr[4..10].copy_from_slice(&sta_mac);
        min_hdr[10..16].copy_from_slice(&bssid);
        min_hdr[16..22].copy_from_slice(&sa);
        let min_pt = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
        let mut min_enc = [0u8; 64];
        let min_enc_len = ccmp_encrypt_mpdu(&tk, 0, 9, &min_hdr, &min_pt, &mut min_enc)
            .expect("encrypt min-len frame");
        assert_eq!(min_enc_len, 24 + 24);
        assert_eq!(
            rx_80211_data_to_eth_ext(&min_enc[..min_enc_len], &mut scratch, &mut out, &sw_ctx),
            Ok(RxDataOutcome::Ethernet {
                len: 14,
                ccmp: Some(CcmpRxMeta {
                    pn: 9,
                    key_id: 0,
                    qos_tid: None,
                }),
            })
        );
        let mut min_hw = [0u8; 24 + 16];
        min_hw[..32].copy_from_slice(&min_enc[..32]);
        min_hw[32..40].copy_from_slice(&min_pt);
        assert_eq!(
            rx_80211_data_to_eth_ext(&min_hw, &mut scratch, &mut out, &hw_ctx),
            Ok(RxDataOutcome::Ethernet {
                len: 14,
                ccmp: Some(CcmpRxMeta {
                    pn: 9,
                    key_id: 0,
                    qos_tid: None,
                }),
            })
        );
    }

    #[test]
    fn test_eth_to_80211_data_full_mtu_split_ccmp_roundtrip() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let da = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let sa = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let tk = [0x7Au8; 16];

        let mut eth = [0u8; 1514];
        eth[0..6].copy_from_slice(&da);
        eth[6..12].copy_from_slice(&sa);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        for (idx, byte) in eth[14..].iter_mut().enumerate() {
            *byte = (idx & 0xFF) as u8;
        }

        let mut mpdu = [0u8; 1600];
        let mpdu_len =
            eth_to_80211_data(&mut mpdu, &eth, bssid, 77, Some((&tk, 0, 123))).expect("mtu ccmp");
        assert_eq!(mpdu_len, 26 + 8 + 8 + 1500 + 8);

        let mut plain = [0u8; 1600];
        let (pt_len, key_id, pn) =
            ccmp_decrypt_mpdu(&tk, &mpdu[..mpdu_len], &mut plain).expect("decrypt mtu");
        assert_eq!(key_id, 0);
        assert_eq!(pn, 123);
        assert_eq!(pt_len, 1508);
        assert_eq!(
            &plain[..8],
            &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]
        );
        assert_eq!(&plain[8..pt_len], &eth[14..]);

        // Oversized output rejection maps cleanly to BufferTooSmall.
        let mut short = [0u8; 1549];
        assert_eq!(
            eth_to_80211_data(&mut short, &eth, bssid, 77, Some((&tk, 0, 124))),
            Err(FrameError::BufferTooSmall)
        );
    }

    #[test]
    fn test_hw_ccmp_frame_layout() {
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let src_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let dst_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];

        let mut eth = [0u8; 24];
        eth[0..6].copy_from_slice(&dst_mac);
        eth[6..12].copy_from_slice(&src_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        eth[14..24].copy_from_slice(b"HWCCMP_PAY");

        let mut mpdu = [0xCCu8; 128];
        let seq = 0x123u16;
        let len = eth_to_80211_data_hw_ccmp(&mut mpdu, &eth, &bssid, &src_mac, seq, 0, 1)
            .expect("hw ccmp format");
        let expected_len = 26 + 8 + 8 + 10 + 8;
        assert_eq!(len, expected_len);

        // 26B QoS Data header: FC=[0x88, 0x41], Dur=0, Addr1=BSSID, Addr2=src_mac, Addr3=dst_mac, SeqCtrl, QoS=0
        assert_eq!(&mpdu[0..2], &[0x88, 0x41]);
        assert_eq!(&mpdu[2..4], &[0x00, 0x00]);
        assert_eq!(&mpdu[4..10], &bssid);
        assert_eq!(&mpdu[10..16], &src_mac);
        assert_eq!(&mpdu[16..22], &dst_mac);
        assert_eq!(&mpdu[22..24], &((seq & 0x0FFF) << 4).to_le_bytes());
        assert_eq!(&mpdu[24..26], &[0x00, 0x00]);

        // 8B CCMP IV (PN=1, KeyID=0)
        assert_eq!(
            &mpdu[26..34],
            &[0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]
        );

        // Plaintext 8B LLC/SNAP + Ethernet payload
        assert_eq!(
            &mpdu[34..42],
            &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]
        );
        assert_eq!(&mpdu[42..52], b"HWCCMP_PAY");

        // 8 trailing zero MIC placeholder bytes
        assert_eq!(&mpdu[len - 8..len], &[0u8; 8]);

        // Validation guards
        assert_eq!(
            eth_to_80211_data_hw_ccmp(&mut mpdu, &eth[..13], &bssid, &src_mac, seq, 0, 1),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            eth_to_80211_data_hw_ccmp(&mut mpdu, &eth, &bssid, &src_mac, seq, 4, 1),
            Err(FrameError::CryptoError)
        );
        assert_eq!(
            eth_to_80211_data_hw_ccmp(&mut mpdu, &eth, &bssid, &src_mac, seq, 0, 0),
            Err(FrameError::InvalidPacketNumber)
        );
        assert_eq!(
            eth_to_80211_data_hw_ccmp(&mut mpdu, &eth, &bssid, &src_mac, seq, 0, MAX_CCMP_PN + 1),
            Err(FrameError::InvalidPacketNumber)
        );
        let mut short = [0u8; 59];
        assert_eq!(
            eth_to_80211_data_hw_ccmp(&mut short, &eth, &bssid, &src_mac, seq, 0, 1),
            Err(FrameError::BufferTooSmall)
        );
    }

    #[test]
    fn test_parse_tim_ie_and_build_ps_poll() {
        // Other IE (SSID len 3) followed by TIM IE:
        // dtim_count=1, dtim_period=3, bitmap_ctrl=0x02 (N1=2), pvb=[0x01, 0x04]
        // Byte 2 bit 0 => AID 16 buffered; Byte 3 bit 2 => AID 26 buffered.
        let ies = [
            0x00, 0x03, b'a', b'p', b'1', // SSID IE
            0x05, 0x05, 1, 3, 0x02, 0x01, 0x04, // TIM IE
        ];
        assert_eq!(
            parse_tim_ie(&ies, 16),
            Some(TimStatus {
                dtim_count: 1,
                dtim_period: 3,
                bcast_buffered: false,
                unicast_buffered: true,
            })
        );
        assert_eq!(
            parse_tim_ie(&ies, 26),
            Some(TimStatus {
                dtim_count: 1,
                dtim_period: 3,
                bcast_buffered: false,
                unicast_buffered: true,
            })
        );
        assert_eq!(
            parse_tim_ie(&ies, 17),
            Some(TimStatus {
                dtim_count: 1,
                dtim_period: 3,
                bcast_buffered: false,
                unicast_buffered: false,
            })
        );
        assert_eq!(
            parse_tim_ie(&ies, 1),
            Some(TimStatus {
                dtim_count: 1,
                dtim_period: 3,
                bcast_buffered: false,
                unicast_buffered: false,
            })
        );
        assert_eq!(
            parse_tim_ie(&ies, 0),
            Some(TimStatus {
                dtim_count: 1,
                dtim_period: 3,
                bcast_buffered: false,
                unicast_buffered: false,
            })
        );
        assert_eq!(
            parse_tim_ie(&ies, 2008),
            Some(TimStatus {
                dtim_count: 1,
                dtim_period: 3,
                bcast_buffered: false,
                unicast_buffered: false,
            })
        );

        // Truncated TIM IE returns None.
        let bad_tim = [0x05, 0x03, 0, 1, 0];
        assert_eq!(parse_tim_ie(&bad_tim, 1), None);

        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut ps_poll = [0u8; 16];
        let len = build_ps_poll(&mut ps_poll, bssid, sta, 16).expect("build ps-poll");
        assert_eq!(len, 16);
        assert_eq!(&ps_poll[0..2], &[0xA4, 0x10]);
        assert_eq!(&ps_poll[2..4], &(0xC000u16 | 16).to_le_bytes());
        assert_eq!(&ps_poll[4..10], &bssid);
        assert_eq!(&ps_poll[10..16], &sta);

        let mut short = [0u8; 15];
        assert_eq!(
            build_ps_poll(&mut short, bssid, sta, 16),
            Err(FrameError::BufferTooSmall)
        );
        assert_eq!(
            build_ps_poll(&mut ps_poll, bssid, sta, 0),
            Err(FrameError::InvalidPayload)
        );
        assert_eq!(
            build_ps_poll(&mut ps_poll, bssid, sta, 2008),
            Err(FrameError::InvalidPayload)
        );
    }

    #[test]
    fn ht40_sgi_minstrel_wmm_ipv6_ef_tid6_and_softap_beacons() {
        // IPv6 EF (DSCP 46 => Traffic Class 0xB8) -> TID 6 (AC_VO) in QoS Control byte 0.
        let mut eth_ipv6 = [0u8; 64];
        eth_ipv6[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        eth_ipv6[6..12].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        eth_ipv6[12..14].copy_from_slice(&[0x86, 0xDD]); // IPv6
        eth_ipv6[14] = 0x6B; // version=6, TC[7:4]=0xB
        eth_ipv6[15] = 0x80; // TC[3:0]=0x8 => TC=0xB8 (DSCP=46 EF)

        let tid = crate::rate_ctrl::classify_eth_wmm_tid(&eth_ipv6);
        assert_eq!(tid, 6);

        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let tk = [0x11u8; 16];
        let mut mpdu = [0u8; 256];
        let len = eth_to_80211_data_tid(&mut mpdu, &eth_ipv6, bssid, 10, tid, Some((&tk, 0, 1)))
            .expect("qos data tid6");
        assert!(len > 34);
        assert_eq!(mpdu[0] & 0xF0, 0x80); // QoS Data subtype
        assert_eq!(mpdu[24] & 0x07, 6); // TID 6 in QoS Control byte 0

        // SoftAP beacon with HT Capabilities (Tag 45), HT Operation (Tag 61), and WMM Parameter IE.
        let mut bcn = [0u8; 256];
        let bcn_len = build_beacon_ht_wmm(
            &bssid,
            b"ESP32-HT40",
            6,
            100,
            1000,
            1,
            true,
            crate::phy_bridge::HtSecondaryOffset::Above,
            &mut bcn,
        )
        .expect("beacon ht wmm");
        let info = parse_beacon_or_probe_resp(&bcn[..bcn_len], -40).expect("parse beacon");
        assert!(info.ht_capable);
        assert!(info.ht_40mhz);
        assert_eq!(
            info.ht_sec_offset,
            crate::phy_bridge::HtSecondaryOffset::Above
        );
    }

    #[test]
    fn test_audit_frames_remediations() {
        // LOGIC-247: DataKey Debug redacts key bytes and PartialEq compares accurately.
        let k1 = [0xABu8; 16];
        let k2 = [0xCDu8; 16];
        let dk1 = DataKey {
            key: &k1,
            key_id: 0,
        };
        let dk1_copy = DataKey {
            key: &k1,
            key_id: 0,
        };
        let dk2 = DataKey {
            key: &k2,
            key_id: 0,
        };
        assert_eq!(dk1, dk1_copy);
        assert_ne!(dk1, dk2);
        struct FmtBuf {
            buf: [u8; 128],
            len: usize,
        }
        impl fmt::Write for FmtBuf {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let n = bytes.len().min(self.buf.len() - self.len);
                self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
                self.len += n;
                Ok(())
            }
        }
        let mut fb = FmtBuf {
            buf: [0u8; 128],
            len: 0,
        };
        let _ = fmt::Write::write_fmt(&mut fb, format_args!("{dk1:?}"));
        let dbg = core::str::from_utf8(&fb.buf[..fb.len]).expect("utf8");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("171"));

        // LOGIC-142: encrypt/decrypt_protected_mgmt_ccmp error mapping, frame-type and key_id checks.
        let mut hdr = [0u8; 24];
        hdr[0] = 0xC0; // Mgmt Deauth
        hdr[1] = 0x40; // Protected
        let mut mpdu = [0u8; 96];
        assert_eq!(
            encrypt_protected_mgmt_ccmp(&k1, 0, &hdr, &[3, 0], &mut mpdu),
            Err(FrameError::InvalidPacketNumber)
        );
        let enc_len =
            encrypt_protected_mgmt_ccmp(&k1, 1, &hdr, &[3, 0], &mut mpdu).expect("encrypt mgmt");
        let mut plain = [0u8; 32];
        assert_eq!(
            decrypt_protected_mgmt_ccmp(&k2, &mpdu[..enc_len], &mut plain),
            Err(FrameError::InvalidCrcOrMic)
        );
        // Non-zero key_id rejected with KeyIdMismatch.
        let mut mpdu_kid1 = [0u8; 96];
        let kid1_len = ccmp_encrypt_mpdu(&k1, 1, 1, &hdr, &[3, 0], &mut mpdu_kid1).expect("enc");
        assert_eq!(
            decrypt_protected_mgmt_ccmp(&k1, &mpdu_kid1[..kid1_len], &mut plain),
            Err(FrameError::KeyIdMismatch)
        );
        // Non-Mgmt frame type rejected with UnsupportedSubtype.
        let mut data_hdr = hdr;
        data_hdr[0] = 0x08;
        let mut data_mpdu = [0u8; 96];
        let data_len =
            ccmp_encrypt_mpdu(&k1, 0, 1, &data_hdr, &[3, 0], &mut data_mpdu).expect("enc data");
        assert_eq!(
            decrypt_protected_mgmt_ccmp(&k1, &data_mpdu[..data_len], &mut plain),
            Err(FrameError::UnsupportedSubtype)
        );

        // LOGIC-249: BlockAck / BAR protocol version & variant checks.
        let mut ba = [0u8; 28];
        ba[0] = 0x94; // Control, Subtype 9 (BA), Ver 0
        ba[16..18].copy_from_slice(&0x0004u16.to_le_bytes()); // Compressed BA
        assert!(parse_compressed_block_ack(&ba).is_ok());
        ba[0] = 0x95; // Protocol version 1
        assert_eq!(
            parse_compressed_block_ack(&ba),
            Err(FrameError::MalformedHeader)
        );
        ba[0] = 0x94;
        ba[16..18].copy_from_slice(&0x000Cu16.to_le_bytes()); // GCR BA variant
        assert_eq!(
            parse_compressed_block_ack(&ba),
            Err(FrameError::UnsupportedSubtype)
        );

        let mut bar = [0u8; 20];
        bar[0] = 0x84; // Control, Subtype 8 (BAR), Ver 0
        bar[16..18].copy_from_slice(&0x0004u16.to_le_bytes()); // Compressed BAR
        assert!(parse_bar(&bar).is_ok());
        bar[0] = 0x86; // Ver 2
        assert_eq!(parse_bar(&bar), Err(FrameError::MalformedHeader));
        bar[0] = 0x84;
        bar[16..18].copy_from_slice(&0x0006u16.to_le_bytes()); // Multi-TID BAR
        assert_eq!(parse_bar(&bar), Err(FrameError::UnsupportedSubtype));

        // LOGIC-250: parse_tim_ie rejects dtim_period == 0.
        let zero_dtim = [5u8, 4, 0, 0, 0, 0];
        assert_eq!(parse_tim_ie(&zero_dtim, 1), None);

        // LOGIC-251: build_assoc_resp_with_ie does not mutate `out` on BufferTooSmall.
        let da = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut short_out = [0x5Au8; ASSOC_RESP_BASE_LEN + 2];
        assert_eq!(
            build_assoc_resp_with_ie(&da, &bssid, 1, 0, 1, &[0xDD, 2, 1, 2], &mut short_out),
            Err(FrameError::BufferTooSmall)
        );
        assert!(short_out.iter().all(|&b| b == 0x5A));

        // LOGIC-037: parse_reassoc_req preserves RSN IE and OWE DH IE.
        let mut reassoc_payload = [0u8; 96];
        let mut pos = 10usize;
        reassoc_payload[pos] = 0; // SSID
        reassoc_payload[pos + 1] = 4;
        reassoc_payload[pos + 2..pos + 6].copy_from_slice(b"Test");
        pos += 6;
        reassoc_payload[pos] = 48; // RSN IE
        reassoc_payload[pos + 1] = 4;
        reassoc_payload[pos + 2..pos + 6].copy_from_slice(&[1, 0, 0, 0]);
        pos += 6;
        let dh_len = esp32_cam_wpa2::ie::build_owe_dh_ie(
            SAE_GROUP_P256,
            &[0x11u8; 32],
            &mut reassoc_payload[pos..],
        )
        .expect("owe dh");
        pos += dh_len;
        let parsed = parse_reassoc_req(&reassoc_payload[..pos]).expect("parse reassoc");
        assert_eq!(parsed.ssid, b"Test");
        assert_eq!(parsed.rsn_ie, Some(&[48, 4, 1, 0, 0, 0][..]));
        assert_eq!(parsed.owe_dh_pubkey, Some(&[0x11u8; 32][..]));

        // LOGIC-248: first-wins for duplicate HT Op (Tag 61) and RSNXE (Tag 244).
        let mut bcn = [0u8; 256];
        let mut b_len = build_beacon_with_tim(
            &bssid,
            b"FirstWins",
            6,
            100,
            1000,
            1,
            0,
            2,
            false,
            0,
            &mut bcn,
        )
        .expect("bcn");
        // First HT Op: ch=6, Above (1) + 40MHz (4) = 5
        bcn[b_len..b_len + 4].copy_from_slice(&[61, 2, 6, 0x05]);
        b_len += 4;
        // Duplicate HT Op: ch=11, Below (3)
        bcn[b_len..b_len + 4].copy_from_slice(&[61, 2, 11, 0x03]);
        b_len += 4;
        // First RSNXE: H2E set
        bcn[b_len..b_len + 3].copy_from_slice(&[244, 1, RSNXE_CAPA_SAE_H2E]);
        b_len += 3;
        // Duplicate RSNXE: H2E clear
        bcn[b_len..b_len + 3].copy_from_slice(&[244, 1, 0x00]);
        b_len += 3;
        let binfo = parse_beacon_or_probe_resp(&bcn[..b_len], -40).expect("parse bcn");
        assert_eq!(
            binfo.ht_sec_offset,
            crate::phy_bridge::HtSecondaryOffset::Above
        );
        assert!(binfo.has_h2e);
    }

    #[test]
    fn test_logic_021_action_body_parsers() {
        let addba_req = [3, 0, 0x05, 0x02, 0x04, 0x0A, 0x00, 0x50, 0x01];
        assert_eq!(
            parse_addba_req_body(&addba_req),
            Ok((0x05, 0x0402, 10, 0x015))
        );
        assert_eq!(
            parse_addba_req_body(&addba_req[..8]),
            Err(FrameError::MalformedHeader)
        );
        assert_eq!(
            parse_addba_req_body(&[3, 1, 0, 0, 0, 0, 0, 0, 0]),
            Err(FrameError::UnsupportedSubtype)
        );

        let addba_resp = [3, 1, 0x09, 0x00, 0x00, 0x0C, 0x02, 0x08, 0x00];
        assert_eq!(parse_addba_resp_body(&addba_resp), Ok((0x09, 0, 0x020C, 8)));
        assert_eq!(
            parse_addba_resp_body(&addba_resp[..8]),
            Err(FrameError::MalformedHeader)
        );

        let delba = [3, 2, 0x00, 0x38, 0x25, 0x00];
        assert_eq!(parse_delba_body(&delba), Ok((3, true, 37)));
        assert_eq!(
            parse_delba_body(&delba[..5]),
            Err(FrameError::MalformedHeader)
        );
    }

    #[test]
    fn test_rx_sw_ccmp_inplace_wipes_out_eth_on_post_decrypt_errors() {
        let tk = [0x33u8; 16];
        let bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let src_mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

        let mut hdr = [0u8; 26];
        hdr[0] = 0x88;
        hdr[1] = 0x42; // Protected=1, FromDS=1
        hdr[4..10].copy_from_slice(&sta_mac);
        hdr[10..16].copy_from_slice(&bssid);
        hdr[16..22].copy_from_slice(&src_mac);
        hdr[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());

        // 1. Key ID mismatch on unicast (key_id=1 encrypted, unicast expects 0).
        let good_llc = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
        let secret_body = [0x5Au8; 64];
        let mut mpdu = [0u8; 256];
        let len =
            ccmp_encrypt_mpdu_split(&tk, 1, 1, &hdr, &good_llc, &secret_body, &mut mpdu).unwrap();
        let ctx = RxDataContext {
            ptk: Some(&tk),
            gtk: None,
            expected_bssid: &bssid,
            sta_mac: &sta_mac,
            bss_protected: true,
            hw_ccmp_decrypted: false,
        };
        let mut scratch = [0u8; 256];
        let mut out_eth = [0xFFu8; 256];
        assert_eq!(
            rx_80211_data_to_eth_ext(&mpdu[..len], &mut scratch, &mut out_eth, &ctx),
            Err(FrameError::KeyIdMismatch)
        );
        assert!(out_eth[6..6 + 8 + secret_body.len()]
            .iter()
            .all(|&b| b == 0));

        // 2. Invalid LLC/SNAP prefix after valid MIC decryption.
        let bad_llc = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x08, 0x00];
        let len2 =
            ccmp_encrypt_mpdu_split(&tk, 0, 2, &hdr, &bad_llc, &secret_body, &mut mpdu).unwrap();
        out_eth.fill(0xEE);
        assert_eq!(
            rx_80211_data_to_eth_ext(&mpdu[..len2], &mut scratch, &mut out_eth, &ctx),
            Err(FrameError::InvalidPayload)
        );
        assert!(out_eth[6..6 + 8 + secret_body.len()]
            .iter()
            .all(|&b| b == 0));
    }
}
