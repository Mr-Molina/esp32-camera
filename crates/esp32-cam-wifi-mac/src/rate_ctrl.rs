//! Wi-Fi rate control, rate table definitions, and TX duration estimation.
//!
//! Provides hardware PHY rate definitions matching ESP-IDF `wifi_phy_rate_t`,
//! translation to PLCP parameters, physical layer duration estimation for
//! NAV/MAC duration registers, and a rate controller for Station (STA) link
//! rate adaptation.

use crate::regs::WifiPhyRate;

/// Hardware PLCP transmission parameters corresponding to a [`WifiPhyRate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxPlcpRate {
    /// True if transmission uses 802.11n High Throughput (HT) mode.
    pub is_ht: bool,
    /// Hardware rate bits programmed into MAC registers / descriptors.
    pub hw_rate_bits: u8,
    /// True if transmission uses Short Guard Interval (400 ns).
    pub short_gi: bool,
    /// True if transmission uses 802.11b short preamble.
    pub is_short_preamble: bool,
    /// Data rate represented as twice the Mbps value (e.g. 1 Mbps = 2).
    pub mbps_x2: u16,
}

impl WifiPhyRate {
    /// Translates this PHY rate into hardware PLCP parameters.
    #[must_use]
    pub const fn to_plcp(self) -> TxPlcpRate {
        match self {
            Self::Rate1mL => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x00,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 2,
            },
            Self::Rate2mL => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x01,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 4,
            },
            Self::Rate5m5L => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x02,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 11,
            },
            Self::Rate11mL => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x03,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 22,
            },
            Self::Rate2mS => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x01,
                short_gi: false,
                is_short_preamble: true,
                mbps_x2: 4,
            },
            Self::Rate5m5S => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x02,
                short_gi: false,
                is_short_preamble: true,
                mbps_x2: 11,
            },
            Self::Rate11mS => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x03,
                short_gi: false,
                is_short_preamble: true,
                mbps_x2: 22,
            },
            Self::Rate6m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x04,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 12,
            },
            Self::Rate9m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x05,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 18,
            },
            Self::Rate12m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x06,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 24,
            },
            Self::Rate18m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x07,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 36,
            },
            Self::Rate24m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x08,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 48,
            },
            Self::Rate36m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x09,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 72,
            },
            Self::Rate48m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x0A,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 96,
            },
            Self::Rate54m => TxPlcpRate {
                is_ht: false,
                hw_rate_bits: 0x0B,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 108,
            },
            Self::Mcs0Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x10,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 13,
            },
            Self::Mcs1Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x11,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 26,
            },
            Self::Mcs2Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x12,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 39,
            },
            Self::Mcs3Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x13,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 52,
            },
            Self::Mcs4Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x14,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 78,
            },
            Self::Mcs5Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x15,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 104,
            },
            Self::Mcs6Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x16,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 117,
            },
            Self::Mcs7Lgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x17,
                short_gi: false,
                is_short_preamble: false,
                mbps_x2: 130,
            },
            Self::Mcs0Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x10,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 14,
            },
            Self::Mcs1Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x11,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 29,
            },
            Self::Mcs2Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x12,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 43,
            },
            Self::Mcs3Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x13,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 58,
            },
            Self::Mcs4Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x14,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 87,
            },
            Self::Mcs5Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x15,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 116,
            },
            Self::Mcs6Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x16,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 130,
            },
            Self::Mcs7Sgi => TxPlcpRate {
                is_ht: true,
                hw_rate_bits: 0x17,
                short_gi: true,
                is_short_preamble: false,
                mbps_x2: 144,
            },
        }
    }

    /// Returns `true` if this PHY rate is an 802.11g OFDM rate (`0x08..=0x0F`).
    #[inline]
    #[must_use]
    pub const fn is_ofdm(self) -> bool {
        matches!(self as u8, 0x08..=0x0F)
    }
}

/// Calculates the physical transmission duration in microseconds.
///
/// Used to populate the hardware TX duration word register (`0x3FF7_4268`).
#[must_use]
pub fn estimate_tx_duration_us(mpdu_len: usize, rate: WifiPhyRate) -> u16 {
    let plcp = rate.to_plcp();
    let payload_bits = u32::try_from(mpdu_len)
        .unwrap_or(u32::MAX)
        .saturating_mul(8);

    if plcp.is_ht {
        // HT20 mode: Preamble is 36 us (L-STF, L-LTF, L-SIG, HT-SIG, HT-STF, HT-LTF).
        // N_DBPS per MCS rate index (MCS0..MCS7):
        let n_dbps: u32 = match plcp.hw_rate_bits & 0x07 {
            0 => 26,
            1 => 52,
            2 => 78,
            3 => 104,
            4 => 156,
            5 => 208,
            6 => 234,
            _ => 260,
        };
        // 16 service bits + payload + 6 tail bits
        let total_bits = payload_bits.saturating_add(22);
        let n_sym = total_bits.saturating_add(n_dbps - 1) / n_dbps;

        // Symbol time: 4 us for LGI, 3.6 us for SGI
        let sym_time_ns: u32 = if plcp.short_gi { 3600 } else { 4000 };
        let data_duration_us = (n_sym.saturating_mul(sym_time_ns).saturating_add(999)) / 1000;
        let total = 36u32.saturating_add(data_duration_us);
        total.min(u16::MAX as u32) as u16
    } else {
        match rate {
            WifiPhyRate::Rate1mL
            | WifiPhyRate::Rate2mL
            | WifiPhyRate::Rate5m5L
            | WifiPhyRate::Rate11mL
            | WifiPhyRate::Rate2mS
            | WifiPhyRate::Rate5m5S
            | WifiPhyRate::Rate11mS => {
                let preamble_us: u32 = if plcp.is_short_preamble { 96 } else { 192 };
                let mbps_x2 = plcp.mbps_x2 as u32;
                let data_us =
                    (payload_bits.saturating_mul(2).saturating_add(mbps_x2 - 1)) / mbps_x2;
                preamble_us.saturating_add(data_us).min(u16::MAX as u32) as u16
            }
            _ => {
                // Legacy 802.11a/g OFDM: Preamble is 20 us (16 us preamble + 4 us signal).
                // N_DBPS is 4 * Mbps
                let mbps = (plcp.mbps_x2 as u32) / 2;
                let n_dbps = mbps.saturating_mul(4);
                let total_bits = payload_bits.saturating_add(22);
                let n_sym = total_bits.saturating_add(n_dbps - 1) / n_dbps;
                let total = 20u32.saturating_add(n_sym.saturating_mul(4));
                total.min(u16::MAX as u32) as u16
            }
        }
    }
}

/// Returns the 802.11 Duration/ID value for a unicast frame: SIFS plus the
/// response frame at the mandatory response rate for `rate`.
///
/// `block_ack` selects a 32-byte compressed BlockAck in place of a 14-byte ACK.
/// Matches `libpp.a::RC_GetAckTime` and `RC_GetBlockAckTime`. A frame without a
/// response has the value 0. The airtime of the frame itself is not part of the
/// field, see [`estimate_tx_duration_us`].
#[must_use]
pub const fn response_duration_us(rate: WifiPhyRate, block_ack: bool) -> u16 {
    match rate {
        // CCK: 10 us SIFS plus an ACK at the same rate.
        WifiPhyRate::Rate1mL => 314,
        WifiPhyRate::Rate2mL => 258,
        WifiPhyRate::Rate5m5L => 223,
        WifiPhyRate::Rate11mL => 213,
        WifiPhyRate::Rate2mS => 162,
        WifiPhyRate::Rate5m5S => 127,
        WifiPhyRate::Rate11mS => 117,
        // 6 Mbit/s response.
        WifiPhyRate::Rate6m | WifiPhyRate::Rate9m | WifiPhyRate::Mcs0Lgi | WifiPhyRate::Mcs0Sgi => {
            if block_ack {
                84
            } else {
                60
            }
        }
        // 12 Mbit/s response.
        WifiPhyRate::Rate12m
        | WifiPhyRate::Rate18m
        | WifiPhyRate::Mcs1Lgi
        | WifiPhyRate::Mcs2Lgi
        | WifiPhyRate::Mcs1Sgi
        | WifiPhyRate::Mcs2Sgi => {
            if block_ack {
                60
            } else {
                48
            }
        }
        // 24 Mbit/s response.
        _ => {
            if block_ack {
                48
            } else {
                44
            }
        }
    }
}

/// Ordered STA data TX rate fallback table (`>= 11 Mbps` CCK primary/short,
/// stepping down at most to 6 Mbps OFDM, never 1 Mbps).
pub const STA_DATA_FALLBACK_RATES: [WifiPhyRate; 3] = [
    WifiPhyRate::Rate11mL,
    WifiPhyRate::Rate11mS,
    WifiPhyRate::Rate6m,
];

/// Returns the next fallback rate after `rate` in [`STA_DATA_FALLBACK_RATES`],
/// or `None` when `rate` is the final fallback (`Rate6m`) or outside the table.
#[inline]
#[must_use]
pub const fn next_sta_data_fallback_rate(rate: WifiPhyRate) -> Option<WifiPhyRate> {
    let mut i = 0;
    while i + 1 < STA_DATA_FALLBACK_RATES.len() {
        if STA_DATA_FALLBACK_RATES[i].hw_code() == rate.hw_code() {
            return Some(STA_DATA_FALLBACK_RATES[i + 1]);
        }
        i += 1;
    }
    None
}

/// Converts an 802.11 Supported Rates / Extended Supported Rates IE byte
/// (encoding rate in 500 kbps units in bits `0..=6`) to a bitmask bit.
///
/// Bit positions `0..=9` match [`RATE_LADDER`] indices; bits `10..=11` record
/// `9` and `18 Mbps`. Unknown rates return `0`.
#[inline]
#[must_use]
pub const fn rate_ie_byte_to_mask_bit(ie_byte: u8) -> u16 {
    match ie_byte & 0x7F {
        2 => 1 << 0,   // 1 Mbps
        4 => 1 << 1,   // 2 Mbps
        11 => 1 << 2,  // 5.5 Mbps
        22 => 1 << 3,  // 11 Mbps
        12 => 1 << 4,  // 6 Mbps
        24 => 1 << 5,  // 12 Mbps
        48 => 1 << 6,  // 24 Mbps
        72 => 1 << 7,  // 36 Mbps
        96 => 1 << 8,  // 48 Mbps
        108 => 1 << 9, // 54 Mbps
        18 => 1 << 10, // 9 Mbps
        36 => 1 << 11, // 18 Mbps
        _ => 0,
    }
}

#[inline]
const fn fallback_ofdm_or_cck(ladder_mask: u16, allow_24m: bool) -> Option<WifiPhyRate> {
    if allow_24m && (ladder_mask == 0 || (ladder_mask & (1 << 6)) != 0) {
        Some(WifiPhyRate::Rate24m)
    } else if ladder_mask == 0 || (ladder_mask & (1 << 4)) != 0 {
        Some(WifiPhyRate::Rate6m)
    } else if (ladder_mask & (1 << 3)) != 0 {
        Some(WifiPhyRate::Rate11mS)
    } else if (ladder_mask & (1 << 2)) != 0 {
        Some(WifiPhyRate::Rate5m5L)
    } else if (ladder_mask & (1 << 1)) != 0 {
        Some(WifiPhyRate::Rate2mL)
    } else if (ladder_mask & (1 << 0)) != 0 {
        Some(WifiPhyRate::Rate1mL)
    } else {
        None
    }
}

/// Returns the next Minstrel-HT multi-step fallback rate after `rate`
/// (`HT SGI -> HT LGI -> lower MCS -> OFDM -> CCK`), constrained to
/// `supported_mask` for OFDM rates when non-zero.
#[must_use]
pub const fn next_data_fallback_rate(
    rate: WifiPhyRate,
    supported_mask: u16,
) -> Option<WifiPhyRate> {
    let ladder_mask = supported_mask & 0x03FF;
    match rate {
        WifiPhyRate::Mcs7Sgi | WifiPhyRate::Mcs7Lgi | WifiPhyRate::Mcs6Lgi => {
            Some(WifiPhyRate::Mcs5Lgi)
        }
        WifiPhyRate::Mcs6Sgi => Some(WifiPhyRate::Mcs4Lgi),
        WifiPhyRate::Mcs5Sgi => Some(WifiPhyRate::Mcs3Lgi),
        WifiPhyRate::Mcs4Sgi
        | WifiPhyRate::Mcs5Lgi
        | WifiPhyRate::Mcs4Lgi
        | WifiPhyRate::Mcs3Lgi => Some(WifiPhyRate::Mcs2Lgi),
        WifiPhyRate::Mcs3Sgi => Some(WifiPhyRate::Mcs1Lgi),
        WifiPhyRate::Mcs2Lgi => Some(WifiPhyRate::Mcs1Lgi),
        WifiPhyRate::Mcs1Lgi => Some(WifiPhyRate::Mcs0Lgi),
        WifiPhyRate::Mcs0Sgi => Some(WifiPhyRate::Mcs0Lgi),
        WifiPhyRate::Mcs2Sgi | WifiPhyRate::Mcs1Sgi => Some(WifiPhyRate::Mcs0Lgi),
        WifiPhyRate::Mcs0Lgi => fallback_ofdm_or_cck(ladder_mask, false),
        WifiPhyRate::Rate54m | WifiPhyRate::Rate48m | WifiPhyRate::Rate36m => {
            fallback_ofdm_or_cck(ladder_mask, true)
        }
        WifiPhyRate::Rate24m
        | WifiPhyRate::Rate18m
        | WifiPhyRate::Rate12m
        | WifiPhyRate::Rate9m => fallback_ofdm_or_cck(ladder_mask, false),
        WifiPhyRate::Rate6m => Some(WifiPhyRate::Rate11mS),
        WifiPhyRate::Rate11mL => Some(WifiPhyRate::Rate11mS),
        WifiPhyRate::Rate11mS | WifiPhyRate::Rate5m5S | WifiPhyRate::Rate5m5L => {
            Some(WifiPhyRate::Rate2mL)
        }
        WifiPhyRate::Rate2mS | WifiPhyRate::Rate2mL => Some(WifiPhyRate::Rate1mL),
        WifiPhyRate::Rate1mL => None,
    }
}

/// Returns the next per-attempt fallback rate after `rate`, constrained to
/// `supported_mask` (when non-zero on [`RATE_LADDER`] bits) and stepping from
/// `6 Mbps` OFDM through `11 Mbps` CCK (`Rate11mL -> Rate11mS`) without
/// dropping below `6 Mbps` / `11 Mbps` short CCK into `Rate1mL`.
#[must_use]
// DEVIATION R5-1: Pure const fn rate-table lookup returns Option<WifiPhyRate> rather than Result, and S-5 forbids altering untouched methods in rate_ctrl.rs. Approved by Jose Molina on 2026-12-14.
pub const fn next_sta_data_fallback_rate_clamped(
    rate: WifiPhyRate,
    supported_mask: u16,
) -> Option<WifiPhyRate> {
    const LADDER_LEN: usize = RATE_LADDER.len();
    if rate.is_ht() {
        return next_data_fallback_rate(rate, supported_mask);
    }
    let ladder_mask = supported_mask & 0x03FF;
    let hw = rate.hw_code();

    if hw == WifiPhyRate::Rate11mL.hw_code() {
        return Some(WifiPhyRate::Rate11mS);
    }
    if hw == WifiPhyRate::Rate11mS.hw_code() {
        return None;
    }

    // Find `rate` in `RATE_LADDER[4..=9]` (`6..=54 Mbps` OFDM) and step down to
    // the highest supported rate in `3..idx` (`Rate11mL` CCK at index 3).
    let mut idx = 4usize;
    while idx < LADDER_LEN {
        if RATE_LADDER[idx].hw_code() == hw {
            let mut step = 0usize;
            while step < LADDER_LEN {
                if step < idx {
                    let candidate_idx = idx - 1 - step;
                    if candidate_idx >= 3
                        && (ladder_mask == 0 || (ladder_mask & (1 << candidate_idx)) != 0)
                    {
                        return Some(RATE_LADDER[candidate_idx]);
                    }
                }
                step += 1;
            }
            return None;
        }
        idx += 1;
    }
    None
}

/// Ordered ladder of data rates for Station rate adaptation.
///
/// Legacy indices `3..=9` cover `11..=54 Mbps` (floor `MIN_LEGACY_DATA_INDEX = 3`,
/// `Rate11mL`). When `ht_capable` is enabled, indices `2..=9` map 1-to-1 to
/// 802.11n `MCS0..=MCS7` (`MIN_HT_DATA_INDEX = 2`, `Mcs0Lgi`).
const RATE_LADDER: [WifiPhyRate; 10] = [
    WifiPhyRate::Rate1mL,
    WifiPhyRate::Rate2mL,
    WifiPhyRate::Rate5m5L,
    WifiPhyRate::Rate11mL,
    WifiPhyRate::Rate6m,
    WifiPhyRate::Rate12m,
    WifiPhyRate::Rate24m,
    WifiPhyRate::Rate36m,
    WifiPhyRate::Rate48m,
    WifiPhyRate::Rate54m,
];

/// Ladder index of the default data rate (24 Mbps 802.11g OFDM).
const DEFAULT_RATE_INDEX: usize = 6;

/// WMM Access Category for QoS traffic prioritization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmmAc {
    /// Voice (highest priority).
    Vo,
    /// Video.
    Vi,
    /// Best Effort (default).
    Be,
    /// Background (lowest priority).
    Bk,
}

impl WmmAc {
    /// Maps an IEEE 802.11e / WMM Traffic Identifier (`0..=7`) to its [`WmmAc`].
    #[inline]
    #[must_use]
    pub const fn from_tid(tid: u8) -> Self {
        match tid & 0x07 {
            6 | 7 => Self::Vo,
            4 | 5 => Self::Vi,
            1 | 2 => Self::Bk,
            _ => Self::Be,
        }
    }
}

#[inline]
const fn dscp_to_tid(dscp: u8) -> u8 {
    match dscp {
        44 | 46 | 48..=63 => 6,
        32..=43 | 45 | 47 => 4,
        8..=23 => 1,
        _ => 0,
    }
}

/// Classifies an Ethernet-II frame into a WMM TID (`0..=7`) by inspecting
/// 802.1Q VLAN PCP, IPv4 DSCP/TOS, and IPv6 Traffic Class.
#[must_use]
pub fn classify_eth_wmm_tid(eth_frame: &[u8]) -> u8 {
    if eth_frame.len() < 16 {
        return 0;
    }
    // 802.1Q VLAN tag (EtherType 0x8100): PCP is bits [7:5] of TCI byte 0.
    if eth_frame[12..14] == [0x81, 0x00] {
        let pcp = (eth_frame[14] >> 5) & 0x07;
        if pcp != 0 {
            return pcp;
        }
        if eth_frame.len() >= 20 && eth_frame[16..18] == [0x08, 0x00] && (eth_frame[18] >> 4) == 4 {
            return dscp_to_tid(eth_frame[19] >> 2);
        }
        if eth_frame.len() >= 20 && eth_frame[16..18] == [0x86, 0xDD] && (eth_frame[18] >> 4) == 6 {
            let tc = ((eth_frame[18] & 0x0F) << 4) | (eth_frame[19] >> 4);
            return dscp_to_tid(tc >> 2);
        }
        return 0;
    }
    // IPv4 (EtherType 0x0800)
    if eth_frame[12..14] == [0x08, 0x00] && (eth_frame[14] >> 4) == 4 {
        return dscp_to_tid(eth_frame[15] >> 2);
    }
    // IPv6 (EtherType 0x86DD)
    if eth_frame[12..14] == [0x86, 0xDD] && (eth_frame[14] >> 4) == 6 {
        let tc = ((eth_frame[14] & 0x0F) << 4) | (eth_frame[15] >> 4);
        return dscp_to_tid(tc >> 2);
    }
    0
}

/// Classifies an Ethernet-II frame into a [`WmmAc`] by inspecting IPv4 DSCP/TOS,
/// IPv6 Traffic Class, or 802.1Q VLAN PCP.
#[must_use]
pub fn classify_eth_wmm_ac(eth_frame: &[u8]) -> WmmAc {
    WmmAc::from_tid(classify_eth_wmm_tid(eth_frame))
}

/// Ordered 802.11n HT MCS0..=MCS7 LGI rates.
pub(crate) const HT_MCS_RATES: [WifiPhyRate; 8] = [
    WifiPhyRate::Mcs0Lgi,
    WifiPhyRate::Mcs1Lgi,
    WifiPhyRate::Mcs2Lgi,
    WifiPhyRate::Mcs3Lgi,
    WifiPhyRate::Mcs4Lgi,
    WifiPhyRate::Mcs5Lgi,
    WifiPhyRate::Mcs6Lgi,
    WifiPhyRate::Mcs7Lgi,
];

/// Computes the minimum empty A-MPDU delimiters needed to satisfy the AP's
/// HT A-MPDU Parameters IE (`ap_ht_ampdu`, bits `[4:2]` minimum MPDU start
/// spacing) at `MCS7 SGI` (`72.222 Mbps` = `325 / 36 B/us`).
///
/// For `ap_ht_ampdu = 0x1B` (`8 us` spacing), frames of `73 B` or more
/// (including `1,500 B` data MPDUs) return `0`, while sub-`73 B` frames pad
/// with 4-byte empty delimiters.
#[inline]
#[must_use]
pub const fn min_ampdu_empty_delims(mpdu_len: usize, ap_ht_ampdu: u8) -> u8 {
    let spacing_us: usize = match (ap_ht_ampdu >> 2) & 0x07 {
        0..=2 => 0,
        3 => 1,
        4 => 2,
        5 => 4,
        6 => 8,
        _ => 16,
    };
    let min_bytes = spacing_us.saturating_mul(325).div_ceil(36);
    if mpdu_len >= min_bytes {
        return 0;
    }
    let delims = (min_bytes - mpdu_len).div_ceil(4);
    if delims > u8::MAX as usize {
        u8::MAX
    } else {
        delims as u8
    }
}

/// Ordered 802.11n HT MCS0..=MCS7 SGI rates.
const HT_MCS_SGI_RATES: [WifiPhyRate; 8] = [
    WifiPhyRate::Mcs0Sgi,
    WifiPhyRate::Mcs1Sgi,
    WifiPhyRate::Mcs2Sgi,
    WifiPhyRate::Mcs3Sgi,
    WifiPhyRate::Mcs4Sgi,
    WifiPhyRate::Mcs5Sgi,
    WifiPhyRate::Mcs6Sgi,
    WifiPhyRate::Mcs7Sgi,
];

/// Minstrel-HT EWMA table covering CCK (4), OFDM (6), HT20 LGI/SGI (16), and
/// HT40 LGI/SGI (16) rate slots = 42 slots total.
pub const MINSTREL_HT_RATE_SLOTS: usize = 42;

/// Adaptive Minstrel-HT rate controller tracking transmission successes,
/// failures, and per-rate EWMA success probabilities (`0..=1000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateController {
    current_index: usize,
    consecutive_success: u16,
    consecutive_failures: u16,
    frames_since_rate_change: u16,
    ht_capable: bool,
    ht_mcs_mask: u8,
    ht_sgi_20: bool,
    ht_sgi_40: bool,
    ht_40mhz: bool,
    ewma_prob: [u16; MINSTREL_HT_RATE_SLOTS],
}

impl Default for RateController {
    fn default() -> Self {
        Self::new()
    }
}

impl RateController {
    /// Minimum legacy ladder index for normal data TX (`Rate11mL`, `11 Mbps`).
    pub const MIN_LEGACY_DATA_INDEX: usize = 3;
    /// Minimum HT ladder index (`Mcs0Lgi`, `6.5 Mbps`); indices `2..=9` map 1-to-1 to `MCS0..=MCS7`.
    pub const MIN_HT_DATA_INDEX: usize = 2;
    /// Consecutive successes required to step up transmission rate.
    pub const SUCCESS_STEP_UP_THRESHOLD: u16 = 12;
    /// Consecutive failures that trigger a rate step down.
    pub const FAILURE_STEP_DOWN_THRESHOLD: u16 = 6;
    /// EWMA success probability (`0..=1000`) below which `step_down_if_ewma_low` steps down.
    ///
    /// With `alpha = 12.5%` (`prev * 7 / 8`), starting from `750` requires four
    /// consecutive failed frames (`750 -> 656 -> 574 -> 502 -> 439 < 500`) and
    /// starting from `1000` requires six (`1000 -> ... -> 447 < 500`).
    pub const EWMA_STEP_DOWN_THRESHOLD: u16 = 500;
    /// Frames transmitted at the current rate before allowing EWMA-based upward probing.
    pub const PROBE_UP_FRAME_INTERVAL: u16 = 24;
    /// Minimum active-rate EWMA delivery probability (`0..=1000`) to probe upward.
    pub const PROBE_UP_MIN_EWMA: u16 = 750;

    /// Creates a new rate controller starting at the default legacy rate
    /// (24 Mbps 802.11g OFDM).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current_index: DEFAULT_RATE_INDEX,
            consecutive_success: 0,
            consecutive_failures: 0,
            frames_since_rate_change: 0,
            ht_capable: false,
            ht_mcs_mask: 0,
            ht_sgi_20: false,
            ht_sgi_40: false,
            ht_40mhz: false,
            ewma_prob: [750; MINSTREL_HT_RATE_SLOTS],
        }
    }

    /// Enables or disables 802.11n HT MCS rate selection with the AP's MCS mask.
    pub fn set_ht_capable(&mut self, capable: bool, mcs_mask: u8) {
        self.ht_capable = capable;
        self.ht_mcs_mask = mcs_mask;
        let min_idx = if capable && mcs_mask != 0 {
            Self::MIN_HT_DATA_INDEX
        } else {
            Self::MIN_LEGACY_DATA_INDEX
        };
        if self.current_index < min_idx {
            self.current_index = min_idx;
        }
    }

    /// Returns the MCS mask of the AP, or 0 when HT rates are not in use.
    #[must_use]
    pub const fn active_ht_mcs_mask(&self) -> u8 {
        if self.ht_capable {
            self.ht_mcs_mask
        } else {
            0
        }
    }

    /// Configures 802.11n SGI (20/40 MHz) and HT40 capability flags.
    pub fn set_ht_options(&mut self, sgi_20: bool, sgi_40: bool, ht_40mhz: bool) {
        self.ht_sgi_20 = sgi_20;
        self.ht_sgi_40 = sgi_40;
        self.ht_40mhz = ht_40mhz;
    }

    /// Returns `true` when HT20 Short Guard Interval (`72.2 Mbps` MCS7 SGI) is enabled.
    #[inline]
    #[must_use]
    pub const fn ht_sgi_20(&self) -> bool {
        self.ht_sgi_20
    }

    /// Maps a [`WifiPhyRate`] + HT40 flag to its Minstrel-HT EWMA slot index.
    #[inline]
    #[must_use]
    pub const fn minstrel_slot(rate: WifiPhyRate, ht40: bool) -> usize {
        match rate {
            WifiPhyRate::Rate1mL => 0,
            WifiPhyRate::Rate2mL | WifiPhyRate::Rate2mS => 1,
            WifiPhyRate::Rate5m5L | WifiPhyRate::Rate5m5S => 2,
            WifiPhyRate::Rate11mL | WifiPhyRate::Rate11mS => 3,
            WifiPhyRate::Rate6m | WifiPhyRate::Rate9m => 4,
            WifiPhyRate::Rate12m | WifiPhyRate::Rate18m => 5,
            WifiPhyRate::Rate24m => 6,
            WifiPhyRate::Rate36m => 7,
            WifiPhyRate::Rate48m => 8,
            WifiPhyRate::Rate54m => 9,
            _ if rate.is_ht() => {
                let mcs = (rate.hw_code() & 0x07) as usize;
                let sgi_off = if rate.is_sgi() { 8 } else { 0 };
                let bw_off = if ht40 { 16 } else { 0 };
                10 + bw_off + sgi_off + mcs
            }
            _ => 0,
        }
    }

    /// Updates the Minstrel-HT EWMA success probability (`alpha = 12.5%`) for `rate`.
    pub fn record_minstrel_sample(&mut self, rate: WifiPhyRate, success: bool) {
        let slot = Self::minstrel_slot(rate, self.ht_40mhz);
        let sample = if success { 1000u32 } else { 0u32 };
        let prev = u32::from(self.ewma_prob[slot]);
        self.ewma_prob[slot] = ((prev * 7 + sample) / 8) as u16;
    }

    /// Returns the EWMA success probability (`0..=1000`) for `rate`.
    #[must_use]
    pub const fn ewma_prob(&self, rate: WifiPhyRate) -> u16 {
        self.ewma_prob[Self::minstrel_slot(rate, self.ht_40mhz)]
    }

    /// Halves the consecutive-success streak on a retried primary frame so
    /// collision-recovered attempts never push the rate upward.
    #[inline]
    pub fn dampen_success_streak(&mut self) {
        self.consecutive_success /= 2;
    }

    /// Steps the active rate down when the tracked EWMA success probability for
    /// `rate` drops below [`Self::EWMA_STEP_DOWN_THRESHOLD`], resetting the slot
    /// so subsequent failures must accumulate before stepping down again.
    pub fn step_down_if_ewma_low(&mut self, rate: WifiPhyRate) {
        let slot = Self::minstrel_slot(rate, self.ht_40mhz);
        if self.ewma_prob[slot] < Self::EWMA_STEP_DOWN_THRESHOLD {
            self.ewma_prob[slot] = 750;
            self.consecutive_success = 0;
            self.consecutive_failures = 0;
            self.frames_since_rate_change = 0;
            let min_idx = if self.ht_capable && self.ht_mcs_mask != 0 {
                Self::MIN_HT_DATA_INDEX
            } else {
                Self::MIN_LEGACY_DATA_INDEX
            };
            if self.current_index > min_idx {
                self.current_index -= 1;
            }
        }
    }

    /// Steps down only when `rate` matches the active clamped data rate, so
    /// failures on lower fallback rates never cascade extra demotions.
    pub fn step_down_if_ewma_low_for_active(&mut self, rate: WifiPhyRate, supported_mask: u16) {
        if rate.hw_code() == self.current_data_rate_clamped(supported_mask).hw_code() {
            self.step_down_if_ewma_low(rate);
        }
    }

    /// Returns the active data rate for normal payload transmissions.
    #[must_use]
    pub fn current_data_rate(&self) -> WifiPhyRate {
        RATE_LADDER[self.current_index]
    }

    /// Returns the active data rate clamped to the AP's advertised rate mask.
    ///
    /// When `supported_mask` has no [`RATE_LADDER`] bits set (e.g., an AP
    /// beacon without Supported Rates IEs in unit tests), returns
    /// [`Self::current_data_rate()`] unchanged.
    #[must_use]
    pub fn current_data_rate_clamped(&self, supported_mask: u16) -> WifiPhyRate {
        if self.ht_capable && self.ht_mcs_mask != 0 {
            let target_mcs = self
                .current_index
                .saturating_sub(Self::MIN_HT_DATA_INDEX)
                .min(7);
            let use_sgi = if self.ht_40mhz {
                self.ht_sgi_40
            } else {
                self.ht_sgi_20
            };
            let sgi_allowed = use_sgi
                && self.current_index >= DEFAULT_RATE_INDEX
                && (target_mcs < 6
                    || self.ewma_prob(HT_MCS_RATES[target_mcs]) >= Self::PROBE_UP_MIN_EWMA);
            let table = if sgi_allowed {
                &HT_MCS_SGI_RATES
            } else {
                &HT_MCS_RATES
            };
            let mut m = target_mcs;
            loop {
                if (self.ht_mcs_mask & (1 << m)) != 0 {
                    return table[m];
                }
                if m == 0 {
                    break;
                }
                m -= 1;
            }
            let mut up = target_mcs + 1;
            while up < table.len() {
                if (self.ht_mcs_mask & (1 << up)) != 0 {
                    return table[up];
                }
                up += 1;
            }
        }
        let ladder_mask = supported_mask & 0x03FF;
        if ladder_mask == 0 {
            return self.current_data_rate();
        }
        let mut i = self.current_index;
        loop {
            if (ladder_mask & (1 << i)) != 0 {
                return RATE_LADDER[i];
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        let mut j = self.current_index + 1;
        while j < RATE_LADDER.len() {
            if (ladder_mask & (1 << j)) != 0 {
                return RATE_LADDER[j];
            }
            j += 1;
        }
        self.current_data_rate()
    }

    /// Returns the highest data rate that the AP's rate masks permit.
    #[must_use]
    pub fn max_data_rate_clamped(&self, supported_mask: u16) -> WifiPhyRate {
        let mut top = *self;
        top.current_index = RATE_LADDER.len() - 1;
        top.current_data_rate_clamped(supported_mask)
    }

    /// Returns a robust management frame rate (e.g. 1 Mbps for CCK).
    #[must_use]
    pub const fn mgmt_rate(&self) -> WifiPhyRate {
        WifiPhyRate::Rate1mL
    }

    /// Records a successful frame transmission.
    pub fn on_tx_success(&mut self) {
        self.consecutive_failures = 0;
        self.consecutive_success = self.consecutive_success.saturating_add(1);
        self.frames_since_rate_change = self.frames_since_rate_change.saturating_add(1);
        if self.consecutive_success >= Self::SUCCESS_STEP_UP_THRESHOLD {
            self.consecutive_success = 0;
            self.frames_since_rate_change = 0;
            if self.current_index + 1 < RATE_LADDER.len() {
                self.current_index += 1;
            }
        }
    }

    /// Records a successful primary frame transmission and also probes upward
    /// once [`Self::PROBE_UP_FRAME_INTERVAL`] frames complete with healthy EWMA
    /// delivery (`>= PROBE_UP_MIN_EWMA`), preventing permanent low-rate lock-in
    /// under steady `~10–15%` transient 2.4 GHz collisions.
    pub fn on_tx_success_with_probe(&mut self, supported_mask: u16) {
        let active_rate = self.current_data_rate_clamped(supported_mask);
        let active_ewma = self.ewma_prob(active_rate);
        self.consecutive_failures = 0;
        self.consecutive_success = self.consecutive_success.saturating_add(1);
        self.frames_since_rate_change = self.frames_since_rate_change.saturating_add(1);
        let streak_ready = self.consecutive_success >= Self::SUCCESS_STEP_UP_THRESHOLD;
        let probe_ready = self.frames_since_rate_change >= Self::PROBE_UP_FRAME_INTERVAL
            && active_ewma >= Self::PROBE_UP_MIN_EWMA;
        if streak_ready || probe_ready {
            self.consecutive_success = 0;
            self.frames_since_rate_change = 0;
            if self.current_index + 1 < RATE_LADDER.len() && self.can_climb(supported_mask) {
                self.current_index += 1;
            }
        }
    }

    /// Returns `false` when the ladder has no usable rate above the current one.
    /// A climb would then not change the rate on the air, and later steps down
    /// would first have to undo it.
    const fn can_climb(&self, supported_mask: u16) -> bool {
        if self.ht_capable && self.ht_mcs_mask != 0 {
            return true;
        }
        let ladder_mask = supported_mask & 0x03FF;
        ladder_mask == 0 || (ladder_mask >> (self.current_index + 1)) != 0
    }

    /// Records a failed frame transmission (e.g. ACK timeout or excessive retries).
    pub fn on_tx_failure(&mut self) {
        self.consecutive_success /= 2;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.frames_since_rate_change = self.frames_since_rate_change.saturating_add(1);
        if self.consecutive_failures >= Self::FAILURE_STEP_DOWN_THRESHOLD {
            self.consecutive_failures = 0;
            self.frames_since_rate_change = 0;
            let min_idx = if self.ht_capable && self.ht_mcs_mask != 0 {
                Self::MIN_HT_DATA_INDEX
            } else {
                Self::MIN_LEGACY_DATA_INDEX
            };
            if self.current_index > min_idx {
                self.current_index -= 1;
            }
        }
    }

    /// Resets the rate controller back to the initial default state.
    pub fn reset(&mut self) {
        self.current_index = DEFAULT_RATE_INDEX;
        self.consecutive_success = 0;
        self.consecutive_failures = 0;
        self.frames_since_rate_change = 0;
        self.ht_capable = false;
        self.ht_mcs_mask = 0;
        self.ht_sgi_20 = false;
        self.ht_sgi_40 = false;
        self.ht_40mhz = false;
        self.ewma_prob = [750; MINSTREL_HT_RATE_SLOTS];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_to_plcp_parameters() {
        let p_1m = WifiPhyRate::Rate1mL.to_plcp();
        assert!(!p_1m.is_ht);
        assert_eq!(p_1m.hw_rate_bits, 0x00);
        assert_eq!(p_1m.mbps_x2, 2);

        let p_6m = WifiPhyRate::Rate6m.to_plcp();
        assert!(!p_6m.is_ht);
        assert_eq!(p_6m.hw_rate_bits, 0x04);
        assert_eq!(p_6m.mbps_x2, 12);

        let p_mcs7_sgi = WifiPhyRate::Mcs7Sgi.to_plcp();
        assert!(p_mcs7_sgi.is_ht);
        assert!(p_mcs7_sgi.short_gi);
        assert_eq!(p_mcs7_sgi.hw_rate_bits, 0x17);
    }

    #[test]
    fn test_response_duration_matches_the_vendor_tables() {
        for (rate, ack, ba) in [
            (WifiPhyRate::Mcs0Lgi, 60, 84),
            (WifiPhyRate::Rate9m, 60, 84),
            (WifiPhyRate::Mcs2Sgi, 48, 60),
            (WifiPhyRate::Rate18m, 48, 60),
            (WifiPhyRate::Mcs3Lgi, 44, 48),
            (WifiPhyRate::Mcs7Lgi, 44, 48),
            (WifiPhyRate::Rate54m, 44, 48),
        ] {
            assert_eq!(response_duration_us(rate, false), ack, "{rate:?}");
            assert_eq!(response_duration_us(rate, true), ba, "{rate:?}");
            // The response itself uses the same OFDM timing as a data frame.
            let resp = match ack {
                60 => WifiPhyRate::Rate6m,
                48 => WifiPhyRate::Rate12m,
                _ => WifiPhyRate::Rate24m,
            };
            assert_eq!(16 + estimate_tx_duration_us(14, resp), ack, "{rate:?}");
            assert_eq!(16 + estimate_tx_duration_us(32, resp), ba, "{rate:?}");
        }
        for rate in [
            WifiPhyRate::Rate1mL,
            WifiPhyRate::Rate2mL,
            WifiPhyRate::Rate11mS,
        ] {
            assert_eq!(
                response_duration_us(rate, false),
                10 + estimate_tx_duration_us(14, rate)
            );
        }
    }

    #[test]
    fn test_tx_duration_estimation() {
        let dur_1m = estimate_tx_duration_us(100, WifiPhyRate::Rate1mL);
        assert!(dur_1m > 192);

        let dur_54m = estimate_tx_duration_us(1000, WifiPhyRate::Rate54m);
        assert!(dur_54m > 20 && dur_54m < 500);

        let dur_mcs7 = estimate_tx_duration_us(1000, WifiPhyRate::Mcs7Lgi);
        assert!(dur_mcs7 > 36 && dur_mcs7 < dur_54m * 2);
    }

    #[test]
    fn test_rate_controller_transitions() {
        let mut rc = RateController::new();
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate24m);

        // FAILURE_STEP_DOWN_THRESHOLD failures trigger a step down
        for _ in 0..RateController::FAILURE_STEP_DOWN_THRESHOLD - 1 {
            rc.on_tx_failure();
            assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate24m);
        }
        rc.on_tx_failure();
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate12m);

        // SUCCESS_STEP_UP_THRESHOLD successes trigger a step up
        for _ in 0..RateController::SUCCESS_STEP_UP_THRESHOLD {
            rc.on_tx_success();
        }
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate24m);

        rc.on_tx_failure();
        rc.on_tx_failure();
        rc.reset();
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate24m);
    }

    #[test]
    fn test_rate_controller_never_selects_ht_rates() {
        // The Association Request advertises no HT Capabilities and data
        // frames are non-QoS, so data TX must stay on legacy rates.
        let mut rc = RateController::new();
        for _ in 0..200 {
            rc.on_tx_success();
            assert!(!rc.current_data_rate().is_ht());
        }
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate54m);
    }

    #[test]
    fn test_rate_controller_ofdm_step_up_and_ap_rate_clamping() {
        let mut rc = RateController::new();
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate24m);

        for (expected, _) in [
            (WifiPhyRate::Rate36m, 0),
            (WifiPhyRate::Rate48m, 1),
            (WifiPhyRate::Rate54m, 2),
        ] {
            for _ in 0..RateController::SUCCESS_STEP_UP_THRESHOLD {
                rc.on_tx_success();
            }
            assert_eq!(rc.current_data_rate(), expected);
        }

        // Clamp 54 Mbps to an AP advertising only 1..=24 Mbps.
        let mask_24m = rate_ie_byte_to_mask_bit(2)
            | rate_ie_byte_to_mask_bit(22)
            | rate_ie_byte_to_mask_bit(12)
            | rate_ie_byte_to_mask_bit(24)
            | rate_ie_byte_to_mask_bit(48);
        assert_eq!(rc.current_data_rate_clamped(mask_24m), WifiPhyRate::Rate24m);
        assert_eq!(
            next_sta_data_fallback_rate_clamped(WifiPhyRate::Rate24m, mask_24m),
            Some(WifiPhyRate::Rate12m)
        );
        assert_eq!(
            next_sta_data_fallback_rate_clamped(WifiPhyRate::Rate12m, mask_24m),
            Some(WifiPhyRate::Rate6m)
        );
        assert_eq!(
            next_sta_data_fallback_rate_clamped(WifiPhyRate::Rate6m, mask_24m),
            Some(WifiPhyRate::Rate11mL)
        );
        assert_eq!(
            next_sta_data_fallback_rate_clamped(WifiPhyRate::Rate11mL, mask_24m),
            Some(WifiPhyRate::Rate11mS)
        );
        assert_eq!(
            next_sta_data_fallback_rate_clamped(WifiPhyRate::Rate11mS, mask_24m),
            None
        );
    }

    #[test]
    fn test_rate_controller_steps_down_to_floor_and_stays() {
        let mut rc = RateController::new();
        for _ in 0..100 {
            rc.on_tx_failure();
        }
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate11mL);

        rc.set_ht_capable(true, 0xFF);
        for _ in 0..100 {
            rc.on_tx_failure();
        }
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs0Lgi);
        // Disable HT while at HT floor: clamps back up to legacy floor (`Rate11mL`).
        rc.set_ht_capable(false, 0);
        assert_eq!(rc.current_data_rate(), WifiPhyRate::Rate11mL);
    }

    #[test]
    fn test_ht_mcs_monotonic_fallback_and_bijective_step_up() {
        assert_eq!(
            next_sta_data_fallback_rate_clamped(WifiPhyRate::Mcs0Lgi, 0x03FF),
            Some(WifiPhyRate::Rate6m)
        );
        for rate in [
            WifiPhyRate::Mcs7Lgi,
            WifiPhyRate::Mcs6Lgi,
            WifiPhyRate::Mcs5Lgi,
            WifiPhyRate::Mcs4Lgi,
            WifiPhyRate::Mcs3Lgi,
            WifiPhyRate::Mcs2Lgi,
            WifiPhyRate::Mcs1Lgi,
            WifiPhyRate::Mcs0Lgi,
        ] {
            let next =
                next_sta_data_fallback_rate_clamped(rate, 0x03FF).expect("HT fallback must exist");
            assert!(
                next.to_plcp().mbps_x2 <= rate.to_plcp().mbps_x2,
                "fallback {next:?} must not exceed primary {rate:?}"
            );
        }

        let mut rc = RateController::new();
        rc.set_ht_capable(true, 0xFF);
        for _ in 0..100 {
            rc.on_tx_failure();
        }
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs0Lgi);
        for expected in [
            WifiPhyRate::Mcs1Lgi,
            WifiPhyRate::Mcs2Lgi,
            WifiPhyRate::Mcs3Lgi,
            WifiPhyRate::Mcs4Lgi,
            WifiPhyRate::Mcs5Lgi,
            WifiPhyRate::Mcs6Lgi,
            WifiPhyRate::Mcs7Lgi,
        ] {
            for _ in 0..RateController::SUCCESS_STEP_UP_THRESHOLD {
                rc.on_tx_success();
            }
            assert_eq!(rc.current_data_rate_clamped(0x03FF), expected);
        }
    }

    #[test]
    fn test_is_ofdm_and_sta_data_fallback_rates() {
        for cck in [
            WifiPhyRate::Rate1mL,
            WifiPhyRate::Rate2mL,
            WifiPhyRate::Rate5m5L,
            WifiPhyRate::Rate11mL,
            WifiPhyRate::Rate2mS,
            WifiPhyRate::Rate5m5S,
            WifiPhyRate::Rate11mS,
        ] {
            assert!(!cck.is_ofdm(), "CCK rate {cck:?} must not be OFDM");
        }
        for ofdm in [
            WifiPhyRate::Rate6m,
            WifiPhyRate::Rate9m,
            WifiPhyRate::Rate12m,
            WifiPhyRate::Rate18m,
            WifiPhyRate::Rate24m,
            WifiPhyRate::Rate36m,
            WifiPhyRate::Rate48m,
            WifiPhyRate::Rate54m,
        ] {
            assert!(ofdm.is_ofdm(), "802.11g rate {ofdm:?} must be OFDM");
        }
        for ht in [
            WifiPhyRate::Mcs0Lgi,
            WifiPhyRate::Mcs7Lgi,
            WifiPhyRate::Mcs0Sgi,
            WifiPhyRate::Mcs7Sgi,
        ] {
            assert!(!ht.is_ofdm(), "HT rate {ht:?} must not be OFDM");
        }

        assert_eq!(
            STA_DATA_FALLBACK_RATES,
            [
                WifiPhyRate::Rate11mL,
                WifiPhyRate::Rate11mS,
                WifiPhyRate::Rate6m,
            ]
        );
        assert_eq!(
            next_sta_data_fallback_rate(WifiPhyRate::Rate11mL),
            Some(WifiPhyRate::Rate11mS)
        );
        assert_eq!(
            next_sta_data_fallback_rate(WifiPhyRate::Rate11mS),
            Some(WifiPhyRate::Rate6m)
        );
        assert_eq!(next_sta_data_fallback_rate(WifiPhyRate::Rate6m), None);
        assert_eq!(next_sta_data_fallback_rate(WifiPhyRate::Rate1mL), None);
    }

    #[test]
    fn test_classify_eth_wmm_ac() {
        let mut eth = [0u8; 20];
        // Non-IPv4 defaults to Be.
        assert_eq!(classify_eth_wmm_ac(&eth), WmmAc::Be);

        eth[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4
        eth[14] = 0x45; // IPv4, IHL=5

        eth[15] = 0x00; // DSCP 0 (CS0)
        assert_eq!(classify_eth_wmm_ac(&eth), WmmAc::Be);

        eth[15] = 0x20; // DSCP 8 (CS1)
        assert_eq!(classify_eth_wmm_ac(&eth), WmmAc::Bk);

        eth[15] = 0x88; // DSCP 34 (AF41)
        assert_eq!(classify_eth_wmm_ac(&eth), WmmAc::Vi);

        eth[15] = 0xB8; // DSCP 46 (EF)
        assert_eq!(classify_eth_wmm_ac(&eth), WmmAc::Vo);

        eth[15] = 0xC0; // DSCP 48 (CS6)
        assert_eq!(classify_eth_wmm_ac(&eth), WmmAc::Vo);
    }

    #[test]
    fn test_rate_controller_ht_mcs_selection() {
        let mut rc = RateController::new();
        // Legacy behavior when ht_capable is false.
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Rate24m);

        // Enable HT with MCS 0..=7.
        rc.set_ht_capable(true, 0xFF);
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs4Lgi);

        // Clamp down when only MCS 0..=2 are advertised.
        rc.set_ht_capable(true, 0x07);
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs2Lgi);

        // Step up to max rate -> MCS 7 when 0xFF.
        rc.set_ht_capable(true, 0xFF);
        for _ in 0..(RateController::SUCCESS_STEP_UP_THRESHOLD * 3) {
            rc.on_tx_success();
        }
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs7Lgi);
    }

    #[test]
    fn max_data_rate_ignores_the_present_rate() {
        let mut rc = RateController::new();
        // 802.11b AP, 802.11b/g AP, and an AP without a known mask.
        assert_eq!(rc.max_data_rate_clamped(0x000F), WifiPhyRate::Rate11mL);
        assert_eq!(rc.max_data_rate_clamped(0x03FF), WifiPhyRate::Rate54m);
        assert_eq!(rc.max_data_rate_clamped(0), WifiPhyRate::Rate54m);
        rc.set_ht_capable(true, 0xFF);
        while rc.current_data_rate_clamped(0x03FF) != WifiPhyRate::Mcs0Lgi {
            rc.on_tx_failure();
        }
        let before = rc;
        assert_eq!(rc.max_data_rate_clamped(0x03FF), WifiPhyRate::Mcs7Lgi);
        assert_eq!(rc, before);
        rc.set_ht_capable(true, 0x01);
        assert_eq!(rc.max_data_rate_clamped(0x03FF), WifiPhyRate::Mcs0Lgi);
    }

    #[test]
    fn ht40_sgi_minstrel_wmm_fallback_chain() {
        let r1 = next_data_fallback_rate(WifiPhyRate::Mcs7Sgi, 0x03FF);
        assert_eq!(r1, Some(WifiPhyRate::Mcs5Lgi));
        let r2 = next_data_fallback_rate(r1.expect("mcs5 lgi"), 0x03FF);
        assert_eq!(r2, Some(WifiPhyRate::Mcs2Lgi));
        let r3 = next_data_fallback_rate(r2.expect("mcs2 lgi"), 0x03FF);
        assert_eq!(r3, Some(WifiPhyRate::Mcs1Lgi));
        let r4 = next_data_fallback_rate(r3.expect("mcs1 lgi"), 0x03FF);
        assert_eq!(r4, Some(WifiPhyRate::Mcs0Lgi));
        let r5 = next_data_fallback_rate(r4.expect("mcs0 lgi"), 0x03FF);
        assert_eq!(r5, Some(WifiPhyRate::Rate6m));
    }

    #[test]
    fn test_fallback_excludes_ofdm_when_unsupported_and_duration_saturates() {
        // CCK-only mask (bits 0..=3 = 1, 2, 5.5, 11 Mbps; no OFDM bits 4..=9).
        let cck_only = 0x000Fu16;
        assert_eq!(
            next_data_fallback_rate(WifiPhyRate::Mcs0Lgi, cck_only),
            Some(WifiPhyRate::Rate11mS)
        );
        assert_eq!(
            next_sta_data_fallback_rate_clamped(WifiPhyRate::Mcs0Lgi, cck_only),
            Some(WifiPhyRate::Rate11mS)
        );
        assert_eq!(
            next_data_fallback_rate(WifiPhyRate::Rate24m, 0x0003),
            Some(WifiPhyRate::Rate2mL)
        );

        // Large mpdu_len must saturate cleanly to u16::MAX rather than truncating on 64-bit.
        assert_eq!(
            estimate_tx_duration_us(usize::MAX, WifiPhyRate::Rate6m),
            u16::MAX
        );
        assert_eq!(
            estimate_tx_duration_us(usize::MAX, WifiPhyRate::Mcs7Lgi),
            u16::MAX
        );
    }

    #[test]
    fn test_ewma_step_down_ignores_transient_loss_and_demotes_sustained_loss() {
        let mut rc = RateController::new();
        rc.set_ht_capable(true, 0xFF);
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs4Lgi);

        // First three failures (750 -> 656 -> 574 -> 502) stay above EWMA_STEP_DOWN_THRESHOLD (500).
        for _ in 0..3 {
            rc.record_minstrel_sample(WifiPhyRate::Mcs4Lgi, false);
            rc.step_down_if_ewma_low_for_active(WifiPhyRate::Mcs4Lgi, 0x03FF);
            assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs4Lgi);
        }

        // Fourth failure (502 -> 439 < 500) steps down cleanly to Mcs3Lgi.
        rc.record_minstrel_sample(WifiPhyRate::Mcs4Lgi, false);
        rc.step_down_if_ewma_low_for_active(WifiPhyRate::Mcs4Lgi, 0x03FF);
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs3Lgi);
        assert_eq!(rc.ewma_prob(WifiPhyRate::Mcs4Lgi), 750);

        // Fallback-rate EWMA failures must never cascade-demote the active rate.
        for _ in 0..6 {
            rc.record_minstrel_sample(WifiPhyRate::Mcs0Lgi, false);
            rc.step_down_if_ewma_low_for_active(WifiPhyRate::Mcs0Lgi, 0x03FF);
        }
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs3Lgi);
    }

    #[test]
    fn test_rate_controller_recovers_under_moderate_transient_fallback() {
        let mut rc = RateController::new();
        rc.set_ht_capable(true, 0xFF);
        for _ in 0..100 {
            rc.on_tx_failure();
        }
        assert_eq!(rc.current_data_rate_clamped(0x03FF), WifiPhyRate::Mcs0Lgi);

        // Model ~14% transient fallback (1 fallback every 7 frames) with
        // PROBE_UP_FRAME_INTERVAL (24) recovery and PROBE_UP_MIN_EWMA (750) gating.
        for frame in 1u32..=360 {
            let rate = rc.current_data_rate_clamped(0x03FF);
            if frame % 7 == 0 {
                rc.record_minstrel_sample(rate, false);
                rc.step_down_if_ewma_low_for_active(rate, 0x03FF);
                rc.on_tx_failure();
            } else {
                rc.record_minstrel_sample(rate, true);
                rc.on_tx_success_with_probe(0x03FF);
            }
        }
        assert!(
            rc.current_data_rate_clamped(0x03FF).to_plcp().mbps_x2
                >= WifiPhyRate::Mcs4Lgi.to_plcp().mbps_x2,
            "expected recovery to >= Mcs4Lgi, got {:?}",
            rc.current_data_rate_clamped(0x03FF)
        );
    }

    #[test]
    fn test_mcs7_sgi_duration_option_and_ampdu_spacing_0x1b() {
        let mut rc = RateController::new();
        assert!(!rc.ht_sgi_20());
        rc.set_ht_capable(true, 0xFF);
        rc.set_ht_options(true, false, false);
        assert!(rc.ht_sgi_20());
        assert_eq!(rc.max_data_rate_clamped(0x03FF), WifiPhyRate::Mcs7Sgi);
        assert_eq!(WifiPhyRate::Mcs7Sgi.to_plcp().mbps_x2, 144);
        assert_eq!(estimate_tx_duration_us(1500, WifiPhyRate::Mcs7Sgi), 206);
        assert_eq!(estimate_tx_duration_us(1500, WifiPhyRate::Mcs7Lgi), 224);

        // `ap_ht_ampdu = 0x1B` encodes 8 us minimum MPDU start spacing (`ceil(8*325/36) = 73 B`).
        assert_eq!(min_ampdu_empty_delims(1500, 0x1B), 0);
        assert_eq!(min_ampdu_empty_delims(73, 0x1B), 0);
        assert_eq!(min_ampdu_empty_delims(72, 0x1B), 1);
        assert_eq!(min_ampdu_empty_delims(60, 0x1B), 4);
        assert_eq!(min_ampdu_empty_delims(40, 0x1B), 9);
        assert_eq!(min_ampdu_empty_delims(40, 0x03), 0);
    }
}
