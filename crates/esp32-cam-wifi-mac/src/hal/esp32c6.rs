//! ESP32-C6 (RISC-V RV32IMAC, Wi-Fi 6 / 802.11ax 20 MHz STA) LMAC HAL implementation.
//!
//! Register addresses verified against `esp-wifi-sys-esp32c6` `0.3.0`
//! (`libpp.a` and `libcoexist.a`).

use core::ops::RangeInclusive;

use super::{
    is_valid_chip_mmio_addr, private, riscv_memory_fence, riscv_read_cycle_us, ChipLmacHal,
    ChipRegOffsets,
};
use crate::lmac_mmio::WifiMmioBus;

// Verified against `esp32c6` PAC `MODEM_SYSCON`
// (`DR_REG_MODEM_SYSCON_BASE = 0x600A_9800`): `CLK_CONF` is at offset `0x04`
// and `MODEM_RST_CONF` is at offset `0x10`.
const MODEM_SYSCON_CLK_CONF_REG: u32 = 0x600A_9804;
const MODEM_SYSCON_MODEM_RST_CONF_REG: u32 = 0x600A_9810;
const MODEM_SYSCON_WIFI_CLK_EN_M: u32 = 1 << 0;
const MODEM_SYSCON_WIFIMAC_RST_M: u32 = 1 << 8;
const SYSTIMER_BASE: u32 = 0x6000_A000;
const SYSTIMER_TICKS_PER_US: u32 = 16;

/// IEEE 802.11ax Extension Element ID (`255`) sub-ID for HE Capabilities (`35`).
pub const IE_EXT_HE_CAPABILITIES: u8 = 35;
/// IEEE 802.11ax Extension Element ID (`255`) sub-ID for HE Operation (`36`).
pub const IE_EXT_HE_OPERATION: u8 = 36;

/// Parsed 802.11ax HE Operation parameters relevant for 20 MHz single-user STA association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeOperation20Mhz {
    /// 6-bit BSS Color (`1..=63`) used for spatial reuse / OBSS PD.
    pub bss_color: u8,
    /// BSS Color Disabled flag.
    pub bss_color_disabled: bool,
    /// Default PE Duration (in 4 us units, `0..=7`).
    pub default_pe_duration: u8,
    /// Basic HE-MCS and NSS Set (2 bytes, 2 bits per spatial stream).
    pub basic_he_mcs_nss: u16,
}

/// ESP32-C6 (RISC-V RV32IMAC, Wi-Fi 6) silicon backend for [`LmacHal`](crate::lmac_mmio::LmacHal).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Esp32C6Chip;

impl private::Sealed for Esp32C6Chip {}

impl ChipLmacHal for Esp32C6Chip {
    const CHIP_NAME: &'static str = "esp32c6";
    const MAC_BASE: u32 = 0x600A_4000;
    const KEY_TABLE_BASE: u32 = 0x600A_5800;
    const KEY_SLOT_COUNT: u8 = 25;
    const KEY_SLOT_STRIDE: u32 = 0x28;
    const DMA_DRAM_RANGE: RangeInclusive<usize> = 0x4080_0000..=0x4087_FFFF;

    const REG_MAP: ChipRegOffsets = ChipRegOffsets {
        bssid_filter_base_low: 0x600A_4000,
        bssid_filter_base_high: 0x600A_4004,
        bssid_mask_base_low: 0x600A_4020,
        bssid_mask_base_high_ctrl: 0x600A_4024,
        bssid_filter_stride: 0x08,

        sta_mac_base_low: 0x600A_4040,
        sta_mac_base_high: 0x600A_4044,
        sta_mac_mask_base_low: 0x600A_4060,
        sta_mac_mask_base_high_ctrl: 0x600A_4064,
        sta_mac_stride: 0x08,

        rx_ctrl: 0x600A_4080,
        rx_base_dscr: 0x600A_4084,
        rx_next_dscr: 0x600A_4088,
        rx_last_dscr: 0x600A_408C,
        rx_policy_base: 0x600A_4100,
        rx_sniffer_ctrl: 0x600A_40E4,

        rx_ba_ctrl_base: 0x600A_4290,
        rx_ba_ta_hi_vif_base: 0x600A_4294,
        rx_ba_ta_lo_base: 0x600A_4298,
        rx_ba_win_ssn_base: 0x600A_429C,
        rx_ba_bitmap_lo_base: 0x600A_42A0,
        rx_ba_bitmap_hi_base: 0x600A_42A8,
        rx_ba_slot_stride: 0x18,

        tx_plcp0_trig_slots: [
            0x600A_4D6C,
            0x600A_4D64,
            0x600A_4D5C,
            0x600A_4D54,
            0x600A_4D4C,
        ],
        tx_timeout_edca_slots: [
            0x600A_4D70,
            0x600A_4D68,
            0x600A_4D60,
            0x600A_4D58,
            0x600A_4D50,
        ],
        tx_plcp1_slots: [
            0x600A_54B8,
            0x600A_54A8,
            0x600A_5498,
            0x600A_5488,
            0x600A_5478,
        ],
        tx_duration_slots: [
            0x600A_54E0,
            0x600A_54D0,
            0x600A_54C0,
            0x600A_54B0,
            0x600A_54A0,
        ],
        tx_pmd_slots: [
            0x600A_54E8,
            0x600A_54D8,
            0x600A_54C8,
            0x600A_54B8,
            0x600A_54A8,
        ],
        tx_plcp2: 0x600A_54CC,

        int_enable: 0x600A_4C34,
        int_enable_sec: 0x600A_4C38,
        int_status: 0x600A_4C48,
        int_clear: 0x600A_4C4C,

        mac_timer_us: 0x600A_D014,
        tsf_ctrl: 0x600A_D028,
        tsf_lo: 0x600A_D020,
        tsf_hi: 0x600A_D024,

        coex_wifi_ctrl: 0x600A_F008,
        coex_wifi_status: 0x600A_F018,
        coex_pta_prio: 0x600A_F400,
        coex_bt_pta: 0x600A_F408,

        hw_crypto_disable_start: 0x600A_4814,
        hw_crypto_disable_end: 0x600A_4818,
    };

    #[inline]
    fn enable_wifi_clocks_and_reset<B: WifiMmioBus>(bus: &mut B) {
        let clk = bus.read_reg(MODEM_SYSCON_CLK_CONF_REG);
        bus.write_reg(MODEM_SYSCON_CLK_CONF_REG, clk | MODEM_SYSCON_WIFI_CLK_EN_M);
        Self::memory_fence();

        let rst = bus.read_reg(MODEM_SYSCON_MODEM_RST_CONF_REG);
        bus.write_reg(
            MODEM_SYSCON_MODEM_RST_CONF_REG,
            rst | MODEM_SYSCON_WIFIMAC_RST_M,
        );
        Self::memory_fence();
        bus.delay_us(10);
        bus.write_reg(
            MODEM_SYSCON_MODEM_RST_CONF_REG,
            rst & !MODEM_SYSCON_WIFIMAC_RST_M,
        );
        Self::memory_fence();
    }

    #[inline]
    fn read_cycle_us() -> u64 {
        riscv_read_cycle_us(SYSTIMER_BASE, SYSTIMER_TICKS_PER_US)
    }

    #[inline]
    fn memory_fence() {
        riscv_memory_fence();
    }

    #[inline]
    fn is_valid_mmio_read_addr(addr: u32) -> bool {
        (addr & 0x3) == 0
            && (is_valid_chip_mmio_addr(
                addr,
                0x600A_4000,
                0x600A_5FFF,
                0x600A_D000,
                0x600A_DFFF,
                0x600A_9800,
                0x600A_98FF,
            ) || (0x600A_F000..=0x600A_FFFF).contains(&addr))
    }

    #[inline]
    fn is_valid_mmio_write_addr(addr: u32) -> bool {
        Self::is_valid_mmio_read_addr(addr)
    }
}

/// Builds an IEEE 802.11ax HE Capabilities Information Element (Element ID `255`,
/// Extension ID `35`) configured for ESP32-C6 single-user 20 MHz-only 1x1 STA.
///
/// Returns the total byte length written into `out` (`24` bytes: 2-byte IE header +
/// 1-byte Ext ID + 6-byte HE MAC Caps + 11-byte HE PHY Caps + 4-byte Tx/Rx HE-MCS).
pub fn build_he_capabilities_20mhz_sta(out: &mut [u8]) -> Option<usize> {
    const TOTAL_LEN: usize = 24;
    if out.len() < TOTAL_LEN {
        return None;
    }
    out[0] = 255; // Element ID: Extension
    out[1] = 22; // Length: 1 (Ext ID) + 6 (MAC) + 11 (PHY) + 4 (MCS)
    out[2] = IE_EXT_HE_CAPABILITIES;

    // HE MAC Capabilities (6 bytes): +HTC HE Support, BSR Support, OM Control.
    out[3..9].copy_from_slice(&[0x01, 0x00, 0x08, 0x00, 0x00, 0x00]);
    // HE PHY Capabilities (11 bytes): 20 MHz-only in 2.4 GHz (Channel Width Set = 0),
    // SU Beamformee / DCM / ER SU PPDU compatible for 1x1 STA.
    out[9..20].copy_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    // Supported HE-MCS and NSS Set (<= 80 MHz): 1 SS supports MCS 0..9 (bits 0..1 = 0b01),
    // SS 2..8 not supported (0b11). 0xFFFD little-endian for both RX and TX.
    out[20..22].copy_from_slice(&0xFFFDu16.to_le_bytes());
    out[22..24].copy_from_slice(&0xFFFDu16.to_le_bytes());
    Some(TOTAL_LEN)
}

/// Parses an IEEE 802.11ax HE Operation Information Element payload (body after
/// `Element ID = 255, Length, Ext ID = 36`).
pub fn parse_he_operation_ie(ext_body: &[u8]) -> Option<HeOperation20Mhz> {
    // Minimum HE Operation body after Ext ID: 3 bytes HE Op Params + 1 byte BSS Color + 2 bytes Basic MCS.
    if ext_body.len() < 6 {
        return None;
    }
    let op_params = u32::from_le_bytes([ext_body[0], ext_body[1], ext_body[2], 0]);
    let default_pe_duration = (op_params & 0x7) as u8;
    let bss_color_byte = ext_body[3];
    let bss_color = bss_color_byte & 0x3F;
    let bss_color_disabled = (bss_color_byte & 0x80) != 0;
    let basic_he_mcs_nss = u16::from_le_bytes([ext_body[4], ext_body[5]]);
    Some(HeOperation20Mhz {
        bss_color,
        bss_color_disabled,
        default_pe_duration,
        basic_he_mcs_nss,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lmac_mmio::MockWifiMmioBus;

    #[test]
    fn hal_multi_chip_esp32c6_matches_extracted_libpp_and_coex() {
        assert_eq!(Esp32C6Chip::CHIP_NAME, "esp32c6");
        assert_eq!(Esp32C6Chip::MAC_BASE, 0x600A_4000);
        assert_eq!(Esp32C6Chip::KEY_TABLE_BASE, 0x600A_5800);
        assert_eq!(Esp32C6Chip::REG_MAP.rx_ctrl, 0x600A_4080);
        assert_eq!(Esp32C6Chip::REG_MAP.rx_sniffer_ctrl, 0x600A_40E4);
        assert_eq!(Esp32C6Chip::REG_MAP.rx_ba_ctrl_base, 0x600A_4290);
        assert_eq!(Esp32C6Chip::REG_MAP.tx_plcp0_trig_slots[0], 0x600A_4D6C);
        assert_eq!(Esp32C6Chip::REG_MAP.tx_pmd_slots[0], 0x600A_54E8);
        assert_eq!(Esp32C6Chip::REG_MAP.int_status, 0x600A_4C48);
        assert_eq!(Esp32C6Chip::REG_MAP.int_clear, 0x600A_4C4C);
        assert_eq!(Esp32C6Chip::REG_MAP.tsf_lo, 0x600A_D020);
        assert_eq!(Esp32C6Chip::REG_MAP.coex_wifi_ctrl, 0x600A_F008);
        assert!(Esp32C6Chip::is_valid_dma_addr(0x4081_0000));
        assert!(!Esp32C6Chip::is_valid_dma_addr(0x4081_0001));
        Esp32C6Chip::memory_fence();

        let mut bus = MockWifiMmioBus::default();
        Esp32C6Chip::enable_wifi_clocks_and_reset(&mut bus);
        assert_ne!(
            bus.read_reg(MODEM_SYSCON_CLK_CONF_REG) & MODEM_SYSCON_WIFI_CLK_EN_M,
            0
        );
    }

    #[test]
    fn hal_multi_chip_esp32c6_he_cap_and_op_20mhz_sta() {
        let mut buf = [0u8; 32];
        let len = build_he_capabilities_20mhz_sta(&mut buf).expect("24-byte HE Cap");
        assert_eq!(len, 24);
        assert_eq!(buf[0], 255);
        assert_eq!(buf[2], IE_EXT_HE_CAPABILITIES);
        // 20 MHz only in 2.4 GHz (Channel Width Set byte = 0)
        assert_eq!(buf[9], 0x00);
        // 1x1 SS MCS 0..9 (0xFFFD)
        assert_eq!(u16::from_le_bytes([buf[20], buf[21]]), 0xFFFD);

        // Parse HE Operation body (BSS Color = 19, PE Duration = 4, Basic MCS = 0xFFFC)
        let body = [0x04, 0x00, 0x00, 19, 0xFC, 0xFF];
        let op = parse_he_operation_ie(&body).expect("valid HE Operation IE");
        assert_eq!(op.bss_color, 19);
        assert!(!op.bss_color_disabled);
        assert_eq!(op.default_pe_duration, 4);
        assert_eq!(op.basic_he_mcs_nss, 0xFFFC);
    }
}
