//! ESP32-S2 (Xtensa LX7) LMAC HAL implementation.
//!
//! Register addresses verified against `esp-wifi-sys-esp32s2` `0.3.0`
//! (`libpp.a` and `libcoexist.a`).

use core::ops::RangeInclusive;
use core::sync::atomic::{fence, Ordering};

use super::{is_valid_chip_mmio_addr, private, ChipLmacHal, ChipRegOffsets};
use crate::lmac_mmio::WifiMmioBus;

// Verified against `esp32s2` PAC `SYSCON`
// (`DR_REG_SYSCON_BASE = 0x3F42_6000`): `WIFI_CLK_EN` is at offset `0x90`
// and `WIFI_RST_EN` is at offset `0x94`.
const APB_CTRL_WIFI_CLK_EN_REG: u32 = 0x3F42_6090;
const APB_CTRL_WIFI_RST_EN_REG: u32 = 0x3F42_6094;
const APB_CTRL_WIFI_CLK_EN_M: u32 = 0x0000_07CF;
const APB_CTRL_WIFIMAC_RST_M: u32 = 1 << 2;

/// ESP32-S2 (Xtensa LX7) silicon backend for [`LmacHal`](crate::lmac_mmio::LmacHal).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Esp32S2Chip;

impl private::Sealed for Esp32S2Chip {}

impl ChipLmacHal for Esp32S2Chip {
    const CHIP_NAME: &'static str = "esp32s2";
    const MAC_BASE: u32 = 0x6003_3000;
    const KEY_TABLE_BASE: u32 = 0x6003_4400;
    const KEY_SLOT_COUNT: u8 = 25;
    const KEY_SLOT_STRIDE: u32 = 0x28;
    const DMA_DRAM_RANGE: RangeInclusive<usize> = 0x3FFB_0000..=0x3FFF_FFFF;

    const REG_MAP: ChipRegOffsets = ChipRegOffsets {
        bssid_filter_base_low: 0x6003_3000,
        bssid_filter_base_high: 0x6003_3004,
        bssid_mask_base_low: 0x6003_3020,
        bssid_mask_base_high_ctrl: 0x6003_3024,
        bssid_filter_stride: 0x08,

        sta_mac_base_low: 0x6003_3040,
        sta_mac_base_high: 0x6003_3044,
        sta_mac_mask_base_low: 0x6003_3060,
        sta_mac_mask_base_high_ctrl: 0x6003_3064,
        sta_mac_stride: 0x08,

        rx_ctrl: 0x6003_3088,
        rx_base_dscr: 0x6003_308C,
        rx_next_dscr: 0x6003_3094,
        rx_last_dscr: 0x6003_3098,
        rx_policy_base: 0x6003_3108,
        rx_sniffer_ctrl: 0x6003_30EC,

        rx_ba_ctrl_base: 0x6003_32A8,
        rx_ba_ta_hi_vif_base: 0x6003_32AC,
        rx_ba_ta_lo_base: 0x6003_32B0,
        rx_ba_win_ssn_base: 0x6003_32B4,
        rx_ba_bitmap_lo_base: 0x6003_32B8,
        rx_ba_bitmap_hi_base: 0x6003_32BC,
        rx_ba_slot_stride: 0x18,

        tx_plcp0_trig_slots: [
            0x6003_3D00,
            0x6003_3CF8,
            0x6003_3CF0,
            0x6003_3CE8,
            0x6003_3CE0,
        ],
        tx_timeout_edca_slots: [
            0x6003_3D04,
            0x6003_3CFC,
            0x6003_3CF4,
            0x6003_3CEC,
            0x6003_3CE4,
        ],
        // Verified against esp-wifi-sys-esp32s2 0.4.0 libpp.a (`mac_tx_set_plcp1`,
        // `mac_tx_set_duration`, `hal_mac_get_txq_pmd`): slot stride is `-0x3C`.
        tx_plcp1_slots: [
            0x6003_4258,
            0x6003_421C,
            0x6003_41E0,
            0x6003_41A4,
            0x6003_4168,
        ],
        tx_duration_slots: [
            0x6003_4268,
            0x6003_422C,
            0x6003_41F0,
            0x6003_41B4,
            0x6003_4178,
        ],
        tx_pmd_slots: [
            0x6003_4270,
            0x6003_4234,
            0x6003_41F8,
            0x6003_41BC,
            0x6003_4180,
        ],
        tx_plcp2: 0x6003_425C,

        int_enable: 0x6003_3C34,
        int_enable_sec: 0x6003_3C38,
        int_status: 0x6003_3C3C,
        int_clear: 0x6003_3C40,

        mac_timer_us: 0x6003_5014,
        tsf_ctrl: 0x6003_5024,
        tsf_lo: 0x6003_5018,
        tsf_hi: 0x6003_501C,

        coex_wifi_ctrl: 0x6003_5118,
        coex_wifi_status: 0x6003_5120,
        coex_pta_prio: 0x6003_5124,
        coex_bt_pta: 0x6003_512C,

        hw_crypto_disable_start: 0x6003_3814,
        hw_crypto_disable_end: 0x6003_3818,
    };

    #[inline]
    fn enable_wifi_clocks_and_reset<B: WifiMmioBus>(bus: &mut B) {
        let clk = bus.read_reg(APB_CTRL_WIFI_CLK_EN_REG);
        bus.write_reg(APB_CTRL_WIFI_CLK_EN_REG, clk | APB_CTRL_WIFI_CLK_EN_M);
        Self::memory_fence();

        let rst = bus.read_reg(APB_CTRL_WIFI_RST_EN_REG);
        bus.write_reg(APB_CTRL_WIFI_RST_EN_REG, rst | APB_CTRL_WIFIMAC_RST_M);
        Self::memory_fence();
        bus.delay_us(10);
        bus.write_reg(APB_CTRL_WIFI_RST_EN_REG, rst & !APB_CTRL_WIFIMAC_RST_M);
        Self::memory_fence();
    }

    #[inline]
    fn read_cycle_us() -> u64 {
        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: `mac_timer_us` provides a monotonic microsecond counter on ESP32-S2.
            // SAFETY: `0x6003_5014` is a 4-byte aligned read-only MAC timer MMIO register.
            u64::from(unsafe { core::ptr::read_volatile(Self::REG_MAP.mac_timer_us as *const u32) })
        }
        #[cfg(not(target_arch = "xtensa"))]
        {
            0
        }
    }

    #[inline]
    fn memory_fence() {
        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: Xtensa LX7 bus ordering requires `memw` for MMIO writes.
            // SAFETY: `memw` orders memory/MMIO operations and has no operands.
            unsafe {
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        }
        fence(Ordering::SeqCst);
    }

    #[inline]
    fn is_valid_mmio_read_addr(addr: u32) -> bool {
        is_valid_chip_mmio_addr(
            addr,
            0x6003_3000,
            0x6003_4FFF,
            0x6003_5000,
            0x6003_5FFF,
            0x3F42_6000,
            0x3F42_60FF,
        )
    }

    #[inline]
    fn is_valid_mmio_write_addr(addr: u32) -> bool {
        let is_ro = addr == Self::REG_MAP.mac_timer_us
            || addr == Self::REG_MAP.tsf_lo
            || addr == Self::REG_MAP.tsf_hi
            || addr == Self::REG_MAP.int_status
            || addr == Self::REG_MAP.coex_wifi_status;
        let is_wifi_clk_or_rst =
            addr == APB_CTRL_WIFI_CLK_EN_REG || addr == APB_CTRL_WIFI_RST_EN_REG;
        (addr & 0x3) == 0
            && !is_ro
            && ((0x6003_3000..=0x6003_4FFF).contains(&addr)
                || (0x6003_5000..=0x6003_5FFF).contains(&addr)
                || is_wifi_clk_or_rst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lmac_mmio::MockWifiMmioBus;

    #[test]
    fn hal_multi_chip_esp32s2_matches_extracted_libpp_and_coex() {
        assert_eq!(Esp32S2Chip::CHIP_NAME, "esp32s2");
        assert_eq!(Esp32S2Chip::MAC_BASE, 0x6003_3000);
        assert_eq!(Esp32S2Chip::KEY_TABLE_BASE, 0x6003_4400);
        assert_eq!(Esp32S2Chip::REG_MAP.tx_plcp0_trig_slots[0], 0x6003_3D00);
        assert_eq!(Esp32S2Chip::REG_MAP.rx_sniffer_ctrl, 0x6003_30EC);
        assert_eq!(Esp32S2Chip::REG_MAP.rx_ba_ctrl_base, 0x6003_32A8);
        assert_eq!(Esp32S2Chip::REG_MAP.int_status, 0x6003_3C3C);
        assert_eq!(Esp32S2Chip::REG_MAP.int_clear, 0x6003_3C40);
        assert_eq!(Esp32S2Chip::REG_MAP.tsf_lo, 0x6003_5018);
        assert_eq!(Esp32S2Chip::REG_MAP.coex_wifi_ctrl, 0x6003_5118);
        assert!(Esp32S2Chip::is_valid_dma_addr(0x3FFC_0000));
        assert!(!Esp32S2Chip::is_valid_dma_addr(0x3FFC_0001));

        let mut bus = MockWifiMmioBus::default();
        Esp32S2Chip::enable_wifi_clocks_and_reset(&mut bus);
        assert_ne!(
            bus.read_reg(APB_CTRL_WIFI_CLK_EN_REG) & APB_CTRL_WIFI_CLK_EN_M,
            0
        );
        assert_eq!(
            bus.read_reg(APB_CTRL_WIFI_RST_EN_REG) & APB_CTRL_WIFIMAC_RST_M,
            0
        );
    }
}
