//! ESP32-C3 (RISC-V RV32IMC) LMAC HAL implementation.
//!
//! Register addresses verified against `esp-wifi-sys-esp32c3` `0.3.0`
//! (`libpp.a` and `libcoexist.a`).

use core::ops::RangeInclusive;

use super::{
    is_valid_chip_mmio_addr, private, riscv_memory_fence, riscv_read_cycle_us, ChipLmacHal,
    ChipRegOffsets,
};
use crate::lmac_mmio::WifiMmioBus;

const APB_CTRL_WIFI_CLK_EN_REG: u32 = 0x6002_6014;
const APB_CTRL_WIFI_RST_EN_REG: u32 = 0x6002_6018;
const APB_CTRL_WIFI_CLK_EN_M: u32 = 0x0000_07CF;
const APB_CTRL_WIFIMAC_RST_M: u32 = 1 << 2;
const SYSTIMER_BASE: u32 = 0x6002_3000;
const SYSTIMER_TICKS_PER_US: u32 = 16;

/// ESP32-C3 (RISC-V RV32IMC) silicon backend for [`LmacHal`](crate::lmac_mmio::LmacHal).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Esp32C3Chip;

impl private::Sealed for Esp32C3Chip {}

impl ChipLmacHal for Esp32C3Chip {
    const CHIP_NAME: &'static str = "esp32c3";
    const MAC_BASE: u32 = 0x6003_3000;
    const KEY_TABLE_BASE: u32 = 0x6003_4400;
    const KEY_SLOT_COUNT: u8 = 25;
    const KEY_SLOT_STRIDE: u32 = 0x28;
    const DMA_DRAM_RANGE: RangeInclusive<usize> = 0x3FC7_C000..=0x3FCE_FFFF;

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

        rx_ctrl: 0x6003_3084,
        rx_base_dscr: 0x6003_3088,
        rx_next_dscr: 0x6003_308C,
        rx_last_dscr: 0x6003_3090,
        rx_policy_base: 0x6003_3100,
        rx_sniffer_ctrl: 0x6003_30E4,

        rx_ba_ctrl_base: 0x6003_3274,
        rx_ba_ta_hi_vif_base: 0x6003_3278,
        rx_ba_ta_lo_base: 0x6003_327C,
        rx_ba_win_ssn_base: 0x6003_3280,
        rx_ba_bitmap_lo_base: 0x6003_3284,
        rx_ba_bitmap_hi_base: 0x6003_3288,
        rx_ba_slot_stride: 0x18,

        tx_plcp0_trig_slots: [
            0x6003_3D08,
            0x6003_3D00,
            0x6003_3CF8,
            0x6003_3CF0,
            0x6003_3CE8,
        ],
        tx_timeout_edca_slots: [
            0x6003_3D0C,
            0x6003_3D04,
            0x6003_3CFC,
            0x6003_3CF4,
            0x6003_3CEC,
        ],
        // Verified against esp-wifi-sys-esp32c3 0.3.0 libpp.a (`mac_tx_set_plcp1`,
        // `mac_tx_set_duration`, `hal_mac_get_txq_pmd`): slot stride is `-0x4C`.
        tx_plcp1_slots: [
            0x6003_42F8,
            0x6003_42AC,
            0x6003_4260,
            0x6003_4214,
            0x6003_41C8,
        ],
        tx_duration_slots: [
            0x6003_4318,
            0x6003_42CC,
            0x6003_4280,
            0x6003_4234,
            0x6003_41E8,
        ],
        tx_pmd_slots: [
            0x6003_4320,
            0x6003_42D4,
            0x6003_4288,
            0x6003_423C,
            0x6003_41F0,
        ],
        tx_plcp2: 0x6003_4314,

        int_enable: 0x6003_3C34,
        int_enable_sec: 0x6003_3C38,
        int_status: 0x6003_3C3C,
        int_clear: 0x6003_3C40,

        mac_timer_us: 0x6003_500C,
        tsf_ctrl: 0x6003_5028,
        tsf_lo: 0x6003_5018,
        tsf_hi: 0x6003_501C,

        coex_wifi_ctrl: 0x6003_5084,
        coex_wifi_status: 0x6003_5098,
        coex_pta_prio: 0x6003_509C,
        coex_bt_pta: 0x6003_50A4,

        hw_crypto_disable_start: 0x6003_3814,
        hw_crypto_disable_end: 0x6003_3818,
    };

    #[inline]
    fn enable_wifi_clocks_and_reset<B: WifiMmioBus>(bus: &mut B) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let clk = bus.read_reg(APB_CTRL_WIFI_CLK_EN_REG);
            bus.write_reg(APB_CTRL_WIFI_CLK_EN_REG, clk | APB_CTRL_WIFI_CLK_EN_M);
            Self::memory_fence();

            let rst = bus.read_reg(APB_CTRL_WIFI_RST_EN_REG);
            bus.write_reg(APB_CTRL_WIFI_RST_EN_REG, rst | APB_CTRL_WIFIMAC_RST_M);
            Self::memory_fence();
        });
        bus.delay_us(10);
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let rst = bus.read_reg(APB_CTRL_WIFI_RST_EN_REG);
            bus.write_reg(APB_CTRL_WIFI_RST_EN_REG, rst & !APB_CTRL_WIFIMAC_RST_M);
            Self::memory_fence();
        });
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
        is_valid_chip_mmio_addr(
            addr,
            0x6003_3000,
            0x6003_4FFF,
            0x6003_5000,
            0x6003_5FFF,
            0x6002_6000,
            0x6002_60FF,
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
    fn hal_multi_chip_esp32c3_matches_extracted_libpp_and_coex() {
        assert_eq!(Esp32C3Chip::CHIP_NAME, "esp32c3");
        assert_eq!(Esp32C3Chip::MAC_BASE, 0x6003_3000);
        assert_eq!(Esp32C3Chip::KEY_TABLE_BASE, 0x6003_4400);
        assert_eq!(Esp32C3Chip::REG_MAP.rx_ctrl, 0x6003_3084);
        assert_eq!(Esp32C3Chip::REG_MAP.rx_sniffer_ctrl, 0x6003_30E4);
        assert_eq!(Esp32C3Chip::REG_MAP.rx_ba_ctrl_base, 0x6003_3274);
        assert_eq!(Esp32C3Chip::REG_MAP.tx_plcp0_trig_slots[0], 0x6003_3D08);
        assert_eq!(Esp32C3Chip::REG_MAP.tx_pmd_slots[0], 0x6003_4320);
        assert_eq!(Esp32C3Chip::REG_MAP.int_status, 0x6003_3C3C);
        assert_eq!(Esp32C3Chip::REG_MAP.int_clear, 0x6003_3C40);
        assert_eq!(Esp32C3Chip::REG_MAP.tsf_lo, 0x6003_5018);
        assert_eq!(Esp32C3Chip::REG_MAP.coex_wifi_ctrl, 0x6003_5084);
        assert!(Esp32C3Chip::is_valid_dma_addr(0x3FC8_0000));
        assert!(!Esp32C3Chip::is_valid_dma_addr(0x3FC8_0001));
        Esp32C3Chip::memory_fence();

        let mut bus = MockWifiMmioBus::default();
        Esp32C3Chip::enable_wifi_clocks_and_reset(&mut bus);
        assert_ne!(
            bus.read_reg(APB_CTRL_WIFI_CLK_EN_REG) & APB_CTRL_WIFI_CLK_EN_M,
            0
        );
        let map = Esp32C3Chip::REG_MAP;
        assert!(Esp32C3Chip::is_valid_mmio_write_addr(
            APB_CTRL_WIFI_CLK_EN_REG
        ));
        assert!(Esp32C3Chip::is_valid_mmio_write_addr(
            APB_CTRL_WIFI_RST_EN_REG
        ));
        assert!(!Esp32C3Chip::is_valid_mmio_write_addr(0x6002_6000));
        assert!(!Esp32C3Chip::is_valid_mmio_write_addr(0x6002_60FC));
        assert!(!Esp32C3Chip::is_valid_mmio_write_addr(map.mac_timer_us));
        assert!(!Esp32C3Chip::is_valid_mmio_write_addr(map.tsf_lo));
        assert!(!Esp32C3Chip::is_valid_mmio_write_addr(map.int_status));
        assert!(!Esp32C3Chip::is_valid_mmio_write_addr(map.coex_wifi_status));
        assert!(Esp32C3Chip::is_valid_mmio_write_addr(map.rx_ctrl));
    }
}
