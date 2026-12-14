//! ESP32-C2 (ESP8684, RISC-V RV32IMC) LMAC HAL implementation.
//!
//! Register addresses verified against `esp-wifi-sys-esp32c2` `0.3.0`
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

/// ESP32-C2 (RISC-V RV32IMC) silicon backend for [`LmacHal`](crate::lmac_mmio::LmacHal).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Esp32C2Chip;

impl private::Sealed for Esp32C2Chip {}

impl ChipLmacHal for Esp32C2Chip {
    const CHIP_NAME: &'static str = "esp32c2";
    const MAC_BASE: u32 = 0x6004_7000;
    const KEY_TABLE_BASE: u32 = 0x6004_8400;
    const KEY_SLOT_COUNT: u8 = 25;
    const KEY_SLOT_STRIDE: u32 = 0x28;
    const DMA_DRAM_RANGE: RangeInclusive<usize> = 0x3FCA_0000..=0x3FCE_FFFF;

    const REG_MAP: ChipRegOffsets = ChipRegOffsets {
        bssid_filter_base_low: 0x6004_7000,
        bssid_filter_base_high: 0x6004_7004,
        bssid_mask_base_low: 0x6004_7018,
        bssid_mask_base_high_ctrl: 0x6004_701C,
        bssid_filter_stride: 0x08,

        sta_mac_base_low: 0x6004_7030,
        sta_mac_base_high: 0x6004_7034,
        sta_mac_mask_base_low: 0x6004_7048,
        sta_mac_mask_base_high_ctrl: 0x6004_704C,
        sta_mac_stride: 0x08,

        rx_ctrl: 0x6004_7064,
        rx_base_dscr: 0x6004_7068,
        rx_next_dscr: 0x6004_706C,
        rx_last_dscr: 0x6004_7070,
        rx_policy_base: 0x6004_70D8,
        rx_sniffer_ctrl: 0x6004_70C0,

        rx_ba_ctrl_base: 0x6004_71B8,
        rx_ba_ta_hi_vif_base: 0x6004_71BC,
        rx_ba_ta_lo_base: 0x6004_71C0,
        rx_ba_win_ssn_base: 0x6004_71C4,
        rx_ba_bitmap_lo_base: 0x6004_71C8,
        rx_ba_bitmap_hi_base: 0x6004_71CC,
        rx_ba_slot_stride: 0x18,

        tx_plcp0_trig_slots: [
            0x6004_7CE8,
            0x6004_7CE0,
            0x6004_7CD8,
            0x6004_7CD0,
            0x6004_7CC8,
        ],
        tx_timeout_edca_slots: [
            0x6004_7CEC,
            0x6004_7CE4,
            0x6004_7CDC,
            0x6004_7CD4,
            0x6004_7CCC,
        ],
        // Verified against esp-wifi-sys-esp32c2 0.3.0 libpp.a (`mac_tx_set_plcp1`,
        // `mac_tx_set_duration`, `hal_mac_get_txq_pmd`): slot stride is `-0x4C`.
        tx_plcp1_slots: [
            0x6004_81C8,
            0x6004_817C,
            0x6004_8130,
            0x6004_80E4,
            0x6004_8098,
        ],
        tx_duration_slots: [
            0x6004_81E8,
            0x6004_819C,
            0x6004_8150,
            0x6004_8104,
            0x6004_80B8,
        ],
        tx_pmd_slots: [
            0x6004_81F0,
            0x6004_81A4,
            0x6004_8158,
            0x6004_810C,
            0x6004_80C0,
        ],
        tx_plcp2: 0x6004_81E4,

        int_enable: 0x6004_7C34,
        int_enable_sec: 0x6004_7C38,
        int_status: 0x6004_7C3C,
        int_clear: 0x6004_7C40,

        mac_timer_us: 0x6004_D00C,
        tsf_ctrl: 0x6004_D028,
        tsf_lo: 0x6004_D018,
        tsf_hi: 0x6004_D01C,

        coex_wifi_ctrl: 0x6004_C408,
        coex_wifi_status: 0x6004_C40C,
        coex_pta_prio: 0x6004_C49C,
        coex_bt_pta: 0x6004_C4A0,

        hw_crypto_disable_start: 0x6004_7814,
        hw_crypto_disable_end: 0x6004_7818,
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
                0x6004_7000,
                0x6004_8FFF,
                0x6004_D000,
                0x6004_DFFF,
                0x6002_6000,
                0x6002_60FF,
            ) || (0x6004_C400..=0x6004_C4FF).contains(&addr))
    }

    #[inline]
    fn is_valid_mmio_write_addr(addr: u32) -> bool {
        // Restrict APB_CTRL writes (`0x6002_6000..=0x6002_60FF`) strictly to the
        // two Wi-Fi clock/reset registers needed by `enable_wifi_clocks_and_reset`,
        // and exclude RO status registers.
        let is_ro = addr == Self::REG_MAP.mac_timer_us
            || addr == Self::REG_MAP.tsf_lo
            || addr == Self::REG_MAP.tsf_hi
            || addr == Self::REG_MAP.int_status
            || addr == Self::REG_MAP.coex_wifi_status;
        let is_wifi_clk_or_rst =
            addr == APB_CTRL_WIFI_CLK_EN_REG || addr == APB_CTRL_WIFI_RST_EN_REG;
        (addr & 0x3) == 0
            && !is_ro
            && ((0x6004_7000..=0x6004_8FFF).contains(&addr)
                || (0x6004_D000..=0x6004_DFFF).contains(&addr)
                || (0x6004_C400..=0x6004_C4FF).contains(&addr)
                || is_wifi_clk_or_rst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lmac_mmio::MockWifiMmioBus;

    #[test]
    fn hal_multi_chip_esp32c2_matches_extracted_libpp_and_coex() {
        assert_eq!(Esp32C2Chip::CHIP_NAME, "esp32c2");
        assert_eq!(Esp32C2Chip::MAC_BASE, 0x6004_7000);
        assert_eq!(Esp32C2Chip::KEY_TABLE_BASE, 0x6004_8400);
        assert_eq!(Esp32C2Chip::REG_MAP.rx_ctrl, 0x6004_7064);
        assert_eq!(Esp32C2Chip::REG_MAP.rx_sniffer_ctrl, 0x6004_70C0);
        assert_eq!(Esp32C2Chip::REG_MAP.rx_ba_ctrl_base, 0x6004_71B8);
        assert_eq!(Esp32C2Chip::REG_MAP.tx_pmd_slots[0], 0x6004_81F0);
        assert_eq!(Esp32C2Chip::REG_MAP.int_status, 0x6004_7C3C);
        assert_eq!(Esp32C2Chip::REG_MAP.int_clear, 0x6004_7C40);
        assert_eq!(Esp32C2Chip::REG_MAP.tsf_lo, 0x6004_D018);
        assert_eq!(Esp32C2Chip::REG_MAP.coex_wifi_ctrl, 0x6004_C408);
        assert!(Esp32C2Chip::is_valid_dma_addr(0x3FCB_0000));
        assert!(!Esp32C2Chip::is_valid_dma_addr(0x3FCB_0003));
        Esp32C2Chip::memory_fence();

        let mut bus = MockWifiMmioBus::default();
        Esp32C2Chip::enable_wifi_clocks_and_reset(&mut bus);
        assert_ne!(
            bus.read_reg(APB_CTRL_WIFI_CLK_EN_REG) & APB_CTRL_WIFI_CLK_EN_M,
            0
        );
    }

    #[test]
    fn esp32c2_tx_slot_registers_are_disjoint_and_apb_ctrl_writes_blocked() {
        let map = Esp32C2Chip::REG_MAP;
        for i in 0..5 {
            if i > 0 {
                assert_eq!(map.tx_plcp1_slots[i - 1] - map.tx_plcp1_slots[i], 0x4C);
                assert_eq!(
                    map.tx_duration_slots[i - 1] - map.tx_duration_slots[i],
                    0x4C
                );
                assert_eq!(map.tx_pmd_slots[i - 1] - map.tx_pmd_slots[i], 0x4C);
            }
            for j in 0..5 {
                assert_ne!(map.tx_plcp1_slots[i], map.tx_duration_slots[j]);
                assert_ne!(map.tx_plcp1_slots[i], map.tx_pmd_slots[j]);
                assert_ne!(map.tx_duration_slots[i], map.tx_pmd_slots[j]);
            }
        }
        assert!(Esp32C2Chip::is_valid_mmio_read_addr(
            APB_CTRL_WIFI_CLK_EN_REG
        ));
        assert!(Esp32C2Chip::is_valid_mmio_write_addr(
            APB_CTRL_WIFI_CLK_EN_REG
        ));
        assert!(Esp32C2Chip::is_valid_mmio_write_addr(
            APB_CTRL_WIFI_RST_EN_REG
        ));
        assert!(!Esp32C2Chip::is_valid_mmio_write_addr(0x6002_6000));
        assert!(!Esp32C2Chip::is_valid_mmio_write_addr(0x6002_60FC));
        assert!(!Esp32C2Chip::is_valid_mmio_write_addr(map.mac_timer_us));
        assert!(!Esp32C2Chip::is_valid_mmio_write_addr(map.int_status));
        assert!(Esp32C2Chip::is_valid_mmio_write_addr(map.rx_ctrl));
    }
}
