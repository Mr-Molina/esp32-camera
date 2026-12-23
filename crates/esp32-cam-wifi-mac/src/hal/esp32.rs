//! Classic ESP32 (Xtensa LX6) LMAC HAL implementation.

use core::ops::RangeInclusive;
#[cfg(target_arch = "xtensa")]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{fence, Ordering};

use super::{private, ChipLmacHal, ChipRegOffsets};
use crate::lmac_mmio::WifiMmioBus;
use crate::regs::{self, HwTxSlot};

/// Classic ESP32 (Xtensa LX6) silicon backend for [`LmacHal`](crate::lmac_mmio::LmacHal).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Esp32Chip;

impl private::Sealed for Esp32Chip {}

impl ChipLmacHal for Esp32Chip {
    const CHIP_NAME: &'static str = "esp32";
    const MAC_BASE: u32 = 0x3FF7_3000;
    const KEY_TABLE_BASE: u32 = regs::KEY_TABLE_BASE_REG;
    const KEY_SLOT_COUNT: u8 = regs::KEY_SLOT_COUNT as u8;
    const KEY_SLOT_STRIDE: u32 = regs::KEY_SLOT_STRIDE;
    const DMA_DRAM_RANGE: RangeInclusive<usize> = 0x3FFA_E000..=0x3FFF_FFFF;

    const REG_MAP: ChipRegOffsets = ChipRegOffsets {
        bssid_filter_base_low: regs::BSSID_FILTER_BASE_LOW,
        bssid_filter_base_high: regs::BSSID_FILTER_BASE_HIGH,
        bssid_mask_base_low: regs::BSSID_MASK_BASE_LOW,
        bssid_mask_base_high_ctrl: regs::BSSID_MASK_BASE_HIGH_CTRL,
        bssid_filter_stride: regs::BSSID_FILTER_STRIDE,

        sta_mac_base_low: regs::STA_MAC_BASE_LOW,
        sta_mac_base_high: regs::STA_MAC_BASE_HIGH,
        sta_mac_mask_base_low: regs::STA_MAC_MASK_BASE_LOW,
        sta_mac_mask_base_high_ctrl: regs::STA_MAC_MASK_BASE_HIGH_CTRL,
        sta_mac_stride: regs::STA_MAC_STRIDE,

        rx_ctrl: regs::RX_CTRL_REG,
        rx_base_dscr: regs::RX_BASE_DSCR_REG,
        rx_next_dscr: regs::RX_NEXT_DSCR_REG,
        rx_last_dscr: regs::RX_LAST_DSCR_REG,
        rx_policy_base: regs::RX_POLICY_BASE_REG,
        rx_sniffer_ctrl: regs::MAC_RX_SNIFFER_CTRL_REG,

        rx_ba_ctrl_base: regs::MAC_RX_BA_CTRL_BASE_REG,
        rx_ba_ta_hi_vif_base: regs::MAC_RX_BA_TA_HI_VIF_BASE_REG,
        rx_ba_ta_lo_base: regs::MAC_RX_BA_TA_LO_BASE_REG,
        rx_ba_win_ssn_base: regs::MAC_RX_BA_WIN_SSN_BASE_REG,
        rx_ba_bitmap_lo_base: regs::MAC_RX_BA_BITMAP_LO_BASE_REG,
        rx_ba_bitmap_hi_base: regs::MAC_RX_BA_BITMAP_HI_BASE_REG,
        rx_ba_slot_stride: regs::MAC_RX_BA_SLOT_STRIDE,

        tx_plcp0_trig_slots: [
            regs::tx_plcp0_trig_reg(HwTxSlot::AcVo),
            regs::tx_plcp0_trig_reg(HwTxSlot::AcVi),
            regs::tx_plcp0_trig_reg(HwTxSlot::AcBe),
            regs::tx_plcp0_trig_reg(HwTxSlot::AcBk),
            regs::tx_plcp0_trig_reg(HwTxSlot::MgmtBeacon),
        ],
        tx_timeout_edca_slots: [
            regs::tx_timeout_edca_reg(HwTxSlot::AcVo),
            regs::tx_timeout_edca_reg(HwTxSlot::AcVi),
            regs::tx_timeout_edca_reg(HwTxSlot::AcBe),
            regs::tx_timeout_edca_reg(HwTxSlot::AcBk),
            regs::tx_timeout_edca_reg(HwTxSlot::MgmtBeacon),
        ],
        tx_plcp1_slots: [
            regs::tx_plcp1_reg(HwTxSlot::AcVo),
            regs::tx_plcp1_reg(HwTxSlot::AcVi),
            regs::tx_plcp1_reg(HwTxSlot::AcBe),
            regs::tx_plcp1_reg(HwTxSlot::AcBk),
            regs::tx_plcp1_reg(HwTxSlot::MgmtBeacon),
        ],
        tx_duration_slots: [
            regs::tx_duration_reg(HwTxSlot::AcVo),
            regs::tx_duration_reg(HwTxSlot::AcVi),
            regs::tx_duration_reg(HwTxSlot::AcBe),
            regs::tx_duration_reg(HwTxSlot::AcBk),
            regs::tx_duration_reg(HwTxSlot::MgmtBeacon),
        ],
        tx_pmd_slots: [
            regs::tx_pmd_reg(HwTxSlot::AcVo),
            regs::tx_pmd_reg(HwTxSlot::AcVi),
            regs::tx_pmd_reg(HwTxSlot::AcBe),
            regs::tx_pmd_reg(HwTxSlot::AcBk),
            regs::tx_pmd_reg(HwTxSlot::MgmtBeacon),
        ],
        tx_plcp2: regs::TX_PLCP2_REG,

        int_enable: regs::INT_ENABLE_REG,
        int_enable_sec: regs::INT_ENABLE_SEC_REG,
        int_status: regs::INT_STATUS_REG,
        int_clear: regs::INT_CLEAR_REG,

        mac_timer_us: regs::MAC_TIMER_US_REG,
        tsf_ctrl: regs::TSF_CTRL_REG,
        tsf_lo: regs::TSF_LO_REG,
        tsf_hi: regs::TSF_HI_REG,

        coex_wifi_ctrl: regs::COEX_WIFI_CTRL_REG,
        coex_wifi_status: regs::COEX_WIFI_STATUS_REG,
        coex_pta_prio: regs::COEX_PTA_PRIO_REG,
        coex_bt_pta: regs::COEX_BT_PTA_REG,

        hw_crypto_disable_start: regs::HW_CRYPTO_DISABLE_START,
        hw_crypto_disable_end: regs::HW_CRYPTO_DISABLE_END,
    };

    #[inline]
    fn enable_wifi_clocks_and_reset<B: WifiMmioBus>(bus: &mut B) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let clk = bus.read_reg(regs::DPORT_WIFI_CLK_EN_REG);
            bus.write_reg(
                regs::DPORT_WIFI_CLK_EN_REG,
                clk | (regs::DPORT_WIFI_CLK_WIFI_EN_M | regs::DPORT_WIFI_CLK_WIFI_BT_COMMON_M),
            );
            Self::memory_fence();

            let rst = bus.read_reg(regs::DPORT_CORE_RST_EN_REG);
            bus.write_reg(regs::DPORT_CORE_RST_EN_REG, rst | regs::DPORT_WIFIMAC_RST);
            Self::memory_fence();
        });
        bus.delay_us(10);
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let rst = bus.read_reg(regs::DPORT_CORE_RST_EN_REG);
            bus.write_reg(regs::DPORT_CORE_RST_EN_REG, rst & !regs::DPORT_WIFIMAC_RST);
            Self::memory_fence();
        });
    }

    #[inline]
    fn read_cycle_us() -> u64 {
        #[cfg(target_arch = "xtensa")]
        {
            static LAST_RAW_US: AtomicU32 = AtomicU32::new(0);
            static WRAP_EPOCHS: AtomicU32 = AtomicU32::new(0);
            crate::phy_bridge::with_mmio_rmw_lock(|| {
                // JUSTIFICATION: Reading `MAC_TIMER_US_REG` provides a 32-bit microsecond counter.
                // SAFETY: `MAC_TIMER_US_REG` is a 4-byte aligned read-only ESP32 MAC timer MMIO.
                let raw = unsafe { core::ptr::read_volatile(regs::MAC_TIMER_US_REG as *const u32) };
                let prev = LAST_RAW_US.load(Ordering::Relaxed);
                if raw < prev {
                    let _ = WRAP_EPOCHS.fetch_add(1, Ordering::Relaxed);
                }
                LAST_RAW_US.store(raw, Ordering::Relaxed);
                (u64::from(WRAP_EPOCHS.load(Ordering::Relaxed)) << 32) | u64::from(raw)
            })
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
            // JUSTIFICATION: Xtensa bus ordering requires `memw` to drain write buffers.
            // SAFETY: `memw` only orders memory/MMIO operations and has no memory operands.
            unsafe {
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        }
        fence(Ordering::SeqCst);
    }

    #[inline]
    fn is_valid_mmio_read_addr(addr: u32) -> bool {
        regs::is_valid_wifi_mmio_read_addr(addr)
    }

    #[inline]
    fn is_valid_mmio_write_addr(addr: u32) -> bool {
        regs::is_valid_wifi_mmio_write_addr(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esp32_chip_constants_and_reg_map_match_silicon() {
        assert_eq!(Esp32Chip::CHIP_NAME, "esp32");
        assert_eq!(Esp32Chip::MAC_BASE, 0x3FF7_3000);
        assert_eq!(Esp32Chip::KEY_TABLE_BASE, 0x3FF7_4400);
        assert_eq!(Esp32Chip::KEY_SLOT_COUNT, 25);
        assert_eq!(Esp32Chip::KEY_SLOT_STRIDE, 0x28);
        assert_eq!(Esp32Chip::DMA_DRAM_RANGE, 0x3FFA_E000..=0x3FFF_FFFF);
        assert_eq!(Esp32Chip::REG_MAP.rx_ctrl, regs::RX_CTRL_REG);
        assert_eq!(Esp32Chip::REG_MAP.tsf_lo, regs::TSF_LO_REG);
        assert_eq!(Esp32Chip::REG_MAP.coex_wifi_ctrl, regs::COEX_WIFI_CTRL_REG);
        assert!(Esp32Chip::is_valid_dma_addr(0x3FFE_0000));
        assert!(!Esp32Chip::is_valid_dma_addr(0x3FFE_0002));
        Esp32Chip::memory_fence();
    }
}
