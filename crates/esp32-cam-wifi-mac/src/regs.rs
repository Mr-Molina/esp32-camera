//! Hardware MMIO register definitions and PHY rate constants.
//!
//! All constants correspond to reverse-engineered MMIO registers.

// --- BSSID Filter Table Registers (Slots 0..=2) ---

/// Base address of BSSID filter address low registers (slots 0..=2).
pub const BSSID_FILTER_BASE_LOW: u32 = 0x3FF7_3000;
/// Base address of BSSID filter address high registers (slots 0..=2).
pub const BSSID_FILTER_BASE_HIGH: u32 = 0x3FF7_3004;
/// Base address of BSSID filter mask low registers (slots 0..=2).
pub const BSSID_MASK_BASE_LOW: u32 = 0x3FF7_3020;
/// Base address of BSSID filter mask high / control registers (slots 0..=2).
pub const BSSID_MASK_BASE_HIGH_CTRL: u32 = 0x3FF7_3024;
/// Stride between successive BSSID filter entries.
pub const BSSID_FILTER_STRIDE: u32 = 8;
/// Total number of hardware BSSID filter slots.
pub const BSSID_FILTER_SLOT_COUNT: usize = 3;
/// Filter enable bit in `BSSID_MASK_BASE_HIGH_CTRL` (`1 << 16`).
pub const BSSID_BIT_ENABLE: u32 = 1 << 16;

/// Checked MMIO address for BSSID filter slot low-word register (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_bssid_filter_low_reg(slot: usize) -> Option<u32> {
    if slot < BSSID_FILTER_SLOT_COUNT {
        Some(BSSID_FILTER_BASE_LOW + (slot as u32) * BSSID_FILTER_STRIDE)
    } else {
        None
    }
}

/// Checked MMIO address for BSSID filter slot high-word register (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_bssid_filter_high_reg(slot: usize) -> Option<u32> {
    if slot < BSSID_FILTER_SLOT_COUNT {
        Some(BSSID_FILTER_BASE_HIGH + (slot as u32) * BSSID_FILTER_STRIDE)
    } else {
        None
    }
}

/// Checked MMIO address for BSSID filter slot mask-low register (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_bssid_mask_low_reg(slot: usize) -> Option<u32> {
    if slot < BSSID_FILTER_SLOT_COUNT {
        Some(BSSID_MASK_BASE_LOW + (slot as u32) * BSSID_FILTER_STRIDE)
    } else {
        None
    }
}

/// Checked MMIO address for BSSID filter slot mask-high control (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_bssid_mask_high_ctrl_reg(slot: usize) -> Option<u32> {
    if slot < BSSID_FILTER_SLOT_COUNT {
        Some(BSSID_MASK_BASE_HIGH_CTRL + (slot as u32) * BSSID_FILTER_STRIDE)
    } else {
        None
    }
}

/// Returns the MMIO address for BSSID filter slot low-word register, or `0`
/// (which fails MMIO allowlist checks) if `slot >= BSSID_FILTER_SLOT_COUNT`.
///
/// Prefer [`try_bssid_filter_low_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn bssid_filter_low_reg(slot: usize) -> u32 {
    match try_bssid_filter_low_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

/// Returns the MMIO address for BSSID filter slot high-word register, or `0`
/// (which fails MMIO allowlist checks) if `slot >= BSSID_FILTER_SLOT_COUNT`.
///
/// Prefer [`try_bssid_filter_high_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn bssid_filter_high_reg(slot: usize) -> u32 {
    match try_bssid_filter_high_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

/// Returns the MMIO address for BSSID filter slot mask-low register, or `0`
/// (which fails MMIO allowlist checks) if `slot >= BSSID_FILTER_SLOT_COUNT`.
///
/// Prefer [`try_bssid_mask_low_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn bssid_mask_low_reg(slot: usize) -> u32 {
    match try_bssid_mask_low_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

/// Returns the MMIO address for BSSID filter slot mask-high control register,
/// or `0` (which fails MMIO allowlist checks) if `slot >= BSSID_FILTER_SLOT_COUNT`.
///
/// Prefer [`try_bssid_mask_high_ctrl_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn bssid_mask_high_ctrl_reg(slot: usize) -> u32 {
    match try_bssid_mask_high_ctrl_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

// --- STA MAC Address Table Registers (Slots 0..=2) ---

/// Base address of STA MAC address low registers (slots 0..=2).
pub const STA_MAC_BASE_LOW: u32 = 0x3FF7_3040;
/// Base address of STA MAC address high registers (slots 0..=2).
pub const STA_MAC_BASE_HIGH: u32 = 0x3FF7_3044;
/// Base address of STA MAC address mask low registers (slots 0..=2).
pub const STA_MAC_MASK_BASE_LOW: u32 = 0x3FF7_3060;
/// Base address of STA MAC address mask high / control registers (slots 0..=2).
pub const STA_MAC_MASK_BASE_HIGH_CTRL: u32 = 0x3FF7_3064;
/// Stride between successive STA MAC table entries.
pub const STA_MAC_STRIDE: u32 = 8;
/// Total number of hardware STA MAC address slots.
pub const STA_MAC_SLOT_COUNT: usize = 3;
/// Table enable bit in `STA_MAC_MASK_BASE_HIGH_CTRL` (`1 << 16`).
pub const STA_MAC_BIT_ENABLE: u32 = 1 << 16;

/// Checked MMIO address for STA MAC slot low-word register (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_sta_mac_low_reg(slot: usize) -> Option<u32> {
    if slot < STA_MAC_SLOT_COUNT {
        Some(STA_MAC_BASE_LOW + (slot as u32) * STA_MAC_STRIDE)
    } else {
        None
    }
}

/// Checked MMIO address for STA MAC slot high-word register (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_sta_mac_high_reg(slot: usize) -> Option<u32> {
    if slot < STA_MAC_SLOT_COUNT {
        Some(STA_MAC_BASE_HIGH + (slot as u32) * STA_MAC_STRIDE)
    } else {
        None
    }
}

/// Checked MMIO address for STA MAC slot mask-low register (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_sta_mac_mask_low_reg(slot: usize) -> Option<u32> {
    if slot < STA_MAC_SLOT_COUNT {
        Some(STA_MAC_MASK_BASE_LOW + (slot as u32) * STA_MAC_STRIDE)
    } else {
        None
    }
}

/// Checked MMIO address for STA MAC slot mask-high control (`slot < 3`).
#[inline]
#[must_use]
pub const fn try_sta_mac_mask_high_ctrl_reg(slot: usize) -> Option<u32> {
    if slot < STA_MAC_SLOT_COUNT {
        Some(STA_MAC_MASK_BASE_HIGH_CTRL + (slot as u32) * STA_MAC_STRIDE)
    } else {
        None
    }
}

/// Returns the MMIO address for STA MAC address slot low-word register, or `0`
/// (which fails MMIO allowlist checks) if `slot >= STA_MAC_SLOT_COUNT`.
///
/// Prefer [`try_sta_mac_low_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn sta_mac_low_reg(slot: usize) -> u32 {
    match try_sta_mac_low_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

/// Returns the MMIO address for STA MAC address slot high-word register, or `0`
/// (which fails MMIO allowlist checks) if `slot >= STA_MAC_SLOT_COUNT`.
///
/// Prefer [`try_sta_mac_high_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn sta_mac_high_reg(slot: usize) -> u32 {
    match try_sta_mac_high_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

/// Returns the MMIO address for STA MAC address slot mask-low register, or `0`
/// (which fails MMIO allowlist checks) if `slot >= STA_MAC_SLOT_COUNT`.
///
/// Prefer [`try_sta_mac_mask_low_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn sta_mac_mask_low_reg(slot: usize) -> u32 {
    match try_sta_mac_mask_low_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

/// Returns the MMIO address for STA MAC slot mask-high control register, or `0`
/// (which fails MMIO allowlist checks) if `slot >= STA_MAC_SLOT_COUNT`.
///
/// Prefer [`try_sta_mac_mask_high_ctrl_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn sta_mac_mask_high_ctrl_reg(slot: usize) -> u32 {
    match try_sta_mac_mask_high_ctrl_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

// --- RX Policy & DMA Registers ---

/// Base address of RX policy registers (slots 0..=3).
pub const RX_POLICY_BASE_REG: u32 = 0x3FF7_30D8;
/// Total number of hardware RX policy slots (`0..=3`).
pub const RX_POLICY_SLOT_COUNT: usize = 4;
/// RX policy bit 1 (`1 << 1`). Vendor `hal_mac_rx_set_policy` never writes
/// it, so the driver leaves it as found; kept for tests and diagnostics.
pub const RX_POLICY_BIT_BSSID_CHECK: u32 = 1 << 1;
/// Promiscuous bypass mask for RX policy (`0x110`).
pub const RX_POLICY_PROMISC_BYPASS: u32 = 0x110;
/// Number of registers in [`MAC_STATS_REGS`].
pub const MAC_STATS_LEN: usize = 12;
/// Read-only hardware statistics counters, with the names that `libpp.a` prints
/// in `dbg_lmac_rxtx_statis_dump` and `dbg_lmac_hw_statis_dump`:
/// `ack_int`, `cts_int`, `rts_int`, `txrts`, `txcts`, `rx_suc`, `rx_fcs`,
/// `ofdmerr`, `rxcckerr`, `rx_abort`, `rx_agc`, `txhung`.
pub const MAC_STATS_REGS: [u32; MAC_STATS_LEN] = [
    0x3FF7_32BC,
    0x3FF7_32C4,
    0x3FF7_32C0,
    0x3FF7_3D58,
    0x3FF7_3D5C,
    0x3FF7_32CC,
    0x3FF7_32A0,
    0x3FF7_3290,
    0x3FF7_328C,
    0x3FF7_329C,
    0x3FF7_3294,
    0x3FF7_3D6C,
];
/// Sniffer mode hardware control register (`0x3FF7_30E4`, `rx_policy_reg(3)`).
pub const MAC_RX_SNIFFER_CTRL_REG: u32 = 0x3FF7_30E4;
/// Sniffer hardware enable bit (`1 << 15`).
pub const SNIFFER_CTRL_ENABLE_BIT: u32 = 1 << 15;
/// Sniffer bits `0..=3` cleared on enable, restored on disable.
pub const SNIFFER_CTRL_CLEAR_MASK: u32 = 0x0F;
/// Sniffer bits `5..=7` set on enable, cleared on disable.
pub const SNIFFER_CTRL_SET_MASK: u32 = 0xE0;
/// FCS-error pass-through enable bit (`1 << 2`) in `0x3FF7_3C40`.
pub const SNIFFER_FCS_ERR_ENABLE_BIT: u32 = 1 << 2;

/// Checked MMIO address for RX policy slot register (`slot < 4`).
#[inline]
#[must_use]
pub const fn try_rx_policy_reg(slot: usize) -> Option<u32> {
    if slot < RX_POLICY_SLOT_COUNT {
        Some(RX_POLICY_BASE_REG + (slot as u32) * 4)
    } else {
        None
    }
}

/// Returns the MMIO address for RX policy slot register, or `0` (which fails
/// MMIO allowlist checks) if `slot >= RX_POLICY_SLOT_COUNT`.
///
/// Prefer [`try_rx_policy_reg`] for runtime callers.
#[inline]
#[must_use]
pub const fn rx_policy_reg(slot: usize) -> u32 {
    match try_rx_policy_reg(slot) {
        Some(addr) => addr,
        None => 0,
    }
}

/// RX configuration register.
pub const MAC_RX_REG_3080: u32 = 0x3FF7_3080;
/// RX DMA control register.
pub const RX_CTRL_REG: u32 = 0x3FF7_3084;
/// RX DMA descriptor reload trigger bit (`1`).
pub const RX_CTRL_BIT_RELOAD: u32 = 1;
/// RX DMA controller enable bit (`1 << 31`).
pub const RX_CTRL_BIT_ENABLE: u32 = 1 << 31;
/// RX DMA base descriptor register.
pub const RX_BASE_DSCR_REG: u32 = 0x3FF7_3088;
/// RX DMA next descriptor register.
pub const RX_NEXT_DSCR_REG: u32 = 0x3FF7_308C;
/// RX DMA last descriptor register.
pub const RX_LAST_DSCR_REG: u32 = 0x3FF7_3090;

/// MAC RX configuration register 0x309C.
pub const MAC_RX_REG_309C: u32 = 0x3FF7_309C;
/// Hardware CSI capture enable bit in `MAC_RX_REG_309C` (`1 << 23`, verified from `libpp.a::hal_mac_set_csi`).
pub const MAC_RX_CSI_ENABLE_BIT: u32 = 1 << 23;
/// Hardware CSI 802.11 ACK dump enable bit in `MAC_RX_REG_30F8` / `MAC_RX_REG_30FC` (`1 << 29`, verified from `libpp.a::ic_csi_set_config`).
pub const MAC_RX_CSI_DUMP_ACK_BIT: u32 = 1 << 29;
/// MAC RX configuration register 0x30A4.
pub const MAC_RX_REG_30A4: u32 = 0x3FF7_30A4;
/// MAC RX configuration register 0x30F8.
pub const MAC_RX_REG_30F8: u32 = 0x3FF7_30F8;
/// MAC RX configuration register 0x30FC.
pub const MAC_RX_REG_30FC: u32 = 0x3FF7_30FC;
/// MAC RX configuration register 0x3100.
pub const MAC_RX_REG_3100: u32 = 0x3FF7_3100;
/// MAC RX configuration register 0x3104.
pub const MAC_RX_REG_3104: u32 = 0x3FF7_3104;
/// MAC RX configuration register 0x310C.
pub const MAC_RX_REG_310C: u32 = 0x3FF7_310C;
/// MAC RX configuration register 0x3114.
pub const MAC_RX_REG_3114: u32 = 0x3FF7_3114;
/// MAC RX configuration register 0x3118.
pub const MAC_RX_REG_3118: u32 = 0x3FF7_3118;
/// MAC RX configuration register 0x311C.
pub const MAC_RX_REG_311C: u32 = 0x3FF7_311C;
/// MAC RX configuration register 0x3120.
pub const MAC_RX_REG_3120: u32 = 0x3FF7_3120;
/// MAC RX configuration register 0x3124.
pub const MAC_RX_REG_3124: u32 = 0x3FF7_3124;
/// MAC RX configuration register 0x3148.
pub const MAC_RX_REG_3148: u32 = 0x3FF7_3148;
/// MAC RX configuration register 0x314C.
pub const MAC_RX_REG_314C: u32 = 0x3FF7_314C;
/// MAC RX configuration register 0x3158.
pub const MAC_RX_REG_3158: u32 = 0x3FF7_3158;
/// MAC RX configuration register 0x3164.
pub const MAC_RX_REG_3164: u32 = 0x3FF7_3164;
/// MAC RX configuration register 0x3284.
pub const MAC_RX_REG_3284: u32 = 0x3FF7_3284;
/// MAC RX configuration register 0x3288.
pub const MAC_RX_REG_3288: u32 = 0x3FF7_3288;

// --- Hardware RX BlockAck Scoreboard Registers (from libpp.a `hal_ampdu.o`) ---

/// Maximum hardware RX BlockAck scoreboard slots (`0..8`).
pub const MAC_RX_BA_MAX_SLOTS: u8 = 8;
/// Byte stride between consecutive RX BA scoreboard slots (subtracted from base).
pub const MAC_RX_BA_SLOT_STRIDE: u32 = 0x20;
/// RX BA control register base (`0x3FF7_3250 - slot * 0x20`).
pub const MAC_RX_BA_CTRL_BASE_REG: u32 = 0x3FF7_3250;
/// RX BA TA upper 16 bits + VIF register base (`0x3FF7_3254 - slot * 0x20`).
pub const MAC_RX_BA_TA_HI_VIF_BASE_REG: u32 = 0x3FF7_3254;
/// RX BA TA lower 32 bits register base (`0x3FF7_3258 - slot * 0x20`).
pub const MAC_RX_BA_TA_LO_BASE_REG: u32 = 0x3FF7_3258;
/// RX BA window size `[19:13]` and SSN `[11:0]` register base (`0x3FF7_325C - slot * 0x20`).
pub const MAC_RX_BA_WIN_SSN_BASE_REG: u32 = 0x3FF7_325C;
/// RX BA scoreboard bitmap low word register base (`0x3FF7_3260 - slot * 0x20`).
pub const MAC_RX_BA_BITMAP_LO_BASE_REG: u32 = 0x3FF7_3260;
/// RX BA scoreboard bitmap high word register base (`0x3FF7_3264 - slot * 0x20`).
pub const MAC_RX_BA_BITMAP_HI_BASE_REG: u32 = 0x3FF7_3264;

// --- Interrupts, Clock, and Reset Registers ---

/// Wi-Fi MAC primary interrupt enable register.
pub const INT_ENABLE_REG: u32 = 0x3FF7_3C40;
/// Operational interrupt enable mask for normal STA operation (`0x01E8_39E0`).
pub const INT_ENABLE_OPERATIONAL: u32 = 0x01E8_39E0;
/// Wi-Fi MAC secondary interrupt enable register.
pub const INT_ENABLE_SEC_REG: u32 = 0x3FF7_3C44;
/// Wi-Fi MAC interrupt status register.
pub const INT_STATUS_REG: u32 = 0x3FF7_3C48;
/// Wi-Fi MAC interrupt clear register.
pub const INT_CLEAR_REG: u32 = 0x3FF7_3C4C;

/// Interrupt clear/status bit: Watchdog panic (`1 << 11`).
pub const INT_PANIC_WDT: u32 = 1 << 11;
/// Interrupt clear/status bit: Composite RX interrupt mask (`0x0100_0020`,
/// aligned to enabled bits 24 and 5 in [`INT_ENABLE_OPERATIONAL`]).
pub const INT_RX_MASK: u32 = 0x0100_0020;
/// Interrupt clear/status bit: Transmission completed (`1 << 7`).
pub const INT_TX_DONE: u32 = 1 << 7;
/// Interrupt clear/status bit: Transmission collision (`1 << 8`).
pub const INT_TX_COLL: u32 = 1 << 8;
/// Interrupt clear/status bit: Transmission timeout (`1 << 19`).
pub const INT_TX_TIMEOUT: u32 = 1 << 19;
/// Composite mask of all interrupt status bits decoded by this driver.
pub const INT_HANDLED_MASK: u32 =
    INT_RX_MASK | INT_TX_DONE | INT_TX_COLL | INT_TX_TIMEOUT | INT_PANIC_WDT;

/// MAC microsecond timer register (`0x3FF7_3C00`, verified from `libpp.a::hal_now`).
pub const MAC_TIMER_US_REG: u32 = 0x3FF7_3C00;
/// MAC control register 0x3C04 (transceiver enable / power control).
pub const MAC_CTRL_REG_3C04: u32 = 0x3FF7_3C04;
/// Mask for transceiver disable bits in `MAC_CTRL_REG_3C04` (`[7:4]`).
pub const MAC_CTRL_TRANSCEIVER_DISABLE_MASK: u32 = 0x0000_00F0;

/// MAC initialization register 0x3C1C.
pub const MAC_INIT_REG_3C1C: u32 = 0x3FF7_3C1C;
/// MAC initialization register 0x3C20.
pub const MAC_INIT_REG_3C20: u32 = 0x3FF7_3C20;
/// MAC initialization register 0x3C24.
pub const MAC_INIT_REG_3C24: u32 = 0x3FF7_3C24;
/// MAC initialization register 0x3C54.
pub const MAC_INIT_REG_3C54: u32 = 0x3FF7_3C54;
/// MAC initialization register 0x3C58.
pub const MAC_INIT_REG_3C58: u32 = 0x3FF7_3C58;
/// `MAC_INIT_REG_3C58` bits `[31:30]` CCA mode mask (`libpp.a::hal_mac_tx_set_cca`).
pub const MAC_INIT_3C58_CCA_MASK: u32 = 0xC000_0000;
/// `MAC_INIT_REG_3C58` CCA mode bit shift (`30`).
pub const MAC_INIT_3C58_CCA_SHIFT: u32 = 30;
/// `MAC_INIT_REG_3C58` CCA hold/block mode (`3`, `libpp.a::lmacDisableTransmit`).
pub const MAC_INIT_3C58_CCA_HOLD: u32 = 3;
/// `MAC_INIT_REG_3C58` CCA normal mode (`0`, `libpp.a::lmacDisableTransmit`).
pub const MAC_INIT_3C58_CCA_NORMAL: u32 = 0;
/// MAC initialization register 0x3C5C.
pub const MAC_INIT_REG_3C5C: u32 = 0x3FF7_3C5C;
/// MAC initialization register 0x3C6C.
pub const MAC_INIT_REG_3C6C: u32 = 0x3FF7_3C6C;
/// MAC initialization register 0x3C74.
pub const MAC_INIT_REG_3C74: u32 = 0x3FF7_3C74;
/// MAC initialization register 0x3C78.
pub const MAC_INIT_REG_3C78: u32 = 0x3FF7_3C78;
/// MAC initialization register 0x3C88.
pub const MAC_INIT_REG_3C88: u32 = 0x3FF7_3C88;
/// MAC initialization register 0x3CAC.
pub const MAC_INIT_REG_3CAC: u32 = 0x3FF7_3CAC;

/// DPORT Wi-Fi clock enable register (`soc/dport_reg.h`).
pub const DPORT_WIFI_CLK_EN_REG: u32 = 0x3FF0_00CC;
/// Wi-Fi clock enable bitmask (`soc/dport_reg.h`).
pub const DPORT_WIFI_CLK_WIFI_EN_M: u32 = 0x0000_0406;
/// Wi-Fi and Bluetooth common clock enable bitmask (`soc/dport_reg.h`).
pub const DPORT_WIFI_CLK_WIFI_BT_COMMON_M: u32 = 0x0000_03C9;
/// DPORT core reset enable register (`soc/dport_reg.h`).
pub const DPORT_CORE_RST_EN_REG: u32 = 0x3FF0_00D0;
/// Wi-Fi MAC core reset bit (`1 << 2`, `soc/dport_reg.h`).
pub const DPORT_WIFIMAC_RST: u32 = 1 << 2;

/// MAC clock gating and reset register (`0x3FF7_3CB8`).
pub const MAC_CLK_RST_REG: u32 = 0x3FF7_3CB8;
/// Mask set by `libpp.a::hal_mac_deinit` (`0x17FF`, bits `0..=10` and `12`).
pub const MAC_CLK_RST_MASK_UNGATE: u32 = 0x17FF;
/// Complete clock-ungate mask cleared by `init_mac` (`0x1FFF` = `0x17FF | 0x1800`,
/// covering `libpp.a::hal_mac_init` bits `11..=12` plus `hal_mac_deinit` bits `0..=10, 12`).
pub(crate) const MAC_CLK_RST_MASK_INIT_CLEAR: u32 = 0x1FFF;
/// Transmitter active status bit (`1 << 13`).
pub const MAC_CLK_RST_BIT_TX_ACTIVE: u32 = 1 << 13;

/// MAC initialization register 0x3D24.
pub const MAC_INIT_REG_3D24: u32 = 0x3FF7_3D24;
/// MAC initialization register 0x3D78.
pub const MAC_INIT_REG_3D78: u32 = 0x3FF7_3D78;

/// Auto-ACK rate table initialization registers (`0x3FF7_3400..=0x3FF7_341C`).
pub const AUTOACK_RATE_INIT_REGS: [u32; 8] = [
    0x3FF7_3400,
    0x3FF7_3404,
    0x3FF7_3408,
    0x3FF7_340C,
    0x3FF7_3410,
    0x3FF7_3414,
    0x3FF7_3418,
    0x3FF7_341C,
];

// --- TX Slots 0..=4 & Transmission Status Registers ---

/// Hardware TX EDCA queue slot (`0..=4`), matching ESP32 LMAC hardware slots.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwTxSlot {
    /// WMM Voice (AC_VO), highest priority (hardware slot 0).
    AcVo = 0,
    /// WMM Video (AC_VI), hardware slot 1.
    AcVi = 1,
    /// WMM Best Effort (AC_BE), hardware slot 2.
    AcBe = 2,
    /// WMM Background (AC_BK), hardware slot 3.
    AcBk = 3,
    /// Management / Beacon TX queue, hardware slot 4.
    MgmtBeacon = 4,
}

impl HwTxSlot {
    /// Total number of hardware TX slots (`0..=4`).
    pub const COUNT: usize = 5;

    /// All 5 hardware TX slots in index order `0..=4`.
    pub const ALL: [Self; Self::COUNT] = [
        Self::AcVo,
        Self::AcVi,
        Self::AcBe,
        Self::AcBk,
        Self::MgmtBeacon,
    ];

    /// Converts a raw slot index (`0..=4`) into [`HwTxSlot`].
    #[inline]
    #[must_use]
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::AcVo),
            1 => Some(Self::AcVi),
            2 => Some(Self::AcBe),
            3 => Some(Self::AcBk),
            4 => Some(Self::MgmtBeacon),
            _ => None,
        }
    }

    /// Returns the zero-based hardware slot index (`0..=4`).
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// IEEE 802.11 Table 9-137 WMM EDCA parameters for a hardware TX slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdcaParams {
    /// Arbitration Inter-Frame Space Number (`AIFSN`, bits `[27:24]`).
    pub aifsn: u8,
    /// Minimum contention window (`CWmin`, `2^ECWmin - 1`).
    pub cw_min: u16,
    /// Maximum contention window (`CWmax`, `2^ECWmax - 1`).
    pub cw_max: u16,
    /// TXOP limit in 32-microsecond units (`0` = single MPDU).
    pub txop_limit_32us: u16,
}

impl Default for EdcaParams {
    /// Returns the IEEE 802.11 Best Effort defaults.
    fn default() -> Self {
        Self::for_slot(HwTxSlot::AcBe)
    }
}

impl EdcaParams {
    /// Returns default IEEE 802.11 Table 9-137 WMM EDCA parameters for `slot`.
    #[inline]
    #[must_use]
    pub const fn for_slot(slot: HwTxSlot) -> Self {
        match slot {
            HwTxSlot::AcVo => Self {
                aifsn: 2,
                cw_min: 3,
                cw_max: 7,
                txop_limit_32us: 47,
            },
            HwTxSlot::AcVi => Self {
                aifsn: 2,
                cw_min: 7,
                cw_max: 15,
                txop_limit_32us: 94,
            },
            HwTxSlot::AcBe => Self {
                aifsn: 3,
                cw_min: 15,
                cw_max: 1023,
                txop_limit_32us: 0,
            },
            HwTxSlot::AcBk => Self {
                aifsn: 7,
                cw_min: 15,
                cw_max: 1023,
                txop_limit_32us: 0,
            },
            HwTxSlot::MgmtBeacon => Self {
                aifsn: 2,
                cw_min: 3,
                cw_max: 7,
                txop_limit_32us: 0,
            },
        }
    }

    /// Encodes `timeout`, `cw_min`, and `aifsn` into the lower 28 bits of
    /// `TX_TIMEOUT_EDCA_REG(slot)` (`hal_mac_tx_config_edca` / `hal_mac_tx_config_timeout`).
    #[inline]
    #[must_use]
    pub const fn encode_timeout_edca(self, timeout: u16) -> u32 {
        (timeout as u32 & 0x0FFF)
            | ((self.cw_min as u32 & 0x03FF) << 12)
            | ((self.aifsn as u32 & 0x0F) << 24)
    }
}

/// Stride between consecutive TX slot `TX_TIMEOUT_EDCA_REG` / `TX_PLCP0_TRIG_REG`
/// registers in `libpp.a` (`hal_mac_tx_config_edca`, `hal_mac_tx_config_timeout`: `-0x08 * slot`).
pub const TX_SLOT_TRIG_STRIDE: u32 = 0x08;
/// Stride between consecutive TX slot `PLCP1..=PMD` register blocks in `libpp.a`
/// (`mac_tx_set_duration`, `hal_mac_get_txq_pmd`, `hal_mac_tx_is_cbw40`: `-0x3C * slot`).
pub const TX_SLOT_PLCP_STRIDE: u32 = 0x3C;

/// TX EDCA timeout register (slot 0).
pub const TX_TIMEOUT_EDCA_REG: u32 = 0x3FF7_3D1C;
/// TX PLCP0 and trigger register (slot 0).
pub const TX_PLCP0_TRIG_REG: u32 = 0x3FF7_3D20;

/// Returns `TX_TIMEOUT_EDCA_REG` for `slot` (`0x3FF7_3D1C - 0x08 * slot`).
#[inline]
#[must_use]
pub const fn tx_timeout_edca_reg(slot: HwTxSlot) -> u32 {
    TX_TIMEOUT_EDCA_REG - (slot as u32) * TX_SLOT_TRIG_STRIDE
}

/// Returns `TX_PLCP0_TRIG_REG` for `slot` (`0x3FF7_3D20 - 0x08 * slot`).
#[inline]
#[must_use]
pub const fn tx_plcp0_trig_reg(slot: HwTxSlot) -> u32 {
    TX_PLCP0_TRIG_REG - (slot as u32) * TX_SLOT_TRIG_STRIDE
}

/// Returns `TX_PLCP1_REG` for `slot` (`0x3FF7_4258 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_plcp1_reg(slot: HwTxSlot) -> u32 {
    TX_PLCP1_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_PLCP2_REG` for `slot` (`0x3FF7_425C - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_plcp2_reg(slot: HwTxSlot) -> u32 {
    TX_PLCP2_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_HTSIG1_REG` for `slot` (`0x3FF7_4260 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_htsig1_reg(slot: HwTxSlot) -> u32 {
    TX_HTSIG1_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_HTSIG2_REG` for `slot` (`0x3FF7_4264 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_htsig2_reg(slot: HwTxSlot) -> u32 {
    TX_HTSIG2_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_DURATION_REG` for `slot` (`0x3FF7_4268 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_duration_reg(slot: HwTxSlot) -> u32 {
    TX_DURATION_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_PMD_REG` for `slot` (`0x3FF7_4270 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_pmd_reg(slot: HwTxSlot) -> u32 {
    TX_PMD_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_BA_BITMAP_HI_REG` for `slot` (`0x3FF7_4274 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_ba_bitmap_hi_reg(slot: HwTxSlot) -> u32 {
    TX_BA_BITMAP_HI_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_BA_BITMAP_LO_REG` for `slot` (`0x3FF7_4278 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_ba_bitmap_lo_reg(slot: HwTxSlot) -> u32 {
    TX_BA_BITMAP_LO_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns `TX_BA_TID_SSN_REG` for `slot` (`0x3FF7_4284 - 0x3C * slot`).
#[inline]
#[must_use]
pub const fn tx_ba_tid_ssn_reg(slot: HwTxSlot) -> u32 {
    TX_BA_TID_SSN_REG - (slot as u32) * TX_SLOT_PLCP_STRIDE
}

/// Returns the `TX_DONE_STATUS_REG` / `TX_DONE_CLEAR_REG` bit mask for `slot`.
#[inline]
#[must_use]
pub const fn tx_done_slot_mask(slot: HwTxSlot) -> u32 {
    1u32 << (slot as u32)
}

/// Returns the `TX_ERR_STATUS_REG` / `TX_ERR_CLEAR_REG` collision mask
/// (`state == 0`, bits `[10:0]`, verified from `libpp.a::hal_mac_get_txq_state`).
#[inline]
#[must_use]
pub const fn tx_coll_slot_mask(slot: HwTxSlot) -> u32 {
    1u32 << (slot as u32)
}

/// Returns the `TX_ERR_STATUS_REG` / `TX_ERR_CLEAR_REG` TX timeout mask
/// (`state == 1`, bits `[26:16]`, verified from `libpp.a::hal_mac_get_txq_state`).
#[inline]
#[must_use]
pub const fn tx_timeout_slot_mask(slot: HwTxSlot) -> u32 {
    1u32 << (16 + (slot as u32))
}

/// Returns the combined `TX_ERR_STATUS_REG` / `TX_ERR_CLEAR_REG` dual-field mask for `slot`.
#[inline]
#[must_use]
pub const fn tx_err_slot_mask(slot: HwTxSlot) -> u32 {
    tx_coll_slot_mask(slot) | tx_timeout_slot_mask(slot)
}
/// Trigger bits for TX initiation (`0xC000_0000`).
pub const TX_PLCP0_TRIGGER_BITS: u32 = 0xC000_0000;
/// Slot-valid / TX-enable bit `30` (`0x4000_0000`, `libpp.a::hal_mac_is_txq_valid` / `hal_mac_set_txq_invalid`).
pub const TX_PLCP0_VALID_BIT: u32 = 0x4000_0000;
/// Mode flag for 802.11n HT transmission (`0x0020_0000`).
pub const TX_PLCP0_MODE_HT: u32 = 0x0020_0000;
/// Mode flag for legacy 802.11a/b/g transmission (`0x0060_0000`).
pub const TX_PLCP0_MODE_LEGACY: u32 = 0x0060_0000;
/// Wait ACK flag for unicast transmission (`0x0100_0000`).
pub const TX_PLCP0_WAIT_ACK: u32 = 0x0100_0000;
/// Wait BlockAck flag for Classic ESP32 A-MPDU bursts (`0x0200_0000`,
/// verified from `libpp.a::ppAssembleAMPDU` + `mac_tx_set_plcp0`).
pub const TX_PLCP0_WAIT_BA: u32 = 0x0200_0000;
/// Send an RTS and wait for the CTS before the frame (`0x0800_0000`,
/// `libpp.a::lmacTxFrame` flag bit 8, moved to bit 27 by `mac_tx_set_plcp0`).
pub const TX_PLCP0_RTS: u32 = 0x0800_0000;
/// No-ACK flag for broadcast, multicast, and probe request transmission
/// (`0x0000_0000`; leaving bits 25:24 clear disables `WAIT_FOR_ACK`).
pub const TX_PLCP0_NO_ACK: u32 = 0x0000_0000;

/// TX PLCP1 register.
pub const TX_PLCP1_REG: u32 = 0x3FF7_4258;
/// PSDU length mask (`[11:0]`, MPDU length + 4-byte FCS) in `TX_PLCP1_REG`.
pub const TX_PLCP1_LEN_MASK: u32 = 0x0FFF;
/// PHY rate field shift (`[16:12]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_RATE_SHIFT: u32 = 12;
/// PHY rate field mask (`[16:12]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_RATE_MASK: u32 = 0x1F << TX_PLCP1_RATE_SHIFT;
/// Hardware key table slot shift (`[21:17]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_KEY_SLOT_SHIFT: u32 = 17;
/// Hardware key table slot mask (`[21:17]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_KEY_SLOT_MASK: u32 = 0x1F << TX_PLCP1_KEY_SLOT_SHIFT;
/// SoftAP VIF-1 hardware TX crypto virtual-interface bit (`1 << 23`) in `TX_PLCP1_REG[24:23]`.
pub const TX_PLCP1_HW_CRYPTO_BIT: u32 = 1 << 23;
/// Hardware TX crypto virtual-interface shift (`[24:23]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_CRYPTO_VIF_SHIFT: u32 = 23;
/// Hardware TX crypto virtual-interface mask (`[24:23]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_CRYPTO_VIF_MASK: u32 = 0x3 << TX_PLCP1_CRYPTO_VIF_SHIFT;
/// Software-CCMP TX bypass bits (`tx_info[16] = 0xC0 << 17`) in `TX_PLCP1_REG[24:17]`.
pub const TX_PLCP1_SW_CRYPTO_BYPASS_BITS: u32 = 0xC0 << TX_PLCP1_KEY_SLOT_SHIFT;
/// 802.11n HT PHY rate flag (`1 << 25`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_IS_HT: u32 = 1 << 25;
/// Bandwidth bit (`1 << 28`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_BANDWIDTH_BIT: u32 = 0x1000_0000;
/// MAC interface / VIF index shift (`[31:30]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_INTERFACE_SHIFT: u32 = 30;
/// MAC interface / VIF index mask (`[31:30]`) in `TX_PLCP1_REG`.
pub const TX_PLCP1_INTERFACE_MASK: u32 = 0x3 << TX_PLCP1_INTERFACE_SHIFT;
/// TX PLCP2 register.
pub const TX_PLCP2_REG: u32 = 0x3FF7_425C;
/// TX HT-SIG1 register.
pub const TX_HTSIG1_REG: u32 = 0x3FF7_4260;
/// TX HT-SIG2 register.
pub const TX_HTSIG2_REG: u32 = 0x3FF7_4264;
/// Fixed `TX_HTSIG1_REG` bits [26:24]: HT-SIG2 smoothing | not-sounding |
/// reserved.
pub const TX_HTSIG1_FIXED: u32 = 0x0700_0000;
/// `TX_HTSIG1_REG` bit 7 (`1 << 7`): HT-SIG1 CBW 20/40 (1 = 40 MHz).
pub const TX_HTSIG1_CBW40: u32 = 1 << 7;
/// `TX_HTSIG1_REG` bit 27 (`1 << 27`): HT-SIG2 A-MPDU Aggregation bit (verified from `libpp.a::mac_tx_set_htsig`).
pub const TX_HTSIG1_AGGREGATION: u32 = 1 << 27;
/// `TX_HTSIG1_REG` bit 31 (`1 << 31`): HT-SIG2 short guard interval.
///
/// Verified against `libpp.a::mac_tx_set_htsig` (`rate_code > 0x17`, i.e.,
/// `0x18..=0x1F` SGI rates, sets bit 7 of byte 3 shifted left 24 -> bit 31).
pub const TX_HTSIG1_SHORT_GI: u32 = 0x8000_0000;
/// Fixed `TX_HTSIG2_REG` bits above the PSDU length in [15:0] (non-A-MPDU and
/// single-subframe A-MPDU, `libpp.a::mac_tx_set_htsig`).
pub const TX_HTSIG2_FIXED: u32 = 0x0005_0000;
/// Chained multi-subframe A-MPDU `TX_HTSIG2_REG[19:16]` control bits (`0x9`,
/// verified from `libpp.a::mac_tx_set_htsig` when `total_ampdu_len != first_psdu_len`).
pub const TX_HTSIG2_AMPDU_CHAIN_CTRL: u32 = 0x0009_0000;
/// TX duration register.
pub const TX_DURATION_REG: u32 = 0x3FF7_4268;
/// TX PMD parameter register.
pub const TX_PMD_REG: u32 = 0x3FF7_4270;
/// TX hardware BlockAck bitmap high word register (`libpp.a::hal_mac_tx_get_blockack`).
pub const TX_BA_BITMAP_HI_REG: u32 = 0x3FF7_4274;
/// TX hardware BlockAck bitmap low word register (`libpp.a::hal_mac_tx_get_blockack`).
pub const TX_BA_BITMAP_LO_REG: u32 = 0x3FF7_4278;
/// TX hardware BlockAck TID `[15:12]` and SSN `[11:0]` register (`libpp.a::hal_mac_tx_get_blockack`).
pub const TX_BA_TID_SSN_REG: u32 = 0x3FF7_4284;

/// TX transmission error status register.
pub const TX_ERR_STATUS_REG: u32 = 0x3FF7_3CC0;
/// TX transmission error clear register.
pub const TX_ERR_CLEAR_REG: u32 = 0x3FF7_3CBC;
/// TX transmission done status register.
pub const TX_DONE_STATUS_REG: u32 = 0x3FF7_3CC8;
/// TX transmission done clear register.
pub const TX_DONE_CLEAR_REG: u32 = 0x3FF7_3CC4;

// --- Hardware Crypto Disable & Peripheral Registers ---

/// Start address of hardware crypto engine disable range.
pub const HW_CRYPTO_DISABLE_START: u32 = 0x3FF7_3800;
/// End address of hardware crypto engine disable range.
pub const HW_CRYPTO_DISABLE_END: u32 = 0x3FF7_3814;
/// Key table base register in MAC MMIO space.
pub const KEY_TABLE_BASE_REG: u32 = 0x3FF7_4400;
/// Total number of hardware crypto key table slots
/// (`0x3FF7_4400..0x3FF7_47E8`).
pub const KEY_SLOT_COUNT: usize = 25;
/// Stride between consecutive hardware key slots (`0x28` bytes).
pub const KEY_SLOT_STRIDE: u32 = 0x28;

/// Low-rate disable mask register 0x6001_C860.
pub const MAC_LOW_RATE_DISABLE_REG_6860: u32 = 0x6001_C860;
/// Low-rate disable mask register 0x6001_C87C.
pub const MAC_LOW_RATE_DISABLE_REG_687C: u32 = 0x6001_C87C;

/// TSF control and latch register (`0x3FF7_5010`, verified from `libpp.a::hal_get_tsf_time`).
pub const TSF_CTRL_REG: u32 = 0x3FF7_5010;
/// Latch STA TSF0 counter before reading `TSF_LO_REG` / `TSF_HI_REG` (`1 << 0`).
pub const TSF_CTRL_LATCH_STA: u32 = 1 << 0;
/// Latch SoftAP TSF1 counter before reading `TSF1_LO_REG` / `TSF1_HI_REG` (`1 << 1`).
pub const TSF_CTRL_LATCH_AP: u32 = 1 << 1;
/// STA 64-bit TSF counter low 32 bits (`0x3FF7_5014`, `hal_get_tsf_time`).
pub const TSF_LO_REG: u32 = 0x3FF7_5014;
/// STA 64-bit TSF counter high 32 bits (`0x3FF7_5018`, `hal_get_tsf_time`).
pub const TSF_HI_REG: u32 = 0x3FF7_5018;
/// STA TSF0 configuration register (`0x3FF7_5020`, `hal_enable_sta_tsf`).
pub const TSF0_CONF_REG: u32 = 0x3FF7_5020;
/// STA TSF0 load low 32 bits (`0x3FF7_5024`, `hal_mac_tsf_reset`).
pub const TSF0_LOAD_LO_REG: u32 = 0x3FF7_5024;
/// STA TSF0 load high 32 bits (`0x3FF7_5028`, `hal_mac_tsf_reset`).
pub const TSF0_LOAD_HI_REG: u32 = 0x3FF7_5028;
/// SoftAP 64-bit TSF1 counter low 32 bits (`0x3FF7_5054`, `hal_get_tsf_time`).
pub const TSF1_LO_REG: u32 = 0x3FF7_5054;
/// SoftAP 64-bit TSF1 counter high 32 bits (`0x3FF7_5058`, `hal_get_tsf_time`).
pub const TSF1_HI_REG: u32 = 0x3FF7_5058;

/// Hardware RNG register (DPORT alias `0x3FF7_5144` for `0x6003_5144`).
pub const WDEV_RND_REG: u32 = 0x3FF7_5144;
/// eFuse Block 0 MAC address low word register (`DR_REG_EFUSE_BASE + 0x4`).
pub const EFUSE_BLK0_RDATA1_REG: u32 = 0x3FF5_A004;
/// eFuse Block 0 MAC address high word register (`DR_REG_EFUSE_BASE + 0x8`).
pub const EFUSE_BLK0_RDATA2_REG: u32 = 0x3FF5_A008;

// --- ESP32 Internal DMA DRAM & MMIO Allowlist Bounds ---

/// Start of ESP32 internal DMA-capable DRAM window (`MAC_RX_REG_311C`).
pub const ESP32_DMA_DRAM_START: u32 = 0x3FFA_E000;
/// End (inclusive) of ESP32 internal DMA-capable DRAM window.
pub const ESP32_DMA_DRAM_END: u32 = 0x3FFF_FFFF;

/// Returns `true` if `addr` is 4-byte aligned and within ESP32 internal
/// DMA-capable DRAM (`0x3FFA_E000..=0x3FFF_FFFF`).
#[inline]
#[must_use]
pub const fn is_valid_xtensa_dma_addr(addr: u32) -> bool {
    (addr & 0x3) == 0 && addr >= ESP32_DMA_DRAM_START && addr <= ESP32_DMA_DRAM_END
}

/// Hardware PTA coexistence registers (verified from `libcoexist.a::coexist_hw.o`).
/// Wi-Fi coexistence force-mode control register (`0x3FF7_1250`).
pub const COEX_WIFI_CTRL_REG: u32 = 0x3FF7_1250;
/// Wi-Fi coexistence force-mode status register (`0x3FF7_1254`).
pub const COEX_WIFI_STATUS_REG: u32 = 0x3FF7_1254;
/// Wi-Fi MAC PTA priority control register (`0x3FF7_1300`).
pub const COEX_PTA_PRIO_REG: u32 = 0x3FF7_1300;
/// PTA priority field mask `[7:6]` in `COEX_PTA_PRIO_REG`.
pub const COEX_PTA_PRIO_MASK: u32 = 0x0000_00C0;
/// Wi-Fi MAC PTA slot/grant control register (`0x3FF7_3D40`).
pub const COEX_PTA_SLOT_REG: u32 = 0x3FF7_3D40;
/// PTA slot/grant field mask `[8:6]` in `COEX_PTA_SLOT_REG`.
pub const COEX_PTA_SLOT_MASK: u32 = 0x0000_01C0;
/// Wi-Fi force-grant slot value (`0x100`) in `COEX_PTA_SLOT_REG`.
pub const COEX_PTA_SLOT_WIFI_FORCE: u32 = 0x0000_0100;
/// BT/Wi-Fi coexistence PTA bias/window register (`0x3FF5_10A0`).
pub const COEX_BT_PTA_REG: u32 = 0x3FF5_10A0;
/// Preserved lower bits `[14:0]` of `COEX_BT_PTA_REG`.
pub const COEX_BT_PTA_LOW_MASK: u32 = 0x0000_7FFF;
/// Wi-Fi priority bias upper bits (`0x3FFB_0000`) for `COEX_BT_PTA_REG`.
pub const COEX_BT_PTA_WIFI_BIAS: u32 = 0x3FFB_0000;
/// Balanced Wi-Fi/BT PTA upper bits (`0x1FF8_0000`) for `COEX_BT_PTA_REG`.
pub const COEX_BT_PTA_BALANCED_BIAS: u32 = 0x1FF8_0000;

/// Returns `true` if `addr` is a 4-byte aligned ESP32 Wi-Fi MAC, WDEV,
/// low-rate PeriBus2, hardware PTA coexistence, DPORT Wi-Fi clock/reset,
/// or eFuse Block 0 MAC register permitted for MMIO reads.
#[inline]
#[must_use]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub const fn is_valid_wifi_mmio_read_addr(addr: u32) -> bool {
    if (addr & 0x3) != 0 {
        return false;
    }
    let in_wifi_mac_peribus1 = addr >= 0x3FF7_3000 && addr <= 0x3FF7_4FFF;
    let in_wifi_tsf_block = addr >= 0x3FF7_5000 && addr <= 0x3FF7_50FF;
    let is_wdev_rng = addr == WDEV_RND_REG;
    let is_low_rate_peribus2 =
        addr == MAC_LOW_RATE_DISABLE_REG_6860 || addr == MAC_LOW_RATE_DISABLE_REG_687C;
    let is_coex_pta = addr == COEX_WIFI_CTRL_REG
        || addr == COEX_WIFI_STATUS_REG
        || addr == COEX_PTA_PRIO_REG
        || addr == COEX_BT_PTA_REG;
    let is_efuse_mac = addr == EFUSE_BLK0_RDATA1_REG || addr == EFUSE_BLK0_RDATA2_REG;
    let is_dport_wifi = addr == DPORT_WIFI_CLK_EN_REG || addr == DPORT_CORE_RST_EN_REG;
    in_wifi_mac_peribus1
        || in_wifi_tsf_block
        || is_wdev_rng
        || is_low_rate_peribus2
        || is_coex_pta
        || is_efuse_mac
        || is_dport_wifi
}

/// Returns `true` if `addr` is a 4-byte aligned writable ESP32 Wi-Fi MAC,
/// hardware PTA coexistence, or low-rate PeriBus2 MMIO register (excludes
/// read-only eFuse, hardware RNG, and DPORT clock/reset registers managed
/// exclusively under `phy_bridge`'s ECO 3.10 spinlock).
#[inline]
#[must_use]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub const fn is_valid_wifi_mmio_write_addr(addr: u32) -> bool {
    if (addr & 0x3) != 0 {
        return false;
    }
    let in_wifi_mac_peribus1 = addr >= 0x3FF7_3000 && addr <= 0x3FF7_4FFF;
    let in_wifi_tsf_block = addr >= 0x3FF7_5000 && addr <= 0x3FF7_50FF;
    let is_low_rate_peribus2 =
        addr == MAC_LOW_RATE_DISABLE_REG_6860 || addr == MAC_LOW_RATE_DISABLE_REG_687C;
    let is_coex_pta =
        addr == COEX_WIFI_CTRL_REG || addr == COEX_PTA_PRIO_REG || addr == COEX_BT_PTA_REG;
    in_wifi_mac_peribus1 || in_wifi_tsf_block || is_low_rate_peribus2 || is_coex_pta
}

// --- PHY Transmission Rates ---

/// IEEE 802.11 PHY transmission rates matching ESP-IDF `wifi_phy_rate_t`.
#[non_exhaustive]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiPhyRate {
    /// 1 Mbps Long preamble (802.11b).
    Rate1mL = 0x00,
    /// 2 Mbps Long preamble (802.11b).
    Rate2mL = 0x01,
    /// 5.5 Mbps Long preamble (802.11b).
    Rate5m5L = 0x02,
    /// 11 Mbps Long preamble (802.11b).
    Rate11mL = 0x03,
    /// 2 Mbps Short preamble (802.11b).
    Rate2mS = 0x05,
    /// 5.5 Mbps Short preamble (802.11b).
    Rate5m5S = 0x06,
    /// 11 Mbps Short preamble (802.11b).
    Rate11mS = 0x07,
    /// 48 Mbps (802.11g).
    Rate48m = 0x08,
    /// 24 Mbps (802.11g).
    Rate24m = 0x09,
    /// 12 Mbps (802.11g).
    Rate12m = 0x0A,
    /// 6 Mbps (802.11g).
    Rate6m = 0x0B,
    /// 54 Mbps (802.11g).
    Rate54m = 0x0C,
    /// 36 Mbps (802.11g).
    Rate36m = 0x0D,
    /// 18 Mbps (802.11g).
    Rate18m = 0x0E,
    /// 9 Mbps (802.11g).
    Rate9m = 0x0F,
    /// MCS0 Long guard interval (802.11n).
    Mcs0Lgi = 0x10,
    /// MCS1 Long guard interval (802.11n).
    Mcs1Lgi = 0x11,
    /// MCS2 Long guard interval (802.11n).
    Mcs2Lgi = 0x12,
    /// MCS3 Long guard interval (802.11n).
    Mcs3Lgi = 0x13,
    /// MCS4 Long guard interval (802.11n).
    Mcs4Lgi = 0x14,
    /// MCS5 Long guard interval (802.11n).
    Mcs5Lgi = 0x15,
    /// MCS6 Long guard interval (802.11n).
    Mcs6Lgi = 0x16,
    /// MCS7 Long guard interval (802.11n).
    Mcs7Lgi = 0x17,
    /// MCS0 Short guard interval (802.11n).
    Mcs0Sgi = 0x18,
    /// MCS1 Short guard interval (802.11n).
    Mcs1Sgi = 0x19,
    /// MCS2 Short guard interval (802.11n).
    Mcs2Sgi = 0x1A,
    /// MCS3 Short guard interval (802.11n).
    Mcs3Sgi = 0x1B,
    /// MCS4 Short guard interval (802.11n).
    Mcs4Sgi = 0x1C,
    /// MCS5 Short guard interval (802.11n).
    Mcs5Sgi = 0x1D,
    /// MCS6 Short guard interval (802.11n).
    Mcs6Sgi = 0x1E,
    /// MCS7 Short guard interval (802.11n).
    Mcs7Sgi = 0x1F,
}

impl WifiPhyRate {
    /// Returns `true` if this PHY rate is an 802.11n High Throughput (HT) rate.
    #[inline]
    #[must_use]
    pub const fn is_ht(self) -> bool {
        matches!(self as u8, 0x10..=0x1F)
    }

    /// Returns `true` if this PHY rate uses 802.11n Short Guard Interval (SGI).
    #[inline]
    #[must_use]
    pub const fn is_sgi(self) -> bool {
        matches!(self as u8, 0x18..=0x1F)
    }

    /// Returns the raw hardware rate code.
    #[inline]
    #[must_use]
    pub const fn hw_code(self) -> u8 {
        self as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checked_slot_helpers_enforce_bounds() {
        assert_eq!(try_bssid_filter_low_reg(0), Some(BSSID_FILTER_BASE_LOW));
        assert_eq!(
            try_bssid_filter_low_reg(2),
            Some(BSSID_FILTER_BASE_LOW + 16)
        );
        assert_eq!(try_bssid_filter_low_reg(3), None);
        assert_eq!(try_bssid_filter_high_reg(3), None);
        assert_eq!(try_bssid_mask_low_reg(3), None);
        assert_eq!(try_bssid_mask_high_ctrl_reg(3), None);

        assert_eq!(try_sta_mac_low_reg(0), Some(STA_MAC_BASE_LOW));
        assert_eq!(try_sta_mac_low_reg(2), Some(STA_MAC_BASE_LOW + 16));
        assert_eq!(try_sta_mac_low_reg(3), None);
        assert_eq!(try_sta_mac_high_reg(3), None);
        assert_eq!(try_sta_mac_mask_low_reg(3), None);
        assert_eq!(try_sta_mac_mask_high_ctrl_reg(3), None);

        assert_eq!(try_rx_policy_reg(0), Some(RX_POLICY_BASE_REG));
        assert_eq!(try_rx_policy_reg(3), Some(RX_POLICY_BASE_REG + 12));
        assert_eq!(try_rx_policy_reg(4), None);

        // Out-of-bounds calls to non-panicking helpers return 0 (rejected by MMIO allowlists).
        assert_eq!(bssid_filter_low_reg(3), 0);
        assert_eq!(bssid_filter_high_reg(3), 0);
        assert_eq!(bssid_mask_low_reg(3), 0);
        assert_eq!(bssid_mask_high_ctrl_reg(3), 0);
        assert_eq!(sta_mac_low_reg(3), 0);
        assert_eq!(sta_mac_high_reg(3), 0);
        assert_eq!(sta_mac_mask_low_reg(3), 0);
        assert_eq!(sta_mac_mask_high_ctrl_reg(3), 0);
        assert_eq!(rx_policy_reg(4), 0);
        assert!(!is_valid_wifi_mmio_read_addr(0));
        assert!(!is_valid_wifi_mmio_write_addr(0));
    }

    #[test]
    fn test_int_rx_mask_subset_of_operational_enable() {
        assert_eq!(INT_RX_MASK & !INT_ENABLE_OPERATIONAL, 0);
        assert_eq!(INT_HANDLED_MASK & !INT_ENABLE_OPERATIONAL, 0);
    }

    #[test]
    fn test_mmio_allowlist_and_dma_window() {
        assert!(is_valid_wifi_mmio_read_addr(RX_CTRL_REG));
        assert!(is_valid_wifi_mmio_write_addr(RX_CTRL_REG));
        assert!(is_valid_wifi_mmio_read_addr(WDEV_RND_REG));
        assert!(!is_valid_wifi_mmio_write_addr(WDEV_RND_REG));
        assert!(is_valid_wifi_mmio_read_addr(EFUSE_BLK0_RDATA1_REG));
        assert!(!is_valid_wifi_mmio_write_addr(EFUSE_BLK0_RDATA1_REG));
        // M-016: DPORT clock/reset registers are excluded from generic MMIO writes.
        assert!(is_valid_wifi_mmio_read_addr(DPORT_WIFI_CLK_EN_REG));
        assert!(!is_valid_wifi_mmio_write_addr(DPORT_WIFI_CLK_EN_REG));
        assert!(is_valid_wifi_mmio_read_addr(DPORT_CORE_RST_EN_REG));
        assert!(!is_valid_wifi_mmio_write_addr(DPORT_CORE_RST_EN_REG));
        assert!(!is_valid_wifi_mmio_read_addr(RX_CTRL_REG + 1));
        assert!(!is_valid_wifi_mmio_read_addr(0x3FFB_0000));
        assert!(!is_valid_wifi_mmio_write_addr(0x0000_0000));

        assert!(is_valid_xtensa_dma_addr(0x3FFA_E000));
        assert!(is_valid_xtensa_dma_addr(0x3FFF_FFFC));
        assert!(!is_valid_xtensa_dma_addr(0x3FFA_E002));
        assert!(!is_valid_xtensa_dma_addr(0x3FFA_DFFC));
        assert!(!is_valid_xtensa_dma_addr(0x3F80_0000));
        assert!(!is_valid_xtensa_dma_addr(0x0000_0000));
    }

    #[test]
    fn test_edca_slot_register_strides_match_libpp() {
        // Verified against libpp.a:
        // - hal_mac_tx_config_edca / hal_mac_tx_config_timeout: 0x3FF7_3D1C - (slot << 3)
        // - mac_tx_set_duration / hal_mac_get_txq_pmd / hal_mac_tx_is_cbw40: base - 0x3C * slot
        assert_eq!(tx_timeout_edca_reg(HwTxSlot::AcVo), 0x3FF7_3D1C);
        assert_eq!(tx_timeout_edca_reg(HwTxSlot::AcVi), 0x3FF7_3D14);
        assert_eq!(tx_timeout_edca_reg(HwTxSlot::AcBe), 0x3FF7_3D0C);
        assert_eq!(tx_timeout_edca_reg(HwTxSlot::AcBk), 0x3FF7_3D04);
        assert_eq!(tx_timeout_edca_reg(HwTxSlot::MgmtBeacon), 0x3FF7_3CFC);

        assert_eq!(tx_plcp0_trig_reg(HwTxSlot::AcVo), 0x3FF7_3D20);
        assert_eq!(tx_plcp0_trig_reg(HwTxSlot::AcBe), 0x3FF7_3D10);
        assert_eq!(tx_plcp0_trig_reg(HwTxSlot::MgmtBeacon), 0x3FF7_3D00);

        assert_eq!(tx_plcp1_reg(HwTxSlot::AcVo), 0x3FF7_4258);
        assert_eq!(tx_plcp1_reg(HwTxSlot::AcVi), 0x3FF7_421C);
        assert_eq!(tx_plcp1_reg(HwTxSlot::AcBe), 0x3FF7_41E0);
        assert_eq!(tx_plcp1_reg(HwTxSlot::AcBk), 0x3FF7_41A4);
        assert_eq!(tx_plcp1_reg(HwTxSlot::MgmtBeacon), 0x3FF7_4168);

        assert_eq!(tx_duration_reg(HwTxSlot::AcVo), 0x3FF7_4268);
        assert_eq!(tx_duration_reg(HwTxSlot::MgmtBeacon), 0x3FF7_4178);
        assert_eq!(tx_pmd_reg(HwTxSlot::AcVo), 0x3FF7_4270);
        assert_eq!(tx_pmd_reg(HwTxSlot::MgmtBeacon), 0x3FF7_4180);

        for slot in HwTxSlot::ALL {
            assert!(is_valid_wifi_mmio_write_addr(tx_timeout_edca_reg(slot)));
            assert!(is_valid_wifi_mmio_write_addr(tx_plcp0_trig_reg(slot)));
            assert!(is_valid_wifi_mmio_write_addr(tx_plcp1_reg(slot)));
            assert!(is_valid_wifi_mmio_write_addr(tx_pmd_reg(slot)));
        }

        assert_eq!(tx_done_slot_mask(HwTxSlot::AcVo), 0x01);
        assert_eq!(tx_done_slot_mask(HwTxSlot::AcBe), 0x04);
        assert_eq!(tx_done_slot_mask(HwTxSlot::MgmtBeacon), 0x10);
        assert_eq!(tx_coll_slot_mask(HwTxSlot::AcVo), 0x0000_0001);
        assert_eq!(tx_timeout_slot_mask(HwTxSlot::AcVo), 0x0001_0000);
        assert_eq!(tx_coll_slot_mask(HwTxSlot::AcBe), 0x0000_0004);
        assert_eq!(tx_timeout_slot_mask(HwTxSlot::AcBe), 0x0004_0000);
        assert_eq!(tx_err_slot_mask(HwTxSlot::AcBe), 0x0004_0004);
        assert_eq!(TX_HTSIG1_AGGREGATION, 0x0800_0000);
        assert_eq!(TX_HTSIG1_SHORT_GI, 0x8000_0000);
        assert_eq!(TX_HTSIG2_FIXED, 0x0005_0000);
        assert_eq!(TX_HTSIG2_AMPDU_CHAIN_CTRL, 0x0009_0000);
    }

    #[test]
    fn test_edca_cw_min_is_power_of_two_minus_one() {
        for slot in HwTxSlot::ALL {
            let params = EdcaParams::for_slot(slot);
            assert!(
                params.cw_min.wrapping_add(1).is_power_of_two(),
                "slot {slot:?} cw_min={} must be 2^k - 1 for `cw_min &= rnd` masking",
                params.cw_min
            );
        }
    }
}
