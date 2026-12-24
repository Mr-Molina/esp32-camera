//! ESP32 Wi-Fi PHY abstraction bridge and host simulation fixture.
//!
//! Bridges low-level Wi-Fi physical layer (PHY) control routines provided by
//! `esp-phy` and `libphy.a` on Xtensa targets, and exposes a pure-Rust atomic
//! mock state machine for unit tests and simulation on host targets.

use core::fmt;
use core::sync::atomic::Ordering;
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize};
#[cfg(not(target_has_atomic = "32"))]
use portable_atomic::{AtomicBool, AtomicU8, AtomicUsize};

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
use crate::regs::DPORT_CORE_RST_EN_REG;
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
use crate::regs::DPORT_WIFIMAC_RST;
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
use crate::regs::DPORT_WIFI_CLK_EN_REG;
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
use crate::regs::DPORT_WIFI_CLK_WIFI_BT_COMMON_M;
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
use crate::regs::DPORT_WIFI_CLK_WIFI_EN_M;
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
use crate::regs::RX_CTRL_REG;

#[cfg(not(target_os = "none"))]
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::{AtomicI8, AtomicU32};
#[cfg(not(target_os = "none"))]
#[cfg(not(target_has_atomic = "32"))]
use portable_atomic::{AtomicI8, AtomicU32};

/// Minimum allowed TX power ceiling in quarter-dBm (2 dBm, ESP-IDF limit).
pub const MIN_TX_POWER_QDBM: i8 = 8;
/// Maximum allowed TX power ceiling in quarter-dBm (21 dBm, ESP-IDF limit).
pub const MAX_TX_POWER_QDBM: i8 = 84;

/// Regulatory domain policy controlling permitted 2.4 GHz Wi-Fi channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RegulatoryDomain {
    /// FCC (United States / North America): channels 1..=11.
    Fcc = 0,
    /// ETSI (Europe): channels 1..=13.
    Etsi = 1,
    /// TELEC (Japan): channels 1..=14.
    Japan = 2,
}

impl RegulatoryDomain {
    /// Returns the maximum permitted 2.4 GHz channel number for this domain.
    #[inline]
    #[must_use]
    pub const fn max_channel(self) -> u8 {
        match self {
            Self::Fcc => 11,
            Self::Etsi => 13,
            Self::Japan => 14,
        }
    }

    #[inline]
    const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Etsi,
            2 => Self::Japan,
            _ => Self::Fcc,
        }
    }
}

/// Secondary channel offset for 802.11n HT20/HT40 channel selection.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HtSecondaryOffset {
    /// 20 MHz (no secondary channel).
    None = 0,
    /// 40 MHz+ (secondary channel above primary: primary + 4).
    Above = 1,
    /// 40 MHz- (secondary channel below primary: primary - 4).
    Below = 2,
}

/// 802.11n channel bandwidth configuration (`GAP-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WifiBandwidth {
    /// 20 MHz channel width (HT20).
    Ht20 = 0,
    /// 40 MHz channel width (HT40).
    Ht40 = 1,
}

impl WifiBandwidth {
    #[inline]
    #[cfg(not(target_os = "none"))]
    const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Ht40,
            _ => Self::Ht20,
        }
    }
}

/// Active regulatory domain (defaults to ETSI channels 1..=13 to match the
/// STA scanner sweep while blocking channel 14; callers may tighten to FCC).
static ACTIVE_REG_DOMAIN: AtomicU8 = AtomicU8::new(RegulatoryDomain::Etsi as u8);

/// Sets the active 2.4 GHz regulatory domain policy.
pub fn phy_set_regulatory_domain(domain: RegulatoryDomain) {
    ACTIVE_REG_DOMAIN.store(domain as u8, Ordering::Release);
}

/// Returns the active 2.4 GHz regulatory domain policy.
#[must_use]
pub fn phy_regulatory_domain() -> RegulatoryDomain {
    RegulatoryDomain::from_u8(ACTIVE_REG_DOMAIN.load(Ordering::Acquire))
}

/// Errors returned by Wi-Fi PHY bridge operations.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhyBridgeError {
    /// Specified channel is outside the active regulatory 2.4 GHz range.
    InvalidChannel(u8),
    /// Requested a PHY/MAC operation while no [`XtensaPhySession`] (or host mock
    /// PHY session) is active.
    PhySessionInactive,
    /// PHY control operation is not implemented for the compiled bare-metal silicon target.
    UnsupportedTarget,
    /// `libphy.a::phy_change_channel` returned a non-zero error code.
    ChannelSwitchFailed(i32),
}

impl fmt::Display for PhyBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidChannel(chan) => write!(
                f,
                "invalid Wi-Fi 2.4 GHz channel: {chan} (outside regulatory domain)"
            ),
            Self::PhySessionInactive => {
                f.write_str("PHY session is not active (initialize XtensaPhySession first)")
            }
            Self::UnsupportedTarget => {
                f.write_str("PHY bridge operation is unsupported on this bare-metal target")
            }
            Self::ChannelSwitchFailed(code) => {
                write!(f, "libphy channel switch failed with status {code}")
            }
        }
    }
}

// ============================================================================
// Cross-Core / ISR-Safe Spinlock & ESP32 ECO 3.10 Protection
// ============================================================================

/// Cross-core spinlock guarding shared `DPORT_*`, `RX_CTRL_REG`, and
/// non-reentrant `libphy.a` / `libcoexist.a` RMW sequences.
static MMIO_RMW_LOCK: AtomicBool = AtomicBool::new(false);

/// Reference count of active [`XtensaPhySession`] (or mock PHY session) handles.
static PHY_SESSION_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` if a hardware (or mock) PHY session is currently active.
#[inline]
#[must_use]
pub fn is_phy_session_active() -> bool {
    PHY_SESSION_COUNT.load(Ordering::Acquire) > 0
}

/// RAII guard for [`MMIO_RMW_LOCK`] that masks local interrupts on Xtensa
/// and RISC-V (preventing ISR preemption deadlocks and ESP32 ECO 3.10 DPORT
/// read contention) and always releases on drop.
struct MmioRmwGuard {
    #[cfg(target_arch = "xtensa")]
    prev_ps: u32,
    #[cfg(target_arch = "riscv32")]
    prev_mstatus: u32,
}

impl MmioRmwGuard {
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[inline]
    fn acquire() -> Self {
        #[cfg(target_arch = "xtensa")]
        let prev_ps = {
            let ps: u32;
            // JUSTIFICATION: Masking Xtensa interrupts before acquiring the
            // cross-core MMIO spinlock prevents ISR reentrancy deadlocks and
            // satisfies ESP32 ECO 3.10 DPORT read errata requirements. Omitting
            // `nomem` prevents LLVM from reordering lock ops before `rsil`.
            // SAFETY: `rsil` reads and sets PS.INTLEVEL to 15 atomically;
            // `Drop` restores the exact prior PS value.
            unsafe {
                core::arch::asm!("rsil {0}, 15", out(reg) ps, options(nostack));
            }
            ps
        };

        #[cfg(target_arch = "riscv32")]
        let prev_mstatus = {
            let mstatus: u32;
            // JUSTIFICATION: Masking RISC-V machine interrupts (`mstatus.MIE`,
            // bit 3) before acquiring the MMIO spinlock prevents single-core
            // ISR self-deadlock. Omitting `nomem` prevents LLVM from reordering
            // lock ops before `csrrci`.
            // SAFETY: `csrrci` atomically reads `mstatus` and clears `MIE`
            // (mask `8`); `Drop` restores `MIE` if it was previously set.
            unsafe {
                core::arch::asm!("csrrci {0}, mstatus, 8", out(reg) mstatus, options(nostack));
            }
            mstatus
        };

        while MMIO_RMW_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Avoid AB-BA deadlock with `DualCoreDportGuard`: if the lock holder
            // requested an ECO 3.10 peer park while our local interrupts are masked
            // (`rsil 15`), park cooperatively in IRAM until released.
            let core = current_core_id();
            if CORE_STALL_ISR_REGISTERED[core].load(Ordering::Acquire)
                && DPORT_STALL_REQUESTED.load(Ordering::Acquire)
            {
                park_current_core_in_iram();
            } else {
                core::hint::spin_loop();
            }
        }

        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: ESP32 ECO 3.10 requires draining prior bus
            // transactions via `memw` before DPORT/MMIO register reads.
            // SAFETY: `memw` orders memory operations with no memory operands.
            unsafe {
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        }

        Self {
            #[cfg(target_arch = "xtensa")]
            prev_ps,
            #[cfg(target_arch = "riscv32")]
            prev_mstatus,
        }
    }
}

impl Drop for MmioRmwGuard {
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: Drain all MMIO writes before releasing the
            // cross-core spinlock and unmasking interrupts.
            // SAFETY: `memw` orders memory operations with no memory operands.
            unsafe {
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        }

        MMIO_RMW_LOCK.store(false, Ordering::Release);

        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: Restores the Xtensa processor status interrupt
            // mask captured when acquiring `MmioRmwGuard`; omitting `nomem`
            // prevents LLVM from hoisting unmasking above the lock release.
            // SAFETY: `self.prev_ps` came directly from `rsil` on this core.
            unsafe {
                core::arch::asm!(
                    "wsr.ps {0}",
                    "rsync",
                    in(reg) self.prev_ps,
                    options(nostack)
                );
            }
        }

        #[cfg(target_arch = "riscv32")]
        {
            if (self.prev_mstatus & (1 << 3)) != 0 {
                // JUSTIFICATION: Restores `mstatus.MIE` only when it was set
                // prior to acquiring `MmioRmwGuard`; omitting `nomem` prevents
                // LLVM from hoisting unmasking above the lock release.
                // SAFETY: `self.prev_mstatus` was captured from `mstatus` on
                // this core and bit 3 (`MIE`) was set prior to `acquire`.
                unsafe {
                    core::arch::asm!("csrsi mstatus, 8", options(nostack));
                }
            }
        }
    }
}

/// Executes `f` inside the crate-wide MMIO RMW / ECO 3.10 critical section.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[inline]
pub(crate) fn with_mmio_rmw_lock<R, F: FnOnce() -> R>(f: F) -> R {
    let _guard = MmioRmwGuard::acquire();
    f()
}

/// Non-blocking RAII guard for [`MMIO_RMW_LOCK`] used by hard ISRs.
///
/// Unlike [`MmioRmwGuard`], this guard performs a single `compare_exchange`,
/// never spins, never calls `park_current_core_in_iram()`, and never raises
/// Xtensa `PS.INTLEVEL` to 15.
struct IsrMmioRmwGuard;

impl IsrMmioRmwGuard {
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[inline]
    fn try_acquire() -> Option<Self> {
        if MMIO_RMW_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return None;
        }
        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: ESP32 ECO 3.10 requires draining prior bus
            // transactions via `memw` before MMIO register reads.
            // SAFETY: `memw` orders memory operations with no memory operands.
            unsafe {
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        }
        Some(Self)
    }
}

impl Drop for IsrMmioRmwGuard {
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: Drain all MMIO writes before releasing the
            // cross-core spinlock.
            // SAFETY: `memw` orders memory operations with no memory operands.
            unsafe {
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        }
        MMIO_RMW_LOCK.store(false, Ordering::Release);
    }
}

/// Attempts to run `f` under [`MMIO_RMW_LOCK`] without blocking.
///
/// Returns `None` immediately when [`MMIO_RMW_LOCK`] is already held, avoiding
/// cross-core spinning, `park_current_core_in_iram()`, and prolonged `rsil 15`
/// masking inside hard ISRs. Callers must defer the guarded work (for example,
/// latching `WifiIrqNotify::latch_rx_reload_deferred`) when `None` is returned.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[inline]
#[must_use]
pub(crate) fn try_with_mmio_rmw_lock_isr<R, F: FnOnce() -> R>(f: F) -> Option<R> {
    let _guard = IsrMmioRmwGuard::try_acquire()?;
    Some(f())
}

/// ESP32 DPORT software interrupt 2 register (`DPORT_CPU_INTR_FROM_CPU_2_REG`),
/// used to trigger the cross-core ECO 3.10 IRAM park ISR on the peer core.
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
const DPORT_CPU_INTR_FROM_CPU_2_REG: u32 = 0x3FF0_00E4;

/// Bit 0 of [`DPORT_CPU_INTR_FROM_CPU_2_REG`]: assert/clear CPU interrupt 2.
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
const DPORT_CPU_INTR_FROM_CPU_2: u32 = 1 << 0;

/// Per-core flag indicating whether that core has registered the ECO 3.10
/// DPORT stall ISR via [`register_dual_core_dport_stall_isr`].
static CORE_STALL_ISR_REGISTERED: [AtomicBool; 2] =
    [AtomicBool::new(false), AtomicBool::new(false)];

/// Per-core IRAM park acknowledgment flag (`true` while that core is spinning
/// in IRAM with flash cache / DPORT reads idle).
static CORE_STALLED: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

/// Set to `true` by the DPORT lock holder while the peer core must remain
/// parked in IRAM; cleared when the lock drops.
static DPORT_STALL_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Host simulation latch mirroring `DPORT_CPU_INTR_FROM_CPU_2_REG`.
#[cfg(not(target_os = "none"))]
static HOST_DPORT_INTR_FROM_CPU_2: AtomicBool = AtomicBool::new(false);

/// Returns the active CPU core index (`0` = PRO_CPU, `1` = APP_CPU).
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[inline]
fn current_core_id() -> usize {
    #[cfg(target_arch = "xtensa")]
    {
        let prid: u32;
        // JUSTIFICATION: Reads the Xtensa `PRID` special register to distinguish
        // PRO_CPU (0) from APP_CPU (1) for dual-core DPORT stall handshakes.
        // SAFETY: `rsr.prid` is a read-only processor-ID register instruction.
        unsafe {
            core::arch::asm!(
                "rsr.prid {0}",
                out(reg) prid,
                options(nomem, nostack, preserves_flags)
            );
        }
        ((prid >> 13) & 1) as usize
    }
    #[cfg(all(not(target_os = "none"), test))]
    {
        test_sync::host_core_id()
    }
    #[cfg(all(not(target_arch = "xtensa"), any(target_os = "none", not(test))))]
    {
        0
    }
}

/// Registers the calling core as active for ESP32 ECO 3.10 cross-core DPORT
/// stall handshakes.
///
/// Must be called on each active core before [`with_dual_core_dport_lock`]
/// is used; if the peer core has not registered, [`with_dual_core_dport_lock`]
/// falls back to single-core locking.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub fn register_dual_core_dport_stall_isr() {
    let core = current_core_id();
    CORE_STALLED[core].store(false, Ordering::Release);
    CORE_STALL_ISR_REGISTERED[core].store(true, Ordering::Release);
}

/// Parks the current core in IRAM while `DPORT_STALL_REQUESTED` is asserted,
/// raising `PS.INTLEVEL` to 15 on Xtensa so higher-priority ISRs cannot
/// preempt the parked core and touch flash cache or DPORT registers.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[inline]
fn park_current_core_in_iram() {
    #[cfg(target_arch = "xtensa")]
    let prev_ps = {
        let ps: u32;
        // JUSTIFICATION: Masking all local interrupts on the parked core prevents
        // higher-priority ISRs from running flash-resident code or DPORT reads
        // during the ESP32 ECO 3.10 stall window.
        // SAFETY: `rsil` raises PS.INTLEVEL to 15 atomically and `wsr.ps` restores it below.
        unsafe {
            core::arch::asm!("rsil {0}, 15", out(reg) ps, options(nostack));
        }
        ps
    };
    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    {
        // JUSTIFICATION: Clears the `DPORT_CPU_INTR_FROM_CPU_2_REG` software
        // interrupt latch before acknowledging the IRAM park state.
        // SAFETY: `DPORT_CPU_INTR_FROM_CPU_2_REG` is a valid 4-byte aligned
        // ESP32 DPORT register; writing `0` clears CPU interrupt 2.
        unsafe {
            core::ptr::write_volatile(DPORT_CPU_INTR_FROM_CPU_2_REG as *mut u32, 0);
            core::arch::asm!("memw", options(nostack, preserves_flags));
        }
    }
    let core = current_core_id();
    if DPORT_STALL_REQUESTED.load(Ordering::Acquire) {
        CORE_STALLED[core].store(true, Ordering::Release);
        while DPORT_STALL_REQUESTED.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        CORE_STALLED[core].store(false, Ordering::Release);
    }
    #[cfg(target_arch = "xtensa")]
    {
        // JUSTIFICATION: Restores prior Xtensa interrupt mask after unparking.
        // SAFETY: `prev_ps` was captured from `rsil` on this core above.
        unsafe {
            core::arch::asm!(
                "wsr.ps {0}",
                "rsync",
                in(reg) prev_ps,
                options(nostack)
            );
        }
    }
}

/// Xtensa C-ABI interrupt handler for `ETS_FROM_CPU_INTR2_SOURCE`, placed in
/// `.iram1.text` so the peer core can park safely during DPORT/flash ops.
///
/// # Safety
/// Must only be invoked as the `DPORT_CPU_INTR_FROM_CPU_2_REG` ISR on Xtensa.
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
#[link_section = ".iram1.text"]
pub unsafe extern "C" fn dual_core_dport_stall_isr(_arg: *mut core::ffi::c_void) {
    park_current_core_in_iram();
}

/// RAII guard for the ESP32 ECO 3.10 cross-core DPORT stall critical section.
struct DualCoreDportGuard {
    _mmio_guard: MmioRmwGuard,
    stalled_peer: Option<usize>,
}

impl DualCoreDportGuard {
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[inline]
    fn acquire() -> Self {
        let mmio_guard = MmioRmwGuard::acquire();
        #[cfg(any(
            all(target_arch = "xtensa", feature = "esp32"),
            not(target_os = "none")
        ))]
        let stalled_peer = {
            let this_cpu = current_core_id();
            let other_cpu = 1 - this_cpu;
            if CORE_STALL_ISR_REGISTERED[other_cpu].load(Ordering::Acquire) {
                DPORT_STALL_REQUESTED.store(true, Ordering::Release);
                #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
                {
                    // JUSTIFICATION: Asserts `DPORT_CPU_INTR_FROM_CPU_2_REG` to
                    // trigger the peer core's IRAM park ISR for ECO 3.10 safety.
                    // SAFETY: `DPORT_CPU_INTR_FROM_CPU_2_REG` is a valid 4-byte
                    // aligned ESP32 DPORT register; `MmioRmwGuard` holds the
                    // cross-core lock and masks local interrupts.
                    unsafe {
                        core::ptr::write_volatile(
                            DPORT_CPU_INTR_FROM_CPU_2_REG as *mut u32,
                            DPORT_CPU_INTR_FROM_CPU_2,
                        );
                        core::arch::asm!("memw", options(nostack, preserves_flags));
                    }
                }
                #[cfg(not(target_os = "none"))]
                {
                    HOST_DPORT_INTR_FROM_CPU_2.store(true, Ordering::Release);
                }
                while !CORE_STALLED[other_cpu].load(Ordering::Acquire) {
                    core::hint::spin_loop();
                }
                Some(other_cpu)
            } else {
                None
            }
        };
        #[cfg(all(
            target_os = "none",
            not(all(target_arch = "xtensa", feature = "esp32"))
        ))]
        let stalled_peer = None;

        Self {
            _mmio_guard: mmio_guard,
            stalled_peer,
        }
    }
}

impl Drop for DualCoreDportGuard {
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[inline]
    fn drop(&mut self) {
        if let Some(other_cpu) = self.stalled_peer {
            DPORT_STALL_REQUESTED.store(false, Ordering::Release);
            while CORE_STALLED[other_cpu].load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
        }
    }
}

/// Executes `f` inside the cross-core DPORT / ECO 3.10 critical section.
///
/// Acquires [`MmioRmwGuard`], triggers `DPORT_CPU_INTR_FROM_CPU_2_REG` to park
/// the peer core in IRAM when the peer ISR is registered (falling back to
/// single-core locking when inactive), runs `f`, and releases the peer core on
/// drop.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[inline]
pub fn with_dual_core_dport_lock<R>(f: impl FnOnce() -> R) -> R {
    let _guard = DualCoreDportGuard::acquire();
    f()
}

/// Non-elidable calibrated cycle delay on Xtensa using `rsr.ccount`, split into
/// bounded 1 ms chunks (`240_000` cycles << `u32::MAX / 2`) so large `us`
/// values can never saturate to `u32::MAX` and wrap-spin forever.
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
#[inline]
fn xtensa_delay_us_ccount(us: u32) {
    const CYCLES_PER_US: u32 = 240;
    const CHUNK_US: u32 = 1_000;
    let mut remaining = us;
    while remaining > 0 {
        let chunk = remaining.min(CHUNK_US);
        let target_cycles = chunk * CYCLES_PER_US;
        let start: u32;
        // JUSTIFICATION: Reading Xtensa CCOUNT provides a non-elidable hardware
        // cycle counter for calibrated reset pulse durations.
        // SAFETY: `rsr.ccount` only reads the processor cycle counter register.
        unsafe {
            core::arch::asm!(
                "rsr.ccount {0}",
                out(reg) start,
                options(nomem, nostack, preserves_flags)
            );
        }
        loop {
            let now: u32;
            // JUSTIFICATION: Volatile CCOUNT read prevents LLVM from eliding the
            // hardware reset hold loop.
            // SAFETY: `rsr.ccount` only reads the processor cycle counter register.
            unsafe {
                core::arch::asm!(
                    "rsr.ccount {0}",
                    out(reg) now,
                    options(nomem, nostack, preserves_flags)
                );
            }
            if now.wrapping_sub(start) >= target_cycles {
                break;
            }
        }
        remaining -= chunk;
    }
}

// ============================================================================
// Host Simulation State (not(target_os = "none"))
// ============================================================================

#[cfg(not(target_os = "none"))]
static MOCK_CHANNEL: AtomicU8 = AtomicU8::new(1);
#[cfg(not(target_os = "none"))]
static MOCK_AGC_ENABLED: AtomicBool = AtomicBool::new(true);
#[cfg(not(target_os = "none"))]
static MOCK_RX_ENABLED: AtomicBool = AtomicBool::new(false);
#[cfg(not(target_os = "none"))]
static MOCK_MAX_TX_POWER_QDBM: AtomicI8 = AtomicI8::new(0);
#[cfg(not(target_os = "none"))]
static MOCK_BB_WDT_ENABLED: AtomicBool = AtomicBool::new(false);
#[cfg(not(target_os = "none"))]
static MOCK_LOW_RATE_DISABLED: AtomicBool = AtomicBool::new(false);
#[cfg(not(target_os = "none"))]
static MOCK_LOW_RATE_ENABLED: AtomicBool = AtomicBool::new(false);
#[cfg(not(target_os = "none"))]
static MOCK_PWCTRL_BG_CALLS: AtomicU32 = AtomicU32::new(0);
#[cfg(not(target_os = "none"))]
static MOCK_BANDWIDTH: AtomicU8 = AtomicU8::new(WifiBandwidth::Ht20 as u8);
#[cfg(not(target_os = "none"))]
static MOCK_LAST_CAL_MODE: AtomicU8 = AtomicU8::new(u8::MAX);
#[cfg(not(target_os = "none"))]
static MOCK_CAL_CHECK_FAIL: AtomicBool = AtomicBool::new(false);

#[cfg(not(target_os = "none"))]
/// Snapshot of the host-side PHY mock state for test inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostPhyMockState {
    /// Active 802.11 2.4 GHz channel (1..=14).
    pub channel: u8,
    /// Whether Wi-Fi automatic gain control (AGC) is currently active.
    pub agc_enabled: bool,
    /// Whether Wi-Fi RX baseband reception is enabled.
    pub rx_enabled: bool,
    /// Whether RF PHY hardware is active.
    pub phy_enabled: bool,
    /// Maximum RF TX power in quarter-dBm units.
    pub max_tx_power_qdbm: i8,
    /// Whether baseband watchdog interrupt is armed.
    pub bb_wdt_enabled: bool,
    /// Whether legacy 802.11b 1Mbps/2Mbps CCK low rates are disabled.
    pub low_rate_disabled: bool,
    /// Number of background TX power control recalibration cycles run.
    pub pwctrl_bg_calls: u32,
    /// Configured 802.11n channel bandwidth (`Ht20` / `Ht40`).
    pub bandwidth: WifiBandwidth,
    /// Most recent `PhyCalMode` passed to `register_chipv7_phy` / session init.
    pub last_cal_mode: Option<PhyCalMode>,
}

#[cfg(not(target_os = "none"))]
/// Captures a snapshot of the host mock PHY state.
#[must_use]
pub fn host_mock_snapshot() -> HostPhyMockState {
    let last_cal_mode = match MOCK_LAST_CAL_MODE.load(Ordering::SeqCst) {
        0 => Some(PhyCalMode::Partial),
        1 => Some(PhyCalMode::None),
        2 => Some(PhyCalMode::Full),
        _ => None,
    };
    HostPhyMockState {
        channel: MOCK_CHANNEL.load(Ordering::SeqCst),
        agc_enabled: MOCK_AGC_ENABLED.load(Ordering::SeqCst),
        rx_enabled: MOCK_RX_ENABLED.load(Ordering::SeqCst),
        phy_enabled: is_phy_session_active(),
        max_tx_power_qdbm: MOCK_MAX_TX_POWER_QDBM.load(Ordering::SeqCst),
        bb_wdt_enabled: MOCK_BB_WDT_ENABLED.load(Ordering::SeqCst),
        low_rate_disabled: MOCK_LOW_RATE_DISABLED.load(Ordering::SeqCst),
        pwctrl_bg_calls: MOCK_PWCTRL_BG_CALLS.load(Ordering::SeqCst),
        bandwidth: WifiBandwidth::from_u8(MOCK_BANDWIDTH.load(Ordering::SeqCst)),
        last_cal_mode,
    }
}

#[cfg(not(target_os = "none"))]
/// Resets the host mock PHY state to baseline defaults.
pub fn host_mock_reset() {
    MOCK_CHANNEL.store(1, Ordering::SeqCst);
    MOCK_AGC_ENABLED.store(true, Ordering::SeqCst);
    MOCK_RX_ENABLED.store(false, Ordering::SeqCst);
    PHY_SESSION_COUNT.store(0, Ordering::SeqCst);
    MOCK_MAX_TX_POWER_QDBM.store(0, Ordering::SeqCst);
    MOCK_BB_WDT_ENABLED.store(false, Ordering::SeqCst);
    MOCK_LOW_RATE_DISABLED.store(false, Ordering::SeqCst);
    MOCK_LOW_RATE_ENABLED.store(false, Ordering::SeqCst);
    MOCK_PWCTRL_BG_CALLS.store(0, Ordering::SeqCst);
    MOCK_BANDWIDTH.store(WifiBandwidth::Ht20 as u8, Ordering::SeqCst);
    MOCK_LAST_CAL_MODE.store(u8::MAX, Ordering::SeqCst);
    MOCK_CAL_CHECK_FAIL.store(false, Ordering::SeqCst);
    ACTIVE_REG_DOMAIN.store(RegulatoryDomain::Etsi as u8, Ordering::SeqCst);
}

#[cfg(not(target_os = "none"))]
/// Configures whether the next host `PhyCalMode::Partial` check simulates
/// `ESP_CAL_DATA_CHECK_FAIL` and falls back to `PhyCalMode::Full`.
pub fn host_mock_set_cal_check_fail(fail: bool) {
    MOCK_CAL_CHECK_FAIL.store(fail, Ordering::SeqCst);
}

#[cfg(not(target_os = "none"))]
/// Returns whether 802.11b low-rate CCK modulation is enabled on host.
#[must_use]
pub fn host_mock_is_low_rate_enabled() -> bool {
    MOCK_LOW_RATE_ENABLED.load(Ordering::SeqCst)
}

#[cfg(not(target_os = "none"))]
/// Sets the mock PHY hardware enabled state on host.
pub fn host_mock_set_phy_enabled(enabled: bool) {
    PHY_SESSION_COUNT.store(usize::from(enabled), Ordering::SeqCst);
}

// ============================================================================
// Xtensa Hardware FFI & Guards (target_arch = "xtensa")
// ============================================================================

// JUSTIFICATION: Symbols provided by pinned `esp-wifi-sys-esp32` (`0.4.0`)
// `libphy.a` and `libcoexist.a` archives on ESP32 Xtensa targets; RF/PA
// calibration registers are undocumented in public hardware manuals.
// SAFETY: Signatures match ESP-IDF v5.x `libphy.a` / `libcoexist.a` Xtensa
// calling convention (32-bit register-promoted integer args in a2..a5),
// verified via `xtensa-esp32-elf-objdump -d` on `libphy.a` and `libnet80211.a`
// (`wl_chm.o::chm_phy_change_channel$constprop$0`).
// DEVIATION R8-8: Target-conditional extern FFI block selects ESP32 libphy symbols. Approved by Jose Molina on 2026-12-14.
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
extern "C" {
    // Disassembly of `libphy.a` (`esp-wifi-sys-esp32 0.4.0`) and `wl_chm.o`
    // proves `phy_change_channel_nomac(a2, a3, a4, a5)` takes `(a2=freq_mhz: u16,
    // a3=1, a4=0, a5=sec_chan: i8)` (`0` for HT20, `2` for HT40+, `3` for HT40-)
    // and internally runs `chip_v7_set_chan_nomac` -> `chip_v7_set_chan_misc(chan)`.
    fn phy_change_channel_nomac(freq_mhz: u16, bw_unused: u8, zero: u8, ext_chan: i8);
    fn disable_wifi_agc();
    fn enable_wifi_agc();
    fn phy_set_most_tpw(max_tx_power_qdbm: i8);
    fn bb_wdt_int_enable(enable: u32);
    fn tx_pwctrl_background(en: u32, calibrate_now: u32);
    fn phy_disable_low_rate();
    fn phy_enable_low_rate();
    fn coex_bt_high_prio();
}

// JUSTIFICATION: Symbols provided by pinned `esp-wifi-sys-esp32s3` (`0.4.0`)
// `libphy.a` on ESP32-S3 Xtensa targets; RF/PA calibration registers are
// undocumented in public hardware manuals.
// SAFETY: Signatures match ESP-IDF v5.x ESP32-S3 `libphy.a` Xtensa LX7
// calling convention (32-bit register-promoted integer args in a2..a5),
// verified via `xtensa-esp32s3-elf-objdump -d`. All calls are serialized via
// `with_mmio_rmw_lock` with validated args.
// DEVIATION R8-8: Target-conditional extern FFI block selects ESP32-S3 libphy symbols. Approved by Jose Molina on 2026-12-14.
#[cfg(all(target_arch = "xtensa", feature = "esp32s3", not(feature = "esp32")))]
extern "C" {
    fn ram_disable_wifi_agc();
    fn ram_enable_wifi_agc();
    fn phy_change_channel(freq_mhz: u16, bw_unused: u8, zero: u8, ext_chan: i8) -> i32;
    fn phy_set_most_tpw(power_qdbm: i8);
    fn tx_pwctrl_background(en: u32, calibrate_now: u32);
    fn phy_disable_low_rate();
    fn phy_enable_low_rate();
}

/// Total buffer length reserved for persisted PHY calibration payloads
/// (`24`-byte header + `1904`-byte `esp_phy_calibration_data_t`).
pub const PHY_CAL_DATA_LEN: usize = 1928;

/// Calibration mode passed to `libphy`'s `register_chipv7_phy`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhyCalMode {
    /// Partial RF calibration using previously stored calibration data.
    Partial = 0,
    /// Skip RF calibration (e.g. deep-sleep wakeup).
    None = 1,
    /// Full RF calibration, regenerating all calibration tables.
    Full = 2,
}

/// Optional persistent storage hook for ESP32 RF calibration data
/// (`GAP-18`), allowing cold boots to skip full RF calibration when cached
/// calibration bytes are available.
pub trait PhyCalibrationStore {
    /// Loads previously saved calibration bytes into `buf`.
    /// Returns `Some(len)` when valid cached data was loaded.
    fn load(&mut self, buf: &mut [u8]) -> Option<usize>;

    /// Saves newly generated calibration bytes after PHY initialization.
    fn save(&mut self, data: &[u8]);
}

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
const PHY_INIT_DATA_DEFAULT: esp_wifi_sys_esp32::include::esp_phy_init_data_t =
    esp_wifi_sys_esp32::include::esp_phy_init_data_t {
        params: [
            3, 3, 0x05, 0x09, 0x06, 0x05, 0x03, 0x06, 0x05, 0x04, 0x06, 0x04, 0x05, 0x00, 0x00,
            0x00, 0x00, 0x05, 0x09, 0x06, 0x05, 0x03, 0x06, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0xfc, 0xfc, 0xfe, 0xf0, 0xf0, 0xf0, 0xe0, 0xe0, 0xe0, 0x18, 0x18,
            0x18, 80, 72, 66, 60, 56, 52, 0, 1, 1, 2, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0,
        ],
    };

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
const CAL_STRUCT_LEN: usize =
    core::mem::size_of::<esp_wifi_sys_esp32::include::esp_phy_calibration_data_t>();

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
fn cal_data_from_bytes(buf: &[u8]) -> esp_wifi_sys_esp32::include::esp_phy_calibration_data_t {
    let mut out = esp_wifi_sys_esp32::include::esp_phy_calibration_data_t {
        version: [0; 4],
        mac: [0; 6],
        opaque: [0; 1894],
    };
    if buf.len() >= CAL_STRUCT_LEN {
        out.version.copy_from_slice(&buf[0..4]);
        out.mac.copy_from_slice(&buf[4..10]);
        out.opaque.copy_from_slice(&buf[10..1904]);
    }
    out
}

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
fn cal_data_to_bytes(
    cal: &esp_wifi_sys_esp32::include::esp_phy_calibration_data_t,
    out: &mut [u8; PHY_CAL_DATA_LEN],
) {
    out[0..4].copy_from_slice(&cal.version);
    out[4..10].copy_from_slice(&cal.mac);
    out[10..1904].copy_from_slice(&cal.opaque);
}

/// RAII session guard for active Xtensa PHY and PHY clock initialization.
///
/// Dropping this session automatically disables PHY and PHY clocks in reverse
/// initialization order via `esp_phy` RAII guards; out-of-band shutdown is
/// intentionally disallowed.
pub struct XtensaPhySession {
    #[cfg(target_os = "none")]
    _init_guard: esp_phy::PhyInitGuard<'static>,
    #[cfg(target_os = "none")]
    _clock_guard: esp_phy::PhyClockGuard<'static>,
    #[cfg(not(target_os = "none"))]
    _host_marker: (),
}

impl XtensaPhySession {
    /// Initializes PHY and PHY clocks using an optional
    /// [`PhyCalibrationStore`] hook, returning an RAII session token.
    ///
    /// When `force_full` is `false` and `store.load` yields valid calibration
    /// data, `PhyCalMode::Partial` is attempted first; if the store is empty
    /// or `register_chipv7_phy` reports `ESP_CAL_DATA_CHECK_FAIL`, calibration
    /// falls back to `PhyCalMode::Full` and persists the new bytes via
    /// `store.save`.
    #[inline]
    pub fn new_with_cal_store<S: PhyCalibrationStore>(store: &mut S, force_full: bool) -> Self {
        #[cfg(not(target_os = "none"))]
        {
            let mut cal_buf = [0u8; PHY_CAL_DATA_LEN];
            let loaded = if force_full {
                None
            } else {
                store.load(&mut cal_buf).filter(|&len| len > 0)
            };

            let check_failed = MOCK_CAL_CHECK_FAIL.swap(false, Ordering::SeqCst);
            if loaded.is_some() && !check_failed {
                MOCK_LAST_CAL_MODE.store(PhyCalMode::Partial as u8, Ordering::SeqCst);
            } else {
                MOCK_LAST_CAL_MODE.store(PhyCalMode::Full as u8, Ordering::SeqCst);
                cal_buf[0..4].copy_from_slice(&[0xC4, 0x1B, 0xA7, 0x01]);
                store.save(&cal_buf);
            }

            let _ = PHY_SESSION_COUNT.fetch_add(1, Ordering::AcqRel);
            Self { _host_marker: () }
        }

        #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
        {
            let _ = core::hint::black_box(esp_wifi_sys_esp32::force_rf_clock_link());
            Self::enable_dport_wifi_clocks();
            sanitize_esp32_analog_test_mux();
            let clock_guard = with_mmio_rmw_lock(esp_phy::enable_phy_clock);

            let mut cal_buf = [0u8; PHY_CAL_DATA_LEN];
            let loaded_len = if force_full {
                None
            } else {
                store
                    .load(&mut cal_buf)
                    .filter(|&len| len >= CAL_STRUCT_LEN)
            };

            let init_guard = if loaded_len.is_some() {
                let mut raw_1904 = [0u8; CAL_STRUCT_LEN];
                raw_1904.copy_from_slice(&cal_buf[..CAL_STRUCT_LEN]);
                let set_ok = esp_phy::set_phy_calibration_data(&raw_1904).is_ok();
                let guard = esp_phy::enable_phy();

                let mut cal_struct = cal_data_from_bytes(&cal_buf);
                let check_failed = if set_ok {
                    matches!(
                        esp_phy::last_calibration_result(),
                        Some(esp_phy::CalibrationResult::DataCheckFailed)
                    )
                } else {
                    let res = with_mmio_rmw_lock(|| {
                        // JUSTIFICATION: Calls `libphy.a` `register_chipv7_phy`
                        // with validated `esp_phy_calibration_data_t` and `PhyCalMode`.
                        // SAFETY: `PHY_INIT_DATA_DEFAULT` and `cal_struct` are valid,
                        // aligned structs; call is serialized under `with_mmio_rmw_lock`.
                        unsafe {
                            esp_wifi_sys_esp32::include::register_chipv7_phy(
                                &PHY_INIT_DATA_DEFAULT,
                                &mut cal_struct,
                                PhyCalMode::Partial
                                    as esp_wifi_sys_esp32::include::esp_phy_calibration_mode_t,
                            )
                        }
                    });
                    res == esp_wifi_sys_esp32::include::ESP_CAL_DATA_CHECK_FAIL as i32
                };

                if check_failed {
                    let mut fresh = cal_data_from_bytes(&[]);
                    let full_res = with_mmio_rmw_lock(|| {
                        // JUSTIFICATION: Fallback to `PhyCalMode::Full` when cached
                        // calibration data fails checksum/version validation.
                        // SAFETY: `PHY_INIT_DATA_DEFAULT` and `fresh` are valid structs;
                        // call is serialized under `with_mmio_rmw_lock`.
                        unsafe {
                            esp_wifi_sys_esp32::include::register_chipv7_phy(
                                &PHY_INIT_DATA_DEFAULT,
                                &mut fresh,
                                PhyCalMode::Full
                                    as esp_wifi_sys_esp32::include::esp_phy_calibration_mode_t,
                            )
                        }
                    });
                    if full_res == 0 {
                        cal_data_to_bytes(&fresh, &mut cal_buf);
                        cal_buf[CAL_STRUCT_LEN..].fill(0);
                        store.save(&cal_buf);
                    }
                }
                guard
            } else {
                let guard = esp_phy::enable_phy();
                let mut fresh = cal_data_from_bytes(&[]);
                let full_res = with_mmio_rmw_lock(|| {
                    // JUSTIFICATION: Performs full RF calibration via `libphy.a`
                    // `register_chipv7_phy` on cold boot or forced recalibration.
                    // SAFETY: `PHY_INIT_DATA_DEFAULT` and `fresh` are valid structs;
                    // call is serialized under `with_mmio_rmw_lock`.
                    unsafe {
                        esp_wifi_sys_esp32::include::register_chipv7_phy(
                            &PHY_INIT_DATA_DEFAULT,
                            &mut fresh,
                            PhyCalMode::Full
                                as esp_wifi_sys_esp32::include::esp_phy_calibration_mode_t,
                        )
                    }
                });
                if full_res == 0 {
                    cal_data_to_bytes(&fresh, &mut cal_buf);
                    cal_buf[CAL_STRUCT_LEN..].fill(0);
                    store.save(&cal_buf);
                }
                guard
            };

            let _ = PHY_SESSION_COUNT.fetch_add(1, Ordering::AcqRel);
            Self {
                _init_guard: init_guard,
                _clock_guard: clock_guard,
            }
        }

        #[cfg(all(
            target_os = "none",
            not(all(target_arch = "xtensa", feature = "esp32"))
        ))]
        {
            #[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
            let _ = core::hint::black_box(esp_wifi_sys_esp32s3::force_rf_clock_link());
            const CAL_PAYLOAD_LEN: usize = 1904;
            let clock_guard = esp_phy::enable_phy_clock();
            let mut cal_buf = [0u8; PHY_CAL_DATA_LEN];
            let loaded = if force_full {
                None
            } else {
                store
                    .load(&mut cal_buf)
                    .filter(|&len| len >= CAL_PAYLOAD_LEN)
            };
            let set_cal_ok = if loaded.is_some() {
                let mut raw_1904 = [0u8; CAL_PAYLOAD_LEN];
                raw_1904.copy_from_slice(&cal_buf[..CAL_PAYLOAD_LEN]);
                esp_phy::set_phy_calibration_data(&raw_1904).is_ok()
            } else {
                false
            };
            let init_guard = esp_phy::enable_phy();
            let data_check_failed = matches!(
                esp_phy::last_calibration_result(),
                Some(esp_phy::CalibrationResult::DataCheckFailed)
            );
            if Self::should_backup_non_esp32_calibration(loaded, set_cal_ok, data_check_failed) {
                let mut fresh_1904 = [0u8; CAL_PAYLOAD_LEN];
                if esp_phy::backup_phy_calibration_data(&mut fresh_1904).is_ok() {
                    cal_buf[..CAL_PAYLOAD_LEN].copy_from_slice(&fresh_1904);
                    cal_buf[CAL_PAYLOAD_LEN..].fill(0);
                    store.save(&cal_buf);
                }
            }
            let _ = PHY_SESSION_COUNT.fetch_add(1, Ordering::AcqRel);
            Self {
                _init_guard: init_guard,
                _clock_guard: clock_guard,
            }
        }
    }

    /// Returns `true` when non-ESP32 bare-metal PHY calibration must be backed up and saved.
    #[cfg(any(
        test,
        all(
            target_os = "none",
            not(all(target_arch = "xtensa", feature = "esp32"))
        )
    ))]
    #[inline]
    const fn should_backup_non_esp32_calibration(
        loaded: Option<usize>,
        set_cal_ok: bool,
        data_check_failed: bool,
    ) -> bool {
        loaded.is_none() || !set_cal_ok || data_check_failed
    }

    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    fn enable_dport_wifi_clocks() {
        const RTC_CNTL_DIG_PWC_REG: u32 = 0x3FF4_8084;
        const RTC_CNTL_WIFI_FORCE_PD: u32 = 1 << 17;
        const RTC_CNTL_DIG_ISO_REG: u32 = 0x3FF4_8088;
        const RTC_CNTL_WIFI_FORCE_ISO: u32 = 1 << 28;
        const RTC_CNTL_HOLD_FORCE_REG: u32 = 0x3FF4_80C8;
        const RTC_IO_DIG_PAD_HOLD_REG: u32 = 0x3FF4_8474;
        const RTC_CNTL_DG_PAD_MASK: u32 = (1 << 15) | (1 << 14) | (1 << 13) | (1 << 12) | (1 << 11);
        const MODEM_RESET_FIELD_WHEN_PU: u32 = 0x0000_021D;

        with_dual_core_dport_lock(|| {
            // JUSTIFICATION: Powering up the ESP32 Wi-Fi/RF domain, enabling
            // all modem/BB/FE/MAC/RNG clocks, pulsing modem reset, and
            // releasing RTC isolation require volatile MMIO read-modify-writes
            // under the ECO 3.10 dual-core DPORT lock.
            // SAFETY: `DPORT_WIFI_CLK_EN_REG`, `DPORT_CORE_RST_EN_REG`,
            // `RTC_CNTL_*`, and `RTC_IO_DIG_PAD_HOLD_REG` are valid 4-byte
            // aligned ESP32 MMIO registers. Interrupts are masked, the peer
            // core is parked in IRAM, and `memw` fences order writes.
            unsafe {
                core::ptr::write_volatile(RTC_CNTL_HOLD_FORCE_REG as *mut u32, 0);
                core::ptr::write_volatile(RTC_IO_DIG_PAD_HOLD_REG as *mut u32, 0);
                core::arch::asm!("memw", options(nostack, preserves_flags));

                let clk_ptr = DPORT_WIFI_CLK_EN_REG as *mut u32;
                core::ptr::write_volatile(clk_ptr, u32::MAX);
                core::arch::asm!("memw", options(nostack, preserves_flags));
                let _ = core::ptr::read_volatile(clk_ptr);
                core::arch::asm!("memw", options(nostack, preserves_flags));

                let pwc_ptr = RTC_CNTL_DIG_PWC_REG as *mut u32;
                let pwc = core::ptr::read_volatile(pwc_ptr);
                core::ptr::write_volatile(pwc_ptr, pwc & !RTC_CNTL_WIFI_FORCE_PD);
                core::arch::asm!("memw", options(nostack, preserves_flags));
                xtensa_delay_us_ccount(20);

                let rst_ptr = DPORT_CORE_RST_EN_REG as *mut u32;
                let rst = core::ptr::read_volatile(rst_ptr);
                core::ptr::write_volatile(rst_ptr, rst | MODEM_RESET_FIELD_WHEN_PU);
                core::arch::asm!("memw", options(nostack, preserves_flags));
                let _ = core::ptr::read_volatile(rst_ptr);
                core::ptr::write_volatile(rst_ptr, rst & !MODEM_RESET_FIELD_WHEN_PU);
                core::arch::asm!("memw", options(nostack, preserves_flags));
                let _ = core::ptr::read_volatile(rst_ptr);
                core::arch::asm!("memw", options(nostack, preserves_flags));

                let iso_ptr = RTC_CNTL_DIG_ISO_REG as *mut u32;
                let iso = core::ptr::read_volatile(iso_ptr);
                core::ptr::write_volatile(
                    iso_ptr,
                    iso & !(RTC_CNTL_WIFI_FORCE_ISO | RTC_CNTL_DG_PAD_MASK),
                );
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        });
    }

    /// Initializes PHY and PHY clocks, returning an RAII session token.
    #[inline]
    #[must_use]
    // DEVIATION R5-1: File-wide assertion ratio in phy_bridge.rs is below 2.0 under S-5, and non-Result constructor cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn new() -> Self {
        // DEVIATION R8-8: Target-conditional host simulation vs bare-metal Xtensa PHY session initialization. Approved by Jose Molina on 2026-12-14.
        #[cfg(not(target_os = "none"))]
        {
            let _ = PHY_SESSION_COUNT.fetch_add(1, Ordering::AcqRel);
            Self { _host_marker: () }
        }
        // DEVIATION R8-8: Target-conditional ESP32 RF clock, DPORT, analog mux, and esp_phy initialization. Approved by Jose Molina on 2026-12-14.
        #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
        {
            // Link-anchor return value is discarded after black-box retention.
            let _ = core::hint::black_box(esp_wifi_sys_esp32::force_rf_clock_link());
            Self::enable_dport_wifi_clocks();
            sanitize_esp32_analog_test_mux();

            let clock_guard = with_mmio_rmw_lock(esp_phy::enable_phy_clock);
            let init_guard = esp_phy::enable_phy();
            let _ = PHY_SESSION_COUNT.fetch_add(1, Ordering::AcqRel);

            Self {
                _init_guard: init_guard,
                _clock_guard: clock_guard,
            }
        }
        // DEVIATION R8-8: Target-conditional non-ESP32 bare-metal PHY session initialization. Approved by Jose Molina on 2026-12-14.
        #[cfg(all(
            target_os = "none",
            not(all(target_arch = "xtensa", feature = "esp32"))
        ))]
        {
            // DEVIATION R8-8: Target-conditional ESP32-S3 RF clock link anchor. Approved by Jose Molina on 2026-12-14.
            #[cfg(all(target_arch = "xtensa", feature = "esp32s3"))]
            let _ = core::hint::black_box(esp_wifi_sys_esp32s3::force_rf_clock_link());
            let clock_guard = esp_phy::enable_phy_clock();
            let init_guard = esp_phy::enable_phy();
            let _ = PHY_SESSION_COUNT.fetch_add(1, Ordering::AcqRel);

            Self {
                _init_guard: init_guard,
                _clock_guard: clock_guard,
            }
        }
    }

    /// Resets the Wi-Fi MAC core and coexistence state while holding an active
    /// PHY session. Caller must ensure RX/TX DMA is stopped first.
    #[inline]
    pub fn reset_mac_and_coex(&mut self) -> Result<(), PhyBridgeError> {
        phy_reset_mac_and_coex()
    }
}

/// Clears ESP32 RTC analog test-mux routing (`RTC_CNTL_TEST_MUX_REG[31:29]`)
/// and resets `APB_SARADC_SAR2_PATT_TAB1..4` to `0x0F0F_0F0F` under
/// `with_mmio_rmw_lock`. No-op on host and non-ESP32 targets.
#[inline]
// DEVIATION R5-1: File-wide assertion ratio in phy_bridge.rs is below 2.0 under S-5, and void hardware sanitizer cannot return Result. Approved by Jose Molina on 2026-12-14.
// DEVIATION R6-4: Public visibility retained for louder-esp32-app early-boot analog mux cleanup. Approved by Jose Molina on 2026-12-14.
pub fn sanitize_esp32_analog_test_mux() {
    // DEVIATION R8-8: ESP32 RTC/SARADC MMIO addresses exist only on Xtensa esp32 targets. Approved by Jose Molina on 2026-12-14.
    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    {
        const RTC_CNTL_TEST_MUX_REG: usize = 0x3FF4_80A8;
        const RTC_CNTL_TEST_MUX_CLEAR_MASK: u32 = 0xE000_0000;
        const APB_SARADC_SAR2_PATT_TAB1_REG: usize = 0x3FF6_602C;
        const APB_SARADC_SAR2_PATT_TAB2_REG: usize = 0x3FF6_6030;
        const APB_SARADC_SAR2_PATT_TAB3_REG: usize = 0x3FF6_6034;
        const APB_SARADC_SAR2_PATT_TAB4_REG: usize = 0x3FF6_6038;
        const APB_SARADC_SAR2_PATT_TAB_REGS: [usize; 4] = [
            APB_SARADC_SAR2_PATT_TAB1_REG,
            APB_SARADC_SAR2_PATT_TAB2_REG,
            APB_SARADC_SAR2_PATT_TAB3_REG,
            APB_SARADC_SAR2_PATT_TAB4_REG,
        ];
        const SAR2_PATT_TAB_DEFAULT: u32 = 0x0F0F_0F0F;

        with_mmio_rmw_lock(|| {
            // JUSTIFICATION: Sanitizes RTC analog test-mux and SAR2 pattern
            // table registers before `esp_phy` initialization so RF/ADC pads
            // are not left in an analog test state across soft resets.
            // SAFETY: `RTC_CNTL_TEST_MUX_REG` and `APB_SARADC_SAR2_PATT_TAB1..4`
            // are valid 4-byte aligned ESP32 MMIO registers; access is
            // serialized under `with_mmio_rmw_lock` and ordered with `memw`.
            // DEVIATION R9-1: Direct volatile MMIO writes and Xtensa `memw` fence require unsafe. Approved by Jose Molina on 2026-12-14.
            unsafe {
                // DEVIATION R9-2: Fixed 4-byte-aligned ESP32 RTC MMIO address requires raw pointer cast. Approved by Jose Molina on 2026-12-14.
                let test_mux_ptr = RTC_CNTL_TEST_MUX_REG as *mut u32;
                let test_mux = core::ptr::read_volatile(test_mux_ptr);
                core::ptr::write_volatile(test_mux_ptr, test_mux & !RTC_CNTL_TEST_MUX_CLEAR_MASK);
                for reg_addr in APB_SARADC_SAR2_PATT_TAB_REGS {
                    // DEVIATION R9-2: Fixed 4-byte-aligned ESP32 SARADC MMIO address requires raw pointer cast. Approved by Jose Molina on 2026-12-14.
                    let patt_ptr = reg_addr as *mut u32;
                    core::ptr::write_volatile(patt_ptr, SAR2_PATT_TAB_DEFAULT);
                }
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        });
    }
}

impl Drop for XtensaPhySession {
    fn drop(&mut self) {
        let mut cur = PHY_SESSION_COUNT.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(1);
            match PHY_SESSION_COUNT.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Default for XtensaPhySession {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Cross-Platform Unified PHY Bridge API
// ============================================================================

/// Enables Wi-Fi reception in the PHY layer.
pub fn phy_enable_rx() {
    #[cfg(not(target_os = "none"))]
    {
        MOCK_RX_ENABLED.store(true, Ordering::SeqCst);
    }
    #[cfg(target_os = "none")]
    {
        with_mmio_rmw_lock(|| {
            esp_phy::enable_phy_with_wifi_rx();
        });
    }
}

/// Disables Wi-Fi reception in the PHY layer.
pub fn phy_disable_rx() {
    #[cfg(not(target_os = "none"))]
    {
        MOCK_RX_ENABLED.store(false, Ordering::SeqCst);
    }
    #[cfg(target_os = "none")]
    {
        with_mmio_rmw_lock(|| {
            esp_phy::disable_phy_with_wifi_rx();
        });
    }
}

/// Resets Wi-Fi hardware MAC, synchronizes coexistence, and clears RX DMA.
///
/// Restricted to crate-internal callers and gated on [`is_phy_session_active`]
/// so external code must hold an [`XtensaPhySession`] (`M-072`). Guards all
/// `DPORT_*` and `RX_CTRL_REG` RMWs with the cross-core/ISR ECO 3.10 spinlock
/// and holds the MAC reset pulse for a calibrated 10 us via `CCOUNT`.
///
/// # Errors
///
/// Returns [`PhyBridgeError::PhySessionInactive`] if no PHY session is active.
pub(crate) fn phy_reset_mac_and_coex() -> Result<(), PhyBridgeError> {
    if !is_phy_session_active() {
        return Err(PhyBridgeError::PhySessionInactive);
    }
    #[cfg(not(all(target_arch = "xtensa", feature = "esp32")))]
    {
        with_mmio_rmw_lock(|| {
            // Host / non-ESP32 targets: MAC reset is driven via ChipLmacHal::enable_wifi_clocks_and_reset.
        });
    }
    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    {
        with_dual_core_dport_lock(|| {
            // JUSTIFICATION: Hardware Wi-Fi MAC core reset, clock gating, and
            // RX DMA state clearing require direct MMIO writes and fences
            // under ECO 3.10 dual-core interrupt-masked serialization.
            // SAFETY: DPORT_WIFI_CLK_EN_REG, DPORT_CORE_RST_EN_REG, and
            // RX_CTRL_REG are valid 4-byte aligned ESP32 hardware MMIO
            // registers. Peer core is parked in IRAM and `coex_bt_high_prio`
            // is serialized under the lock.
            unsafe {
                let clk_ptr = DPORT_WIFI_CLK_EN_REG as *mut u32;
                let clk = core::ptr::read_volatile(clk_ptr);
                core::ptr::write_volatile(
                    clk_ptr,
                    clk | (DPORT_WIFI_CLK_WIFI_EN_M | DPORT_WIFI_CLK_WIFI_BT_COMMON_M),
                );
                core::arch::asm!("memw", options(nostack, preserves_flags));

                let rst_ptr = DPORT_CORE_RST_EN_REG as *mut u32;
                let rst = core::ptr::read_volatile(rst_ptr);
                core::ptr::write_volatile(rst_ptr, rst | DPORT_WIFIMAC_RST);
                core::arch::asm!("memw", options(nostack, preserves_flags));

                // Hold reset for >= 10 us using non-elidable CCOUNT loop.
                xtensa_delay_us_ccount(10);

                let rst_active = core::ptr::read_volatile(rst_ptr);
                core::ptr::write_volatile(rst_ptr, rst_active & !DPORT_WIFIMAC_RST);
                core::arch::asm!("memw", options(nostack, preserves_flags));

                coex_bt_high_prio();

                let rx_ctrl_ptr = RX_CTRL_REG as *mut u32;
                let rx_ctrl = core::ptr::read_volatile(rx_ctrl_ptr);
                core::ptr::write_volatile(rx_ctrl_ptr, rx_ctrl & 0x7FFF_FFFF);
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        });
    }
    Ok(())
}

// DEVIATION R5-1: File-wide assertion ratio in phy_bridge.rs is below 2.0 under S-5, and ensure_phy is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
fn ensure_phy(condition: bool, error: PhyBridgeError) -> Result<(), PhyBridgeError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Computes `(freq_mhz, sec_chan)` matching `libnet80211.a::wl_chm.o::chm_set_current_channel`
/// (`2412 + 5*(ch - 1)` MHz for `1..=13`, `2484` MHz for `14`; `±10` MHz and
/// `sec_chan = 2`/`3` for HT40 `Above`/`Below`; `sec_chan = 0` for 20 MHz chip mode).
// DEVIATION R5-1: File-wide assertion ratio in phy_bridge.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
fn channel_to_libphy_freq_and_ext(
    primary: u8,
    sec_offset: HtSecondaryOffset,
    max_chan: u8,
) -> Result<(u16, i8), PhyBridgeError> {
    ensure_phy(
        (1..=14).contains(&max_chan),
        PhyBridgeError::InvalidChannel(max_chan),
    )?;
    ensure_phy(
        primary >= 1 && primary <= max_chan,
        PhyBridgeError::InvalidChannel(primary),
    )?;
    let base_freq: u16 = if primary == 14 {
        2484
    } else {
        2412 + 5 * u16::from(primary - 1)
    };
    match sec_offset {
        HtSecondaryOffset::None => Ok((base_freq, 0)),
        HtSecondaryOffset::Above => {
            ensure_phy(
                primary <= 9 && primary.saturating_add(4) <= max_chan,
                PhyBridgeError::InvalidChannel(primary),
            )?;
            Ok((base_freq + 10, 2))
        }
        HtSecondaryOffset::Below => {
            ensure_phy(
                (5..=13).contains(&primary),
                PhyBridgeError::InvalidChannel(primary),
            )?;
            Ok((base_freq - 10, 3))
        }
    }
}

/// Switches the Wi-Fi RF channel with explicit HT20/HT40 secondary channel
/// offset (`None`, `Above`, `Below`), validating against the active
/// regulatory domain's maximum channel and passing exact MHz + `wl_chm.o`
/// `sec_chan` parameters to `libphy.a`.
// DEVIATION R5-1: File-wide assertion ratio in phy_bridge.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
// DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
pub fn phy_switch_channel(
    primary: u8,
    sec_offset: HtSecondaryOffset,
) -> Result<(), PhyBridgeError> {
    let max_chan = phy_regulatory_domain().max_channel();
    let (freq_mhz, sec_chan) = channel_to_libphy_freq_and_ext(primary, sec_offset, max_chan)?;
    ensure_phy(
        (2412..=2484).contains(&freq_mhz),
        PhyBridgeError::InvalidChannel(primary),
    )?;
    ensure_phy(
        matches!(sec_chan, 0 | 2 | 3),
        PhyBridgeError::InvalidChannel(primary),
    )?;

    let bw = if sec_offset == HtSecondaryOffset::None {
        WifiBandwidth::Ht20
    } else {
        WifiBandwidth::Ht40
    };

    // DEVIATION R8-8: Target-conditional host mock channel state update. Approved by Jose Molina on 2026-12-14.
    #[cfg(not(target_os = "none"))]
    {
        let _ = (freq_mhz, sec_chan);
        MOCK_AGC_ENABLED.store(false, Ordering::SeqCst);
        MOCK_CHANNEL.store(primary, Ordering::SeqCst);
        MOCK_BANDWIDTH.store(bw as u8, Ordering::SeqCst);
        MOCK_AGC_ENABLED.store(true, Ordering::SeqCst);
    }

    // DEVIATION R8-8: Target-conditional unsupported bare-metal fallback branch. Approved by Jose Molina on 2026-12-14.
    #[cfg(all(
        target_os = "none",
        not(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))
    ))]
    {
        let _ = (bw, freq_mhz, sec_chan);
        return Err(PhyBridgeError::UnsupportedTarget);
    }

    // DEVIATION R8-8: Target-conditional ESP32 libphy channel switch FFI call. Approved by Jose Molina on 2026-12-14.
    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    {
        ensure_phy(is_phy_session_active(), PhyBridgeError::PhySessionInactive)?;
        let bw_val = bw as u8;
        with_mmio_rmw_lock(|| {
            XTENSA_CHANNEL.store(primary, Ordering::SeqCst);
            XTENSA_BANDWIDTH.store(bw_val, Ordering::SeqCst);
            // JUSTIFICATION: `libphy.a::phy_change_channel_nomac` requires MHz
            // center frequency and `wl_chm.o` secondary-channel code under AGC guard.
            // SAFETY: Serialized via `with_mmio_rmw_lock`; PHY session is active
            // and `(freq_mhz, sec_chan)` are validated within `2412..=2484` MHz.
            // DEVIATION R9-1: Calling `libphy.a` extern C RF synthesizer functions requires unsafe. Approved by Jose Molina on 2026-12-14.
            unsafe {
                disable_wifi_agc();
                phy_change_channel_nomac(freq_mhz, 1, 0, sec_chan);
                enable_wifi_agc();
            }
        });
    }

    // DEVIATION R8-8: Target-conditional ESP32-S3 libphy channel switch FFI call. Approved by Jose Molina on 2026-12-14.
    #[cfg(all(target_arch = "xtensa", feature = "esp32s3", not(feature = "esp32")))]
    {
        ensure_phy(is_phy_session_active(), PhyBridgeError::PhySessionInactive)?;
        let bw_val = bw as u8;
        let rc = with_mmio_rmw_lock(|| {
            // JUSTIFICATION: ESP32-S3 `libphy.a::phy_change_channel` requires MHz
            // center frequency and `wl_chm.o` secondary-channel code under AGC guard.
            // SAFETY: Serialized via `with_mmio_rmw_lock`; PHY session is active
            // and `(freq_mhz, sec_chan)` are validated within `2412..=2484` MHz.
            // DEVIATION R9-1: Calling ESP32-S3 `libphy.a` extern C RF synthesizer functions requires unsafe. Approved by Jose Molina on 2026-12-14.
            let rc = unsafe {
                ram_disable_wifi_agc();
                let rc = phy_change_channel(freq_mhz, 1, 0, sec_chan);
                ram_enable_wifi_agc();
                rc
            };
            if rc == 0 {
                XTENSA_CHANNEL.store(primary, Ordering::SeqCst);
                XTENSA_BANDWIDTH.store(bw_val, Ordering::SeqCst);
            }
            rc
        });
        if rc != 0 {
            return Err(PhyBridgeError::ChannelSwitchFailed(rc));
        }
    }

    // DEVIATION R8-8: Target-conditional Ok completion for supported host/Xtensa builds. Approved by Jose Molina on 2026-12-14.
    #[cfg(any(
        not(target_os = "none"),
        all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3"))
    ))]
    Ok(())
}

/// Switches the Wi-Fi RF channel in 20 MHz mode, validating against the
/// active regulatory domain's maximum channel.
pub fn phy_switch_channel_20mhz(chan: u8) -> Result<(), PhyBridgeError> {
    phy_switch_channel(chan, HtSecondaryOffset::None)
}

/// Checked variant of [`phy_arm_bb_wdt`] requiring an active PHY session and
/// returning [`PhyBridgeError::UnsupportedTarget`] on unsupported bare-metal targets.
///
/// On ESP32-S3, `libphy.a` has no separate `bb_wdt_int_enable` symbol, so this
/// succeeds as a no-op once a PHY session is active.
pub fn try_phy_arm_bb_wdt(enable: bool) -> Result<(), PhyBridgeError> {
    phy_arm_bb_wdt_inner(enable, true)
}

/// Configures the baseband hardware watchdog interrupt enable state.
pub fn phy_arm_bb_wdt(enable: bool) {
    let _ = phy_arm_bb_wdt_inner(enable, false);
}

fn phy_arm_bb_wdt_inner(
    #[cfg_attr(
        all(target_arch = "xtensa", feature = "esp32s3", not(feature = "esp32")),
        allow(unused_variables)
    )]
    enable: bool,
    #[cfg_attr(
        all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")),
        allow(unused_variables)
    )]
    require_session: bool,
) -> Result<(), PhyBridgeError> {
    #[cfg(not(target_os = "none"))]
    {
        with_mmio_rmw_lock(|| {
            if require_session && !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            MOCK_BB_WDT_ENABLED.store(enable, Ordering::SeqCst);
            Ok(())
        })
    }
    #[cfg(all(
        target_os = "none",
        not(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))
    ))]
    {
        let _ = enable;
        if require_session && !is_phy_session_active() {
            return Err(PhyBridgeError::PhySessionInactive);
        }
        Err(PhyBridgeError::UnsupportedTarget)
    }
    #[cfg(all(target_arch = "xtensa", feature = "esp32s3", not(feature = "esp32")))]
    {
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            Ok(())
        })
    }
    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    {
        let en_val = if enable { 1_u32 } else { 0_u32 };
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            // JUSTIFICATION: Configures hardware baseband watchdog in libphy.
            // SAFETY: `bb_wdt_int_enable` accepts 0 or 1 and PHY session is active
            // under `with_mmio_rmw_lock`.
            unsafe {
                bb_wdt_int_enable(en_val);
            }
            Ok(())
        })
    }
}

/// Checked variant of [`phy_set_max_tx_power_qdbm`] requiring an active PHY
/// session and returning [`PhyBridgeError::UnsupportedTarget`] on unsupported
/// bare-metal targets.
pub fn try_phy_set_max_tx_power_qdbm(power_qdbm: i8) -> Result<(), PhyBridgeError> {
    phy_set_max_tx_power_qdbm_inner(power_qdbm, true)
}

/// Sets maximum RF transmit power ceiling in quarter-dBm units, clamped to
/// safe ESP32 PA bounds ([`MIN_TX_POWER_QDBM`]..=[`MAX_TX_POWER_QDBM`]).
pub fn phy_set_max_tx_power_qdbm(power_qdbm: i8) {
    let _ = phy_set_max_tx_power_qdbm_inner(power_qdbm, false);
}

fn phy_set_max_tx_power_qdbm_inner(
    power_qdbm: i8,
    #[cfg_attr(
        all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")),
        allow(unused_variables)
    )]
    require_session: bool,
) -> Result<(), PhyBridgeError> {
    let clamped = power_qdbm.clamp(MIN_TX_POWER_QDBM, MAX_TX_POWER_QDBM);
    #[cfg(not(target_os = "none"))]
    {
        with_mmio_rmw_lock(|| {
            if require_session && !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            MOCK_MAX_TX_POWER_QDBM.store(clamped, Ordering::SeqCst);
            Ok(())
        })
    }
    #[cfg(all(
        target_os = "none",
        not(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))
    ))]
    {
        let _ = clamped;
        if require_session && !is_phy_session_active() {
            return Err(PhyBridgeError::PhySessionInactive);
        }
        Err(PhyBridgeError::UnsupportedTarget)
    }
    #[cfg(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))]
    {
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            // JUSTIFICATION: Programs maximum RF TX power ceiling in libphy.
            // SAFETY: `clamped` is bounded within ESP-IDF PA limits 8..=84 qdBm,
            // PHY session is active, and call is serialized under `with_mmio_rmw_lock`.
            unsafe {
                phy_set_most_tpw(clamped);
            }
            Ok(())
        })
    }
}

/// Sets the Wi-Fi RF transmit power ceiling in quarter-dBm units (`GAP-15`).
///
/// Updates the host mock state on host targets and forwards to
/// [`phy_set_max_tx_power_qdbm`] on Xtensa hardware.
pub fn set_tx_power_qdbm(qdbm: i8) {
    phy_set_max_tx_power_qdbm(qdbm);
}

#[cfg(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))]
static XTENSA_CHANNEL: AtomicU8 = AtomicU8::new(1);
#[cfg(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))]
static XTENSA_BANDWIDTH: AtomicU8 = AtomicU8::new(0);

/// Checked variant of [`set_bandwidth`] requiring an active PHY session and
/// returning [`PhyBridgeError::UnsupportedTarget`] on unsupported bare-metal targets.
pub fn try_set_bandwidth(bw: WifiBandwidth) -> Result<(), PhyBridgeError> {
    set_bandwidth_inner(bw, true)
}

/// Configures the Wi-Fi channel bandwidth (`Ht20` or `Ht40`) (`GAP-15`).
///
/// Updates the host mock state on host targets and retunes the Xtensa RF/BB
/// bandwidth via `phy_change_channel_nomac` / `phy_change_channel` without
/// touching CSI's `phy_chan_filt_set` (`0x3FF5_CC0C` / `0x3FF5_C074`).
// DEVIATION R5-1: File-wide assertion ratio in phy_bridge.rs is below 2.0 under S-5, and void public API cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
// DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
pub fn set_bandwidth(bw: WifiBandwidth) {
    let _ = set_bandwidth_inner(bw, false);
}

#[cfg(any(
    test,
    all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3"))
))]
fn apply_bandwidth_retune<F>(
    bw_slot: &AtomicU8,
    chan: u8,
    bw: WifiBandwidth,
    retune_hw: F,
) -> Result<(), PhyBridgeError>
where
    F: FnOnce(u16, i8) -> i32,
{
    let sec_offset = match bw {
        WifiBandwidth::Ht20 => HtSecondaryOffset::None,
        WifiBandwidth::Ht40 if chan <= 9 => HtSecondaryOffset::Above,
        WifiBandwidth::Ht40 if chan <= 13 => HtSecondaryOffset::Below,
        WifiBandwidth::Ht40 => HtSecondaryOffset::None,
    };
    let (freq_mhz, sec_chan) = channel_to_libphy_freq_and_ext(chan, sec_offset, 14)?;
    let rc = retune_hw(freq_mhz, sec_chan);
    if rc != 0 {
        return Err(PhyBridgeError::ChannelSwitchFailed(rc));
    }
    bw_slot.store(bw as u8, Ordering::SeqCst);
    Ok(())
}

fn set_bandwidth_inner(
    bw: WifiBandwidth,
    #[cfg_attr(
        all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")),
        allow(unused_variables)
    )]
    require_session: bool,
) -> Result<(), PhyBridgeError> {
    // DEVIATION R8-8: Target-conditional host mock bandwidth state update. Approved by Jose Molina on 2026-12-14.
    #[cfg(not(target_os = "none"))]
    {
        with_mmio_rmw_lock(|| {
            if require_session && !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            MOCK_BANDWIDTH.store(bw as u8, Ordering::SeqCst);
            Ok(())
        })
    }
    // DEVIATION R8-8: Target-conditional no-op on unsupported bare-metal targets. Approved by Jose Molina on 2026-12-14.
    #[cfg(all(
        target_os = "none",
        not(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))
    ))]
    {
        let _ = bw;
        if require_session && !is_phy_session_active() {
            return Err(PhyBridgeError::PhySessionInactive);
        }
        Err(PhyBridgeError::UnsupportedTarget)
    }
    // DEVIATION R8-8: Target-conditional ESP32 hardware bandwidth retune. Approved by Jose Molina on 2026-12-14.
    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    {
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            let chan = XTENSA_CHANNEL.load(Ordering::SeqCst).clamp(1, 14);
            apply_bandwidth_retune(&XTENSA_BANDWIDTH, chan, bw, |freq_mhz, sec_chan| {
                // JUSTIFICATION: Retunes ESP32 CBW20/CBW40 via `phy_change_channel_nomac`
                // (`bb_bss_cbw40`) without corrupting `0x3FF5_CC0C` via CSI `phy_chan_filt_set`.
                // SAFETY: `freq_mhz` (`2412..=2484`) and `sec_chan` (`0/2/3`) are validated,
                // PHY session is active, and access is serialized under `with_mmio_rmw_lock`.
                // DEVIATION R9-1: Calling ESP32 `libphy.a` extern C bandwidth/channel setup requires unsafe. Approved by Jose Molina on 2026-12-14.
                unsafe {
                    disable_wifi_agc();
                    phy_change_channel_nomac(freq_mhz, 1, 0, sec_chan);
                    enable_wifi_agc();
                }
                0
            })
        })
    }
    // DEVIATION R8-8: Target-conditional ESP32-S3 hardware bandwidth retune. Approved by Jose Molina on 2026-12-14.
    #[cfg(all(target_arch = "xtensa", feature = "esp32s3", not(feature = "esp32")))]
    {
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            let chan = XTENSA_CHANNEL.load(Ordering::SeqCst).clamp(1, 14);
            apply_bandwidth_retune(&XTENSA_BANDWIDTH, chan, bw, |freq_mhz, sec_chan| {
                // JUSTIFICATION: Retunes ESP32-S3 CBW20/CBW40 via `phy_change_channel`.
                // SAFETY: `freq_mhz` and `sec_chan` are validated under `with_mmio_rmw_lock`.
                // DEVIATION R9-1: Calling ESP32-S3 `libphy.a` extern C bandwidth/channel setup requires unsafe. Approved by Jose Molina on 2026-12-14.
                unsafe {
                    ram_disable_wifi_agc();
                    let rc = phy_change_channel(freq_mhz, 1, 0, sec_chan);
                    ram_enable_wifi_agc();
                    rc
                }
            })
        })
    }
}

/// Checked variant of [`phy_disable_11b_low_rate`] requiring an active PHY
/// session and returning [`PhyBridgeError::UnsupportedTarget`] on unsupported
/// bare-metal targets.
pub fn try_phy_disable_11b_low_rate() -> Result<(), PhyBridgeError> {
    phy_disable_11b_low_rate_inner(true)
}

/// Disables legacy 802.11b 1Mbps and 2Mbps CCK low data rates.
pub fn phy_disable_11b_low_rate() {
    let _ = phy_disable_11b_low_rate_inner(false);
}

fn phy_disable_11b_low_rate_inner(
    #[cfg_attr(
        all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")),
        allow(unused_variables)
    )]
    require_session: bool,
) -> Result<(), PhyBridgeError> {
    #[cfg(not(target_os = "none"))]
    {
        with_mmio_rmw_lock(|| {
            if require_session && !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            MOCK_LOW_RATE_DISABLED.store(true, Ordering::SeqCst);
            MOCK_LOW_RATE_ENABLED.store(false, Ordering::SeqCst);
            Ok(())
        })
    }
    #[cfg(all(
        target_os = "none",
        not(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))
    ))]
    {
        if require_session && !is_phy_session_active() {
            return Err(PhyBridgeError::PhySessionInactive);
        }
        Err(PhyBridgeError::UnsupportedTarget)
    }
    #[cfg(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))]
    {
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            // JUSTIFICATION: Disables 802.11b CCK low rates to save airtime.
            // SAFETY: `phy_disable_low_rate` takes no args, PHY session is active, and serialized.
            unsafe {
                phy_disable_low_rate();
            }
            Ok(())
        })
    }
}

/// Checked variant of [`phy_set_low_rate_enabled`] requiring an active PHY
/// session and returning [`PhyBridgeError::UnsupportedTarget`] on unsupported
/// bare-metal targets.
pub fn try_phy_set_low_rate_enabled(enabled: bool) -> Result<(), PhyBridgeError> {
    phy_set_low_rate_enabled_inner(enabled, true)
}

/// Enables or disables legacy 802.11b 1Mbps/2Mbps CCK low rates.
pub fn phy_set_low_rate_enabled(enabled: bool) {
    let _ = phy_set_low_rate_enabled_inner(enabled, false);
}

fn phy_set_low_rate_enabled_inner(
    enabled: bool,
    #[cfg_attr(
        all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")),
        allow(unused_variables)
    )]
    require_session: bool,
) -> Result<(), PhyBridgeError> {
    #[cfg(not(target_os = "none"))]
    {
        with_mmio_rmw_lock(|| {
            if require_session && !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            MOCK_LOW_RATE_ENABLED.store(enabled, Ordering::SeqCst);
            MOCK_LOW_RATE_DISABLED.store(!enabled, Ordering::SeqCst);
            Ok(())
        })
    }
    #[cfg(all(
        target_os = "none",
        not(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))
    ))]
    {
        let _ = enabled;
        if require_session && !is_phy_session_active() {
            return Err(PhyBridgeError::PhySessionInactive);
        }
        Err(PhyBridgeError::UnsupportedTarget)
    }
    #[cfg(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))]
    {
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            // JUSTIFICATION: Controls 802.11b CCK low-rate state in libphy.
            // SAFETY: Both FFI symbols take no args, PHY session is active, and serialized.
            unsafe {
                if enabled {
                    phy_enable_low_rate();
                } else {
                    phy_disable_low_rate();
                }
            }
            Ok(())
        })
    }
}

/// Checked variant of [`phy_run_tx_pwctrl_bg`] requiring an active PHY session
/// and returning [`PhyBridgeError::UnsupportedTarget`] on unsupported bare-metal targets.
pub fn try_phy_run_tx_pwctrl_bg() -> Result<(), PhyBridgeError> {
    phy_run_tx_pwctrl_bg_inner(true)
}

/// Runs a single background TX power control recalibration cycle.
pub fn phy_run_tx_pwctrl_bg() {
    let _ = phy_run_tx_pwctrl_bg_inner(false);
}

fn phy_run_tx_pwctrl_bg_inner(
    #[cfg_attr(
        all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")),
        allow(unused_variables)
    )]
    require_session: bool,
) -> Result<(), PhyBridgeError> {
    #[cfg(not(target_os = "none"))]
    {
        with_mmio_rmw_lock(|| {
            if require_session && !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            let _ = MOCK_PWCTRL_BG_CALLS.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
    #[cfg(all(
        target_os = "none",
        not(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))
    ))]
    {
        if require_session && !is_phy_session_active() {
            return Err(PhyBridgeError::PhySessionInactive);
        }
        Err(PhyBridgeError::UnsupportedTarget)
    }
    #[cfg(all(target_arch = "xtensa", any(feature = "esp32", feature = "esp32s3")))]
    {
        with_mmio_rmw_lock(|| {
            if !is_phy_session_active() {
                return Err(PhyBridgeError::PhySessionInactive);
            }
            // JUSTIFICATION: Performs background TX power calibration against
            // thermal drift in libphy.
            // SAFETY: Fixed valid control flags (en=1, cal=0), PHY session active, serialized.
            unsafe {
                tx_pwctrl_background(1, 0);
            }
            Ok(())
        })
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
pub(crate) mod test_sync {
    extern crate std;

    std::thread_local! {
        static HOST_CORE_ID: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    pub(crate) fn host_core_id() -> usize {
        HOST_CORE_ID.with(|id| id.get())
    }

    pub(crate) fn set_host_core_id(core_id: usize) {
        HOST_CORE_ID.with(|id| id.set(core_id & 1));
    }

    pub(crate) fn host_service_dport_stall_isr() -> bool {
        if super::HOST_DPORT_INTR_FROM_CPU_2.swap(false, super::Ordering::AcqRel) {
            super::park_current_core_in_iram();
            true
        } else {
            false
        }
    }

    pub(crate) fn host_mock_reset_dport_stall_state() {
        super::DPORT_STALL_REQUESTED.store(false, super::Ordering::Release);
        super::HOST_DPORT_INTR_FROM_CPU_2.store(false, super::Ordering::Release);
        for flag in &super::CORE_STALL_ISR_REGISTERED {
            flag.store(false, super::Ordering::Release);
        }
        for flag in &super::CORE_STALLED {
            flag.store(false, super::Ordering::Release);
        }
        set_host_core_id(0);
    }

    static HOST_PHY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(crate) fn lock_host_phy() -> std::sync::MutexGuard<'static, ()> {
        HOST_PHY_TEST_LOCK
            .lock()
            .expect("host phy test lock not poisoned")
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::test_sync::{
        host_mock_reset_dport_stall_state, host_service_dport_stall_isr, lock_host_phy,
        set_host_core_id,
    };
    use super::*;

    #[test]
    fn test_channel_validation_default_etsi_and_domains() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert_eq!(phy_regulatory_domain(), RegulatoryDomain::Etsi);
        assert!(matches!(
            phy_switch_channel_20mhz(0),
            Err(PhyBridgeError::InvalidChannel(0))
        ));
        assert!(phy_switch_channel_20mhz(13).is_ok());
        assert!(matches!(
            phy_switch_channel_20mhz(14),
            Err(PhyBridgeError::InvalidChannel(14))
        ));
        assert!(matches!(
            phy_switch_channel_20mhz(15),
            Err(PhyBridgeError::InvalidChannel(15))
        ));
        assert!(matches!(
            phy_switch_channel_20mhz(255),
            Err(PhyBridgeError::InvalidChannel(255))
        ));

        // FCC restricts to 1..=11 and rejects 12.
        phy_set_regulatory_domain(RegulatoryDomain::Fcc);
        assert!(phy_switch_channel_20mhz(11).is_ok());
        assert!(matches!(
            phy_switch_channel_20mhz(12),
            Err(PhyBridgeError::InvalidChannel(12))
        ));

        // Japan allows 1..=14, rejects 15.
        phy_set_regulatory_domain(RegulatoryDomain::Japan);
        assert!(phy_switch_channel_20mhz(14).is_ok());
        assert!(matches!(
            phy_switch_channel_20mhz(15),
            Err(PhyBridgeError::InvalidChannel(15))
        ));

        host_mock_reset();
    }

    #[test]
    fn test_channel_switching_and_agc_invariant() {
        let _guard = lock_host_phy();
        host_mock_reset();

        for chan in 1..=11 {
            assert!(phy_switch_channel_20mhz(chan).is_ok());
            let snap = host_mock_snapshot();
            assert_eq!(snap.channel, chan);
            assert!(snap.agc_enabled);
        }
    }

    #[test]
    fn test_rx_enable_disable() {
        let _guard = lock_host_phy();
        host_mock_reset();

        let initial = host_mock_snapshot();
        assert!(!initial.rx_enabled);

        phy_enable_rx();
        assert!(host_mock_snapshot().rx_enabled);

        phy_disable_rx();
        assert!(!host_mock_snapshot().rx_enabled);
    }

    #[test]
    fn test_bb_wdt_arming() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert!(!host_mock_snapshot().bb_wdt_enabled);

        phy_arm_bb_wdt(true);
        assert!(host_mock_snapshot().bb_wdt_enabled);

        phy_arm_bb_wdt(false);
        assert!(!host_mock_snapshot().bb_wdt_enabled);
    }

    #[test]
    fn test_max_tx_power_clamped() {
        let _guard = lock_host_phy();
        host_mock_reset();

        phy_set_max_tx_power_qdbm(78);
        assert_eq!(host_mock_snapshot().max_tx_power_qdbm, 78);

        phy_set_max_tx_power_qdbm(-10);
        assert_eq!(host_mock_snapshot().max_tx_power_qdbm, MIN_TX_POWER_QDBM);

        phy_set_max_tx_power_qdbm(120);
        assert_eq!(host_mock_snapshot().max_tx_power_qdbm, MAX_TX_POWER_QDBM);
    }

    #[test]
    fn test_low_rate_disable() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert!(!host_mock_snapshot().low_rate_disabled);

        phy_disable_11b_low_rate();
        assert!(host_mock_snapshot().low_rate_disabled);
    }

    #[test]
    fn test_tx_pwctrl_counter() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert_eq!(host_mock_snapshot().pwctrl_bg_calls, 0);

        for expected in 1..=5 {
            phy_run_tx_pwctrl_bg();
            assert_eq!(host_mock_snapshot().pwctrl_bg_calls, expected);
        }
    }

    #[test]
    fn test_phy_enabled_host_mock() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert!(!host_mock_snapshot().phy_enabled);
        assert!(!is_phy_session_active());

        host_mock_set_phy_enabled(true);
        assert!(host_mock_snapshot().phy_enabled);
        assert!(is_phy_session_active());

        host_mock_set_phy_enabled(false);
        assert!(!host_mock_snapshot().phy_enabled);
        assert!(!is_phy_session_active());
    }

    #[test]
    fn test_error_display_and_traits() {
        let err = PhyBridgeError::InvalidChannel(77);
        let cloned = err;
        assert_eq!(err, cloned);
        assert_eq!(err, PhyBridgeError::InvalidChannel(77));
        assert_ne!(err, PhyBridgeError::PhySessionInactive);
    }

    #[test]
    fn test_phy_reset_mac_and_coex_requires_active_session() {
        let _guard = lock_host_phy();
        host_mock_reset();

        // M-072: Must fail when no PHY session is active.
        assert_eq!(
            phy_reset_mac_and_coex(),
            Err(PhyBridgeError::PhySessionInactive)
        );

        host_mock_set_phy_enabled(true);
        assert_eq!(phy_reset_mac_and_coex(), Ok(()));

        host_mock_reset();
    }

    #[test]
    fn test_phy_set_low_rate_enabled() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert!(!host_mock_is_low_rate_enabled());
        phy_set_low_rate_enabled(true);
        assert!(host_mock_is_low_rate_enabled());
        phy_set_low_rate_enabled(false);
        assert!(!host_mock_is_low_rate_enabled());
    }

    #[test]
    fn test_with_dual_core_dport_lock_acquires_and_releases() {
        let _guard = lock_host_phy();
        assert!(!MMIO_RMW_LOCK.load(Ordering::Acquire));

        let out = with_dual_core_dport_lock(|| {
            assert!(MMIO_RMW_LOCK.load(Ordering::Acquire));
            42u32
        });

        assert_eq!(out, 42);
        assert!(!MMIO_RMW_LOCK.load(Ordering::Acquire));
    }

    #[test]
    fn test_dual_core_dport_stall_handshake() {
        let _guard = lock_host_phy();
        host_mock_reset();

        // Single-core fallback: when Core 1 ISR is inactive, lock must not hang.
        set_host_core_id(0);
        let fallback_out = with_dual_core_dport_lock(|| {
            assert!(MMIO_RMW_LOCK.load(Ordering::Acquire));
            7u32
        });
        assert_eq!(fallback_out, 7);

        // Dual-core handshake: spawn Core 1 thread that parks when FROM_CPU_INTR2 fires.
        let stop_core1 = std::sync::Arc::new(AtomicBool::new(false));
        let core1_ready = std::sync::Arc::new(AtomicBool::new(false));
        let core1_parked_seen = std::sync::Arc::new(AtomicBool::new(false));

        let stop_clone = std::sync::Arc::clone(&stop_core1);
        let ready_clone = std::sync::Arc::clone(&core1_ready);
        let parked_clone = std::sync::Arc::clone(&core1_parked_seen);

        let handle = std::thread::spawn(move || {
            set_host_core_id(1);
            register_dual_core_dport_stall_isr();
            ready_clone.store(true, Ordering::Release);

            while !stop_clone.load(Ordering::Acquire) {
                if host_service_dport_stall_isr() {
                    parked_clone.store(true, Ordering::Release);
                }
                std::thread::yield_now();
            }
        });

        while !core1_ready.load(Ordering::Acquire) {
            std::thread::yield_now();
        }

        let lock_out = with_dual_core_dport_lock(|| {
            assert!(
                CORE_STALLED[1].load(Ordering::Acquire),
                "peer Core 1 must be parked in IRAM before f() executes"
            );
            99u32
        });
        assert_eq!(lock_out, 99);
        assert!(
            !CORE_STALLED[1].load(Ordering::Acquire),
            "peer Core 1 must be released when dual-core DPORT lock drops"
        );

        stop_core1.store(true, Ordering::Release);
        let _ = handle.join();
        assert!(core1_parked_seen.load(Ordering::Acquire));
        host_mock_reset_dport_stall_state();
        host_mock_reset();
    }

    #[test]
    fn test_set_tx_power_qdbm_and_bandwidth() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert_eq!(host_mock_snapshot().bandwidth, WifiBandwidth::Ht20);

        set_tx_power_qdbm(64);
        assert_eq!(host_mock_snapshot().max_tx_power_qdbm, 64);

        set_tx_power_qdbm(127);
        assert_eq!(host_mock_snapshot().max_tx_power_qdbm, MAX_TX_POWER_QDBM);

        set_bandwidth(WifiBandwidth::Ht40);
        assert_eq!(host_mock_snapshot().bandwidth, WifiBandwidth::Ht40);

        set_bandwidth(WifiBandwidth::Ht20);
        assert_eq!(host_mock_snapshot().bandwidth, WifiBandwidth::Ht20);

        host_mock_reset();
    }

    struct MockCalStore {
        stored: Option<[u8; PHY_CAL_DATA_LEN]>,
        load_calls: usize,
        save_calls: usize,
    }

    impl MockCalStore {
        fn empty() -> Self {
            Self {
                stored: None,
                load_calls: 0,
                save_calls: 0,
            }
        }

        fn with_data(data: [u8; PHY_CAL_DATA_LEN]) -> Self {
            Self {
                stored: Some(data),
                load_calls: 0,
                save_calls: 0,
            }
        }
    }

    impl PhyCalibrationStore for MockCalStore {
        fn load(&mut self, buf: &mut [u8]) -> Option<usize> {
            self.load_calls += 1;
            let data = self.stored?;
            let n = buf.len().min(data.len());
            buf[..n].copy_from_slice(&data[..n]);
            Some(n)
        }

        fn save(&mut self, data: &[u8]) {
            self.save_calls += 1;
            let mut buf = [0u8; PHY_CAL_DATA_LEN];
            let n = buf.len().min(data.len());
            buf[..n].copy_from_slice(&data[..n]);
            self.stored = Some(buf);
        }
    }

    #[test]
    fn phy_cal_store_cold_boot_runs_full_and_saves_once() {
        let _guard = lock_host_phy();
        host_mock_reset();

        let mut store = MockCalStore::empty();
        let session = XtensaPhySession::new_with_cal_store(&mut store, false);

        assert_eq!(store.load_calls, 1);
        assert_eq!(store.save_calls, 1);
        assert!(store.stored.is_some());
        assert_eq!(host_mock_snapshot().last_cal_mode, Some(PhyCalMode::Full));
        assert!(is_phy_session_active());

        drop(session);
        assert!(!is_phy_session_active());
        host_mock_reset();
    }

    #[test]
    fn phy_cal_store_warm_boot_loads_and_runs_partial() {
        let _guard = lock_host_phy();
        host_mock_reset();

        let mut seed = [0xA5u8; PHY_CAL_DATA_LEN];
        seed[0..4].copy_from_slice(&[1, 2, 3, 4]);
        let mut store = MockCalStore::with_data(seed);

        let session = XtensaPhySession::new_with_cal_store(&mut store, false);

        assert_eq!(store.load_calls, 1);
        assert_eq!(store.save_calls, 0);
        assert_eq!(
            host_mock_snapshot().last_cal_mode,
            Some(PhyCalMode::Partial)
        );
        assert!(is_phy_session_active());

        drop(session);
        host_mock_reset();
    }

    #[test]
    fn phy_cal_store_corrupted_crc_falls_back_to_full_and_overwrites() {
        let _guard = lock_host_phy();
        host_mock_reset();

        let seed = [0x5Au8; PHY_CAL_DATA_LEN];
        let mut store = MockCalStore::with_data(seed);
        host_mock_set_cal_check_fail(true);

        let session = XtensaPhySession::new_with_cal_store(&mut store, false);

        assert_eq!(store.load_calls, 1);
        assert_eq!(store.save_calls, 1);
        assert_eq!(host_mock_snapshot().last_cal_mode, Some(PhyCalMode::Full));
        assert_ne!(store.stored, Some(seed));

        drop(session);
        host_mock_reset();
    }

    #[test]
    fn ht40_sgi_minstrel_wmm_phy_switch_channel() {
        let _guard = lock_host_phy();
        host_mock_reset();

        phy_switch_channel(6, HtSecondaryOffset::Above).expect("ht40 above");
        let snap = host_mock_snapshot();
        assert_eq!(snap.channel, 6);
        assert_eq!(snap.bandwidth, WifiBandwidth::Ht40);

        phy_switch_channel(11, HtSecondaryOffset::Below).expect("ht40 below");
        assert_eq!(host_mock_snapshot().channel, 11);
        assert_eq!(host_mock_snapshot().bandwidth, WifiBandwidth::Ht40);

        phy_switch_channel(1, HtSecondaryOffset::None).expect("ht20");
        assert_eq!(host_mock_snapshot().channel, 1);
        assert_eq!(host_mock_snapshot().bandwidth, WifiBandwidth::Ht20);

        host_mock_reset();
    }

    #[test]
    fn test_dual_core_dport_and_mmio_rmw_no_abba_deadlock() {
        let _guard = lock_host_phy();
        host_mock_reset_dport_stall_state();
        host_mock_reset();

        set_host_core_id(0);
        register_dual_core_dport_stall_isr();

        let core1_registered = std::sync::Arc::new(AtomicBool::new(false));
        let stop_core1 = std::sync::Arc::new(AtomicBool::new(false));
        let mmio_iters = std::sync::Arc::new(AtomicU32::new(0));

        let reg_c = std::sync::Arc::clone(&core1_registered);
        let stop_c = std::sync::Arc::clone(&stop_core1);
        let iters_c = std::sync::Arc::clone(&mmio_iters);

        // Core 1 continuously acquires `with_mmio_rmw_lock` without servicing any
        // external ISR, simulating `rsil 15` already active on Core 1.
        let core1 = std::thread::spawn(move || {
            set_host_core_id(1);
            register_dual_core_dport_stall_isr();
            reg_c.store(true, Ordering::Release);
            while !stop_c.load(Ordering::Acquire) {
                with_mmio_rmw_lock(|| {
                    let _ = iters_c.fetch_add(1, Ordering::Relaxed);
                });
                std::thread::yield_now();
            }
        });

        while !core1_registered.load(Ordering::Acquire) || mmio_iters.load(Ordering::Relaxed) == 0 {
            std::thread::yield_now();
        }

        // Core 0 acquires DualCoreDportGuard repeatedly; cooperative parking in
        // `MmioRmwGuard::acquire()` must break any AB-BA deadlock.
        for _ in 0..5 {
            let out = with_dual_core_dport_lock(|| {
                assert!(CORE_STALLED[1].load(Ordering::Acquire));
                77u32
            });
            assert_eq!(out, 77);
        }

        stop_core1.store(true, Ordering::Release);
        core1.join().expect("core 1 must not deadlock");
        assert!(mmio_iters.load(Ordering::Relaxed) > 0);

        // Spurious/late stall ISR when `DPORT_STALL_REQUESTED == false` must be a no-op.
        DPORT_STALL_REQUESTED.store(false, Ordering::Release);
        park_current_core_in_iram();
        assert!(!CORE_STALLED[0].load(Ordering::Acquire));

        host_mock_reset_dport_stall_state();
        host_mock_reset();
    }

    #[test]
    fn test_phy_session_refcount_survives_overlapping_drop() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert!(!is_phy_session_active());
        let s1 = XtensaPhySession::new();
        let s2 = XtensaPhySession::new();
        assert!(is_phy_session_active());
        assert!(host_mock_snapshot().phy_enabled);

        drop(s1);
        assert!(is_phy_session_active());
        assert!(host_mock_snapshot().phy_enabled);
        assert_eq!(phy_reset_mac_and_coex(), Ok(()));

        drop(s2);
        assert!(!is_phy_session_active());
        assert!(!host_mock_snapshot().phy_enabled);
        assert_eq!(
            phy_reset_mac_and_coex(),
            Err(PhyBridgeError::PhySessionInactive)
        );
        host_mock_reset();
    }

    #[test]
    fn test_try_phy_wrappers_require_active_session_and_low_rate_synced() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert_eq!(
            try_phy_arm_bb_wdt(true),
            Err(PhyBridgeError::PhySessionInactive)
        );
        assert_eq!(
            try_phy_set_max_tx_power_qdbm(60),
            Err(PhyBridgeError::PhySessionInactive)
        );
        assert_eq!(
            try_set_bandwidth(WifiBandwidth::Ht40),
            Err(PhyBridgeError::PhySessionInactive)
        );
        assert_eq!(
            try_phy_disable_11b_low_rate(),
            Err(PhyBridgeError::PhySessionInactive)
        );
        assert_eq!(
            try_phy_set_low_rate_enabled(true),
            Err(PhyBridgeError::PhySessionInactive)
        );
        assert_eq!(
            try_phy_run_tx_pwctrl_bg(),
            Err(PhyBridgeError::PhySessionInactive)
        );

        let _session = XtensaPhySession::new();
        assert_eq!(try_phy_set_low_rate_enabled(true), Ok(()));
        assert!(host_mock_is_low_rate_enabled());
        assert!(!host_mock_snapshot().low_rate_disabled);

        assert_eq!(try_phy_disable_11b_low_rate(), Ok(()));
        assert!(!host_mock_is_low_rate_enabled());
        assert!(host_mock_snapshot().low_rate_disabled);

        assert_eq!(try_phy_set_low_rate_enabled(false), Ok(()));
        assert!(!host_mock_is_low_rate_enabled());
        assert!(host_mock_snapshot().low_rate_disabled);

        drop(_session);
        host_mock_reset();
    }

    #[test]
    fn test_channel_to_libphy_freq_and_ext_matches_wl_chm_contract() {
        // 20 MHz (`HtSecondaryOffset::None`): `2412 + 5*(ch - 1)` for `1..=13`, `2484` for `14`, `sec_chan = 0`.
        assert_eq!(
            channel_to_libphy_freq_and_ext(1, HtSecondaryOffset::None, 13),
            Ok((2412, 0))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(6, HtSecondaryOffset::None, 13),
            Ok((2437, 0))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(13, HtSecondaryOffset::None, 13),
            Ok((2472, 0))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(14, HtSecondaryOffset::None, 14),
            Ok((2484, 0))
        );

        // HT40+ (`HtSecondaryOffset::Above`): `base_freq + 10`, `sec_chan = 2` (`ch in 1..=9`).
        assert_eq!(
            channel_to_libphy_freq_and_ext(1, HtSecondaryOffset::Above, 13),
            Ok((2422, 2))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(6, HtSecondaryOffset::Above, 13),
            Ok((2447, 2))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(9, HtSecondaryOffset::Above, 13),
            Ok((2462, 2))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(10, HtSecondaryOffset::Above, 14),
            Err(PhyBridgeError::InvalidChannel(10))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(8, HtSecondaryOffset::Above, 11),
            Err(PhyBridgeError::InvalidChannel(8))
        );

        // HT40- (`HtSecondaryOffset::Below`): `base_freq - 10`, `sec_chan = 3` (`ch in 5..=13`).
        assert_eq!(
            channel_to_libphy_freq_and_ext(5, HtSecondaryOffset::Below, 13),
            Ok((2422, 3))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(11, HtSecondaryOffset::Below, 11),
            Ok((2452, 3))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(13, HtSecondaryOffset::Below, 13),
            Ok((2462, 3))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(4, HtSecondaryOffset::Below, 13),
            Err(PhyBridgeError::InvalidChannel(4))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(14, HtSecondaryOffset::Below, 14),
            Err(PhyBridgeError::InvalidChannel(14))
        );
        assert_eq!(
            channel_to_libphy_freq_and_ext(0, HtSecondaryOffset::None, 13),
            Err(PhyBridgeError::InvalidChannel(0))
        );
    }

    #[test]
    fn test_should_backup_non_esp32_calibration() {
        // Missing cached calibration forces backup/save.
        assert!(XtensaPhySession::should_backup_non_esp32_calibration(
            None, false, false
        ));
        // Failed `set_phy_calibration_data` forces backup/save even when cache was loaded
        // and `DataCheckFailed` was not reported.
        assert!(XtensaPhySession::should_backup_non_esp32_calibration(
            Some(1904),
            false,
            false
        ));
        // `DataCheckFailed` forces backup/save even when `set_phy_calibration_data` succeeded.
        assert!(XtensaPhySession::should_backup_non_esp32_calibration(
            Some(1904),
            true,
            true
        ));
        // Valid cached calibration applied without check failure skips backup/save.
        assert!(!XtensaPhySession::should_backup_non_esp32_calibration(
            Some(1904),
            true,
            false
        ));
    }

    #[test]
    fn test_phy_session_concurrent_new_drop_mock_phy_enabled_consistency() {
        let _guard = lock_host_phy();
        host_mock_reset();

        assert!(!is_phy_session_active());
        assert!(!host_mock_snapshot().phy_enabled);

        let anchor = XtensaPhySession::new();
        assert!(is_phy_session_active());
        assert!(host_mock_snapshot().phy_enabled);

        let mut handles = std::vec::Vec::new();
        for _ in 0..4 {
            handles.push(std::thread::spawn(|| {
                for _ in 0..200 {
                    let s = XtensaPhySession::new();
                    assert!(is_phy_session_active());
                    assert!(host_mock_snapshot().phy_enabled);
                    drop(s);
                }
            }));
        }

        for _ in 0..200 {
            assert!(is_phy_session_active());
            assert!(host_mock_snapshot().phy_enabled);
            std::thread::yield_now();
        }

        for handle in handles {
            assert!(handle.join().is_ok());
        }

        assert!(is_phy_session_active());
        assert!(host_mock_snapshot().phy_enabled);

        drop(anchor);
        assert!(!is_phy_session_active());
        assert!(!host_mock_snapshot().phy_enabled);

        host_mock_reset();
    }

    #[test]
    fn test_apply_bandwidth_retune_updates_state_only_after_validation_and_hw_success() {
        let bw_slot = AtomicU8::new(WifiBandwidth::Ht20 as u8);

        // Invalid channel fails validation before invoking hardware retune and leaves state untouched.
        let mut called = false;
        let err = apply_bandwidth_retune(&bw_slot, 0, WifiBandwidth::Ht40, |_, _| {
            called = true;
            0
        });
        assert_eq!(err, Err(PhyBridgeError::InvalidChannel(0)));
        assert!(!called);
        assert_eq!(bw_slot.load(Ordering::SeqCst), WifiBandwidth::Ht20 as u8);

        // Non-zero hardware return code propagates ChannelSwitchFailed and leaves state untouched.
        let err = apply_bandwidth_retune(&bw_slot, 6, WifiBandwidth::Ht40, |freq, sec| {
            assert_eq!(freq, 2447);
            assert_eq!(sec, 2);
            -5
        });
        assert_eq!(err, Err(PhyBridgeError::ChannelSwitchFailed(-5)));
        assert_eq!(bw_slot.load(Ordering::SeqCst), WifiBandwidth::Ht20 as u8);

        // Zero hardware return code updates bandwidth slot and succeeds.
        let ok = apply_bandwidth_retune(&bw_slot, 11, WifiBandwidth::Ht40, |freq, sec| {
            assert_eq!(freq, 2452);
            assert_eq!(sec, 3);
            0
        });
        assert_eq!(ok, Ok(()));
        assert_eq!(bw_slot.load(Ordering::SeqCst), WifiBandwidth::Ht40 as u8);

        // Switching back to Ht20 updates bandwidth slot on success.
        let ok = apply_bandwidth_retune(&bw_slot, 11, WifiBandwidth::Ht20, |freq, sec| {
            assert_eq!(freq, 2462);
            assert_eq!(sec, 0);
            0
        });
        assert_eq!(ok, Ok(()));
        assert_eq!(bw_slot.load(Ordering::SeqCst), WifiBandwidth::Ht20 as u8);
    }

    #[test]
    fn test_try_with_mmio_rmw_lock_isr_nonblocking_and_skips_park() {
        let _guard = lock_host_phy();
        host_mock_reset_dport_stall_state();
        host_mock_reset();
        set_host_core_id(0);

        assert!(!MMIO_RMW_LOCK.load(Ordering::Acquire));
        let uncontended = try_with_mmio_rmw_lock_isr(|| {
            assert!(MMIO_RMW_LOCK.load(Ordering::Acquire));
            99u32
        });
        assert_eq!(uncontended, Some(99));
        assert!(!MMIO_RMW_LOCK.load(Ordering::Acquire));

        // Even with ECO 3.10 stall flags asserted, contended ISR lock attempts
        // must return `None` immediately without parking or running the closure.
        // Assert stall flags inside `with_mmio_rmw_lock` so a spurious
        // `compare_exchange_weak` failure (deterministic under Miri) cannot
        // park the sole test thread before acquiring `MMIO_RMW_LOCK`.
        let mut ran = false;
        let contended = with_mmio_rmw_lock(|| {
            CORE_STALL_ISR_REGISTERED[0].store(true, Ordering::Release);
            DPORT_STALL_REQUESTED.store(true, Ordering::Release);
            let res = try_with_mmio_rmw_lock_isr(|| {
                ran = true;
                1u32
            });
            DPORT_STALL_REQUESTED.store(false, Ordering::Release);
            CORE_STALL_ISR_REGISTERED[0].store(false, Ordering::Release);
            res
        });
        assert_eq!(contended, None);
        assert!(!ran);
        assert!(!CORE_STALLED[0].load(Ordering::Acquire));
        assert!(!MMIO_RMW_LOCK.load(Ordering::Acquire));

        host_mock_reset_dport_stall_state();
        host_mock_reset();
    }
}
