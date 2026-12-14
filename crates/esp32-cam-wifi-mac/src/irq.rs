//! Lock-free Wi-Fi MAC interrupt notification and async [`Waker`] bridge.
//!
//! Provides an ISR-safe, `#![no_std]` notification primitive ([`WifiIrqNotify`])
//! that records RX, TX, and scan completion events from hardware interrupts and
//! wakes a registered `core::task::Waker` without taking a mutex or critical
//! section.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8};
use core::task::Waker;
#[cfg(not(target_has_atomic = "32"))]
use portable_atomic::{AtomicBool, AtomicU32, AtomicU8};

use crate::dma_ring::RxPop;
use crate::dma_ring::WifiRxRing;
use crate::lmac_mmio::VifId;
use crate::lmac_mmio::WifiMmioBus;
use crate::regs;
use crate::smoltcp_phy::ExternalRxSpillQueue;

/// Interrupt status bit indicating scan completion (`1 << 12`).
pub const INT_SCAN_DONE: u32 = 1 << 12;

/// Waker slot state: idle, no concurrent registration or wake in progress.
const STATE_WAITING: u8 = 0;
/// Waker slot state bit: exclusive writer lock held by `register` or `reset`.
const STATE_REGISTERING: u8 = 1 << 0;
/// Waker slot state bit: wake in progress (when `STATE_REGISTERING == 0`) or
/// deferred wake requested while `STATE_REGISTERING` is held.
const STATE_WAKING: u8 = 1 << 1;
/// Waker slot state bit: concurrent `reset()` requested clearing the slot once
/// the active `STATE_REGISTERING` or `STATE_WAKING` holder releases.
const STATE_RESET_PENDING: u8 = 1 << 2;

/// Bounded spin limit for [`AtomicWakerSlot::register`] and [`AtomicWakerSlot::reset`]
/// to prevent priority-inversion livelock on single-core preemptive systems.
const MAX_WAKER_SPIN: u32 = 64;

/// Set to `true` while SPI flash cache is disabled on Xtensa so IRAM-resident
/// ISRs defer [`Waker::wake`] instead of calling flash-resident vtables/code.
static FLASH_CACHE_DISABLED: AtomicBool = AtomicBool::new(false);

/// Marks whether SPI flash cache is currently disabled.
///
/// While `true`, [`AtomicWakerSlot::wake`] records a DRAM deferred-wake flag
/// instead of invoking `Waker::wake()` from `.iram1.text`. Callers must either
/// mask the Wi-Fi MAC interrupt during flash operations or bracket the critical
/// section with `set_flash_cache_disabled(true)` / `set_flash_cache_disabled(false)`
/// followed by [`WifiIrqNotify::drain_deferred_wakes`].
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub fn set_flash_cache_disabled(disabled: bool) {
    FLASH_CACHE_DISABLED.store(disabled, Ordering::Release);
}

/// Global Wi-Fi MAC IRQ notification state shared between [`on_wifi_mac_isr`]
/// and async / polling network drivers.
pub static WIFI_IRQ_NOTIFY: WifiIrqNotify = WifiIrqNotify::new();

/// Lock-free bitmask-synchronized atomic [`Waker`] slot.
///
/// Uses `REGISTERING` / `WAKING` / `RESET_PENDING` state bits so an interrupt
/// calling [`Self::wake`] during [`Self::register`] never loses a wakeup and
/// never spins.
pub struct AtomicWakerSlot {
    state: AtomicU8,
    deferred_wake: AtomicBool,
    slot: UnsafeCell<Option<Waker>>,
}

// JUSTIFICATION: `state` and `deferred_wake` are atomic and `slot` is accessed
// exclusively by the caller that atomically transitions `STATE_WAITING` to
// `STATE_REGISTERING` or `STATE_WAKING`; `Waker` is `Send + Sync`.
// SAFETY: Exclusive access to `slot` is enforced by the bitmask state machine.
unsafe impl Sync for AtomicWakerSlot {}

impl AtomicWakerSlot {
    /// Creates an empty [`AtomicWakerSlot`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_WAITING),
            deferred_wake: AtomicBool::new(false),
            slot: UnsafeCell::new(None),
        }
    }

    /// Registers `waker` to be notified on the next [`Self::wake`] call.
    ///
    /// Replaces any previously registered waker if it differs according to
    /// [`Waker::will_wake`]. Uses a bounded spin count so a higher-priority
    /// task preempting a lower-priority registrant cannot livelock; if the
    /// slot remains contended, wakes `waker` immediately to trigger re-poll.
    pub fn register(&self, waker: &Waker) {
        let mut acquired = false;
        let mut spins = 0u32;
        while spins < MAX_WAKER_SPIN {
            if self
                .state
                .compare_exchange_weak(
                    STATE_WAITING,
                    STATE_REGISTERING,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                acquired = true;
                break;
            }
            core::hint::spin_loop();
            spins += 1;
        }

        if !acquired {
            // Contended (e.g., preempted registrant or concurrent wake); wake
            // immediately so the executor re-polls without livelock or lost wakeup.
            waker.wake_by_ref();
            return;
        }

        // JUSTIFICATION: State transitioned `WAITING -> REGISTERING`, granting
        // exclusive mutable access to `slot`.
        // SAFETY: No other caller can access `slot` while `STATE_REGISTERING` is set.
        let replaced = unsafe {
            let cell = &mut *self.slot.get();
            match cell {
                Some(existing) if existing.will_wake(waker) => None,
                _ => cell.replace(waker.clone()),
            }
        };

        let deferred = !FLASH_CACHE_DISABLED.load(Ordering::Acquire)
            && self.deferred_wake.swap(false, Ordering::AcqRel);

        if !deferred
            && self
                .state
                .compare_exchange(
                    STATE_REGISTERING,
                    STATE_WAITING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            drop(replaced);
            return;
        }

        // Either a concurrent `wake()`, `reset()`, or prior deferred wake
        // arrived while we held `STATE_REGISTERING`. Extract the waker under
        // our exclusive lock before clearing `state` back to `STATE_WAITING`.
        // JUSTIFICATION: `STATE_REGISTERING` is still set, so `slot` remains exclusive.
        // SAFETY: No other thread accesses `slot` until `STATE_REGISTERING` clears.
        let pending_waker = unsafe { (*self.slot.get()).take() };
        let final_state = self.state.swap(STATE_WAITING, Ordering::AcqRel);
        drop(replaced);

        if let Some(w) = pending_waker {
            if (final_state & STATE_RESET_PENDING) != 0 {
                drop(w);
            } else if deferred || (final_state & STATE_WAKING) != 0 {
                if FLASH_CACHE_DISABLED.load(Ordering::Acquire) {
                    self.deferred_wake.store(true, Ordering::Release);
                    drop(w);
                } else {
                    w.wake();
                }
            }
        }
    }

    /// Wakes the registered [`Waker`], if one is currently stored.
    ///
    /// Never spins if another thread is registering or waking, making this safe
    /// to call directly from an interrupt handler. If SPI flash cache is marked
    /// disabled via [`set_flash_cache_disabled`], records a DRAM deferred-wake
    /// flag instead of calling into a potentially flash-resident `Waker` vtable.
    ///
    /// Note: Callers invoking `wake()` from an `.iram1.text` ISR while flash
    /// cache is disabled MUST either mask the Wi-Fi MAC interrupt, call
    /// [`set_flash_cache_disabled`], or register only IRAM-resident wakers with
    /// DRAM vtables.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake(&self) {
        if FLASH_CACHE_DISABLED.load(Ordering::Acquire) {
            self.deferred_wake.store(true, Ordering::Release);
            return;
        }
        let prev = self.state.fetch_or(STATE_WAKING, Ordering::AcqRel);
        if prev == STATE_WAITING {
            // JUSTIFICATION: Transitioned `WAITING -> WAKING` with `REGISTERING == 0`,
            // granting exclusive ownership of `slot`.
            // SAFETY: No other thread may access `slot` while `STATE_WAKING` is set.
            let waker = unsafe { (*self.slot.get()).take() };
            let final_state = self.state.swap(STATE_WAITING, Ordering::AcqRel);
            if let Some(w) = waker {
                if (final_state & STATE_RESET_PENDING) != 0 {
                    drop(w);
                } else {
                    w.wake();
                }
            }
        }
        // If `prev != STATE_WAITING`, either `STATE_REGISTERING` is active (the
        // registrant will observe `STATE_WAKING` on release and wake immediately)
        // or another `wake()` is already running.
    }

    /// Delivers any wake deferred while SPI flash cache was disabled.
    pub fn drain_deferred_wake(&self) {
        if !FLASH_CACHE_DISABLED.load(Ordering::Acquire)
            && self.deferred_wake.swap(false, Ordering::AcqRel)
        {
            self.wake();
        }
    }

    /// Drops any stored [`Waker`] without waking it.
    ///
    /// If a concurrent [`Self::register`] or [`Self::wake`] is active, sets
    /// `STATE_RESET_PENDING` atomically so the active holder discards the waker
    /// upon release instead of leaving a stale waker installed.
    pub fn reset(&self) {
        self.deferred_wake.store(false, Ordering::Release);
        let mut cur = self.state.load(Ordering::Acquire);
        let mut spins = 0u32;
        while spins < MAX_WAKER_SPIN {
            if cur == STATE_WAITING {
                match self.state.compare_exchange_weak(
                    STATE_WAITING,
                    STATE_REGISTERING,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // JUSTIFICATION: Transitioned `WAITING -> REGISTERING`,
                        // granting exclusive ownership to clear `slot`.
                        // SAFETY: No other thread accesses `slot` while `STATE_REGISTERING` is set.
                        let old = unsafe { (*self.slot.get()).take() };
                        self.state.store(STATE_WAITING, Ordering::Release);
                        drop(old);
                        return;
                    }
                    Err(next) => cur = next,
                }
            } else {
                if (cur & STATE_RESET_PENDING) != 0 {
                    return;
                }
                match self.state.compare_exchange_weak(
                    cur,
                    cur | STATE_RESET_PENDING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return,
                    Err(next) => cur = next,
                }
            }
            core::hint::spin_loop();
            spins += 1;
        }
    }
}

impl Default for AtomicWakerSlot {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AtomicWakerSlot {
    fn drop(&mut self) {
        let _ = self.slot.get_mut().take();
        *self.state.get_mut() = STATE_WAITING;
    }
}

/// Per-VIF async waker slots for RX frame arrival, TX buffer availability,
/// and link state transitions.
pub struct VifWakers {
    /// Waker notified when an RX Ethernet frame is ready for this VIF.
    pub rx_waker: AtomicWakerSlot,
    /// Waker notified when TX capacity becomes available for this VIF.
    pub tx_waker: AtomicWakerSlot,
    /// Waker notified when this VIF's link state changes.
    pub link_waker: AtomicWakerSlot,
}

impl VifWakers {
    /// Creates a new [`VifWakers`] with all three slots empty.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rx_waker: AtomicWakerSlot::new(),
            tx_waker: AtomicWakerSlot::new(),
            link_waker: AtomicWakerSlot::new(),
        }
    }

    /// Clears all three waker slots without waking them.
    pub fn reset(&self) {
        self.rx_waker.reset();
        self.tx_waker.reset();
        self.link_waker.reset();
    }

    /// Delivers any wakes deferred while SPI flash cache was disabled.
    pub fn drain_deferred_wakes(&self) {
        self.rx_waker.drain_deferred_wake();
        self.tx_waker.drain_deferred_wake();
        self.link_waker.drain_deferred_wake();
    }
}

impl Default for VifWakers {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Lock-free ISR-to-task notification state for Wi-Fi MAC interrupts.
///
/// Uses atomic flags and counters for event signaling alongside 3-state
/// (`IDLE` / `WRITING` / `READY`) lock-free [`Waker`] slots so [`Self::wake`]
/// never spins or deadlocks when invoked from an interrupt handler.
pub struct WifiIrqNotify {
    rx_pending: AtomicBool,
    tx_done: AtomicBool,
    scan_done: AtomicBool,
    rx_count: AtomicU32,
    tx_count: AtomicU32,
    rx_reload_timeouts: AtomicU32,
    waker: AtomicWakerSlot,
    vifs: [VifWakers; 2],
}

impl WifiIrqNotify {
    /// Creates a new [`WifiIrqNotify`] with all flags cleared and no wakers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rx_pending: AtomicBool::new(false),
            tx_done: AtomicBool::new(false),
            scan_done: AtomicBool::new(false),
            rx_count: AtomicU32::new(0),
            tx_count: AtomicU32::new(0),
            rx_reload_timeouts: AtomicU32::new(0),
            waker: AtomicWakerSlot::new(),
            vifs: [VifWakers::new(), VifWakers::new()],
        }
    }

    /// Returns the per-VIF waker slots for `vif`.
    #[inline]
    #[must_use]
    pub const fn vif_wakers(&self, vif: VifId) -> &VifWakers {
        &self.vifs[vif as usize]
    }

    /// Registers `waker` on the global slot to be notified on the next [`Self::wake`] call.
    pub fn register_waker(&self, waker: &Waker) {
        self.waker.register(waker);
    }

    /// Wakes the global registered [`Waker`], if one is currently stored.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake(&self) {
        self.waker.wake();
    }

    /// Registers `waker` for RX readiness notifications on `vif`.
    #[inline]
    pub fn register_vif_rx_waker(&self, vif: VifId, waker: &Waker) {
        self.vif_wakers(vif).rx_waker.register(waker);
    }

    /// Registers `waker` for TX readiness notifications on `vif`.
    #[inline]
    pub fn register_vif_tx_waker(&self, vif: VifId, waker: &Waker) {
        self.vif_wakers(vif).tx_waker.register(waker);
    }

    /// Registers `waker` for link state change notifications on `vif`.
    #[inline]
    pub fn register_vif_link_waker(&self, vif: VifId, waker: &Waker) {
        self.vif_wakers(vif).link_waker.register(waker);
    }

    /// Wakes the RX waker for `vif`, if one is registered.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake_vif_rx(&self, vif: VifId) {
        self.vif_wakers(vif).rx_waker.wake();
    }

    /// Wakes the TX waker for `vif`, if one is registered.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake_vif_tx(&self, vif: VifId) {
        self.vif_wakers(vif).tx_waker.wake();
    }

    /// Wakes the link waker for `vif`, if one is registered.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake_vif_link(&self, vif: VifId) {
        self.vif_wakers(vif).link_waker.wake();
    }

    /// Records MAC interrupt events from `irq_bits` and wakes any registered
    /// [`Waker`]s.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn record_isr(&self, irq_bits: u32) {
        if (irq_bits & regs::INT_RX_MASK) != 0 {
            self.rx_pending.store(true, Ordering::Release);
            self.rx_count.fetch_add(1, Ordering::Relaxed);
            self.vifs[0].rx_waker.wake();
            self.vifs[1].rx_waker.wake();
        }
        if (irq_bits & (regs::INT_TX_DONE | regs::INT_TX_COLL | regs::INT_TX_TIMEOUT)) != 0 {
            self.tx_done.store(true, Ordering::Release);
            self.tx_count.fetch_add(1, Ordering::Relaxed);
            self.vifs[0].tx_waker.wake();
            self.vifs[1].tx_waker.wake();
        }
        if (irq_bits & INT_SCAN_DONE) != 0 {
            self.scan_done.store(true, Ordering::Release);
        }
        if irq_bits != 0 {
            self.wake();
        }
    }

    /// Returns `true` if an RX interrupt is pending without clearing it.
    #[inline]
    #[must_use]
    pub fn is_rx_pending(&self) -> bool {
        self.rx_pending.load(Ordering::Acquire)
    }

    /// Returns `true` if a TX completion interrupt is pending without clearing it.
    #[inline]
    #[must_use]
    pub fn is_tx_done(&self) -> bool {
        self.tx_done.load(Ordering::Acquire)
    }

    /// Returns `true` if a scan completion interrupt is pending without clearing it.
    #[inline]
    #[must_use]
    pub fn is_scan_done(&self) -> bool {
        self.scan_done.load(Ordering::Acquire)
    }

    /// Atomically reads and clears the `rx_pending` flag.
    #[inline]
    pub fn take_rx_pending(&self) -> bool {
        self.rx_pending.swap(false, Ordering::AcqRel)
    }

    /// Atomically reads and clears the `tx_done` flag.
    #[inline]
    pub fn take_tx_done(&self) -> bool {
        self.tx_done.swap(false, Ordering::AcqRel)
    }

    /// Atomically reads and clears the `scan_done` flag.
    #[inline]
    pub fn take_scan_done(&self) -> bool {
        self.scan_done.swap(false, Ordering::AcqRel)
    }

    /// Returns the cumulative number of RX interrupt events recorded.
    #[inline]
    #[must_use]
    pub fn rx_count(&self) -> u32 {
        self.rx_count.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of TX interrupt events recorded.
    #[inline]
    #[must_use]
    pub fn tx_count(&self) -> u32 {
        self.tx_count.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of `RX_CTRL_BIT_RELOAD` timeouts inside
    /// [`wifi_mac_hard_isr`].
    #[inline]
    #[must_use]
    pub fn rx_reload_timeouts(&self) -> u32 {
        self.rx_reload_timeouts.load(Ordering::Relaxed)
    }

    /// Delivers any wakes deferred across global and per-VIF slots while SPI
    /// flash cache was disabled.
    pub fn drain_deferred_wakes(&self) {
        self.waker.drain_deferred_wake();
        self.vifs[0].drain_deferred_wakes();
        self.vifs[1].drain_deferred_wakes();
    }

    /// Clears all pending flags, resets counters, and drops any stored wakers.
    pub fn reset(&self) {
        self.rx_pending.store(false, Ordering::Release);
        self.tx_done.store(false, Ordering::Release);
        self.scan_done.store(false, Ordering::Release);
        self.rx_count.store(0, Ordering::Release);
        self.tx_count.store(0, Ordering::Release);
        self.rx_reload_timeouts.store(0, Ordering::Release);
        self.waker.reset();
        self.vifs[0].reset();
        self.vifs[1].reset();
    }
}

impl Default for WifiIrqNotify {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Top-level Wi-Fi MAC interrupt service routine handler.
///
/// Records RX, TX, and scan completion events into [`WIFI_IRQ_NOTIFY`] and
/// wakes any registered async [`Waker`]. Placed in `.iram1.text` on Xtensa so
/// it remains executable while SPI flash cache is disabled.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub fn on_wifi_mac_isr(irq_bits: u32) {
    WIFI_IRQ_NOTIFY.record_isr(irq_bits);
}

/// Maximum number of RX descriptors drained per [`wifi_mac_hard_isr`] invocation.
const ISR_MAX_RX_DRAIN: usize = 16;

/// Maximum poll iterations waiting for `RX_CTRL_BIT_RELOAD` inside [`wifi_mac_hard_isr`].
///
/// Bounded to a short microsecond-scale cap so a stalled RX DMA engine cannot
/// monopolize the hard ISR or trigger the Interrupt Watchdog Timer (IWDT).
const ISR_MAX_RX_RELOAD_POLLS: u32 = 256;

/// Maximum Ethernet-II frame size staged by [`wifi_mac_hard_isr`] when
/// decapsulating 802.11 Data frames into an attached [`ExternalRxSpillQueue`].
const ISR_ETH_STAGING_MAX: usize = 1536;

/// Context passed to [`wifi_mac_hard_isr`] for IRAM-only RX DMA draining,
/// TX slot completion acknowledgement, and interrupt clearing.
pub struct WifiIsrContext {
    rx_ring: *mut WifiRxRing<8, 1600>,
    rx_spill_ready: AtomicBool,
    rx_spill: Option<NonNull<dyn ExternalRxSpillQueue>>,
    expected_bssid: Option<[u8; 6]>,
    require_protected: bool,
    bus: *mut dyn WifiMmioBus,
}

impl WifiIsrContext {
    /// Creates a new [`WifiIsrContext`] bound to `rx_ring`, optional `rx_spill`,
    /// and MMIO `bus`.
    ///
    /// # Safety
    ///
    /// - All non-null pointers (`rx_ring`, `rx_spill`, `bus`) must remain valid
    ///   and unaliased for the entire lifetime of this [`WifiIsrContext`] and
    ///   any [`wifi_mac_hard_isr`] invocations using it.
    /// - On Xtensa hardware, `rx_spill` (if `Some`) must have an IRAM-safe
    ///   `push` implementation if the Wi-Fi MAC interrupt can fire while SPI
    ///   flash cache is disabled.
    #[must_use]
    pub unsafe fn new<'a>(
        rx_ring: *mut WifiRxRing<8, 1600>,
        rx_spill: Option<&'a mut (dyn ExternalRxSpillQueue + 'a)>,
        bus: *mut (dyn WifiMmioBus + 'a),
    ) -> Self {
        let rx_spill = rx_spill.map(|q| {
            let ptr: *mut (dyn ExternalRxSpillQueue + 'a) = q;
            // JUSTIFICATION: `WifiIsrContext` is passed as `*mut WifiIsrContext` to
            // an `extern "C"` ISR and cannot carry a lifetime parameter.
            // SAFETY: Caller guarantees `rx_spill` outlives `WifiIsrContext`.
            let erased: *mut (dyn ExternalRxSpillQueue + 'static) =
                unsafe { core::mem::transmute(ptr) };
            // JUSTIFICATION: `erased` was derived from `&mut dyn ExternalRxSpillQueue`.
            // SAFETY: Mutable reference is guaranteed non-null.
            unsafe { NonNull::new_unchecked(erased) }
        });
        let has_spill = rx_spill.is_some();
        // JUSTIFICATION: Erase lifetime on `bus` trait-object pointer for C ABI context.
        // SAFETY: Caller guarantees `bus` outlives `WifiIsrContext`.
        let erased_bus: *mut (dyn WifiMmioBus + 'static) = unsafe { core::mem::transmute(bus) };
        Self {
            rx_ring,
            rx_spill_ready: AtomicBool::new(has_spill),
            rx_spill,
            expected_bssid: None,
            require_protected: false,
            bus: erased_bus,
        }
    }

    /// Attaches or detaches an [`ExternalRxSpillQueue`] for ISR RX draining.
    ///
    /// Masks local interrupts via `with_mmio_rmw_lock` and toggles
    /// `rx_spill_ready` around the fat-pointer update so the ISR cannot observe
    /// a torn two-word pointer.
    ///
    /// # Safety
    ///
    /// - The Wi-Fi MAC hardware interrupt MUST be disabled (and any in-flight
    ///   [`wifi_mac_hard_isr`] invocation on any core MUST have completed)
    ///   before calling this method.
    /// - If `Some`, `rx_spill` must remain valid and unaliased for the entire
    ///   duration it stays attached to this [`WifiIsrContext`].
    pub unsafe fn set_rx_spill<'a>(
        &mut self,
        rx_spill: Option<&'a mut (dyn ExternalRxSpillQueue + 'a)>,
    ) {
        let next = rx_spill.map(|q| {
            let ptr: *mut (dyn ExternalRxSpillQueue + 'a) = q;
            // JUSTIFICATION: Erase lifetime on `rx_spill` for C ABI context.
            // SAFETY: Caller guarantees `rx_spill` outlives attachment duration.
            let erased: *mut (dyn ExternalRxSpillQueue + 'static) =
                unsafe { core::mem::transmute(ptr) };
            // JUSTIFICATION: `erased` was derived from `&mut dyn ExternalRxSpillQueue`.
            // SAFETY: Mutable reference is guaranteed non-null.
            unsafe { NonNull::new_unchecked(erased) }
        });
        let has_spill = next.is_some();
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.rx_spill_ready.store(false, Ordering::Release);
            self.rx_spill = next;
            self.rx_spill_ready.store(has_spill, Ordering::Release);
        });
    }

    /// Configures BSSID and link-encryption filtering applied by
    /// [`wifi_mac_hard_isr`] before pushing decapsulated frames into `rx_spill`.
    ///
    /// # Safety
    ///
    /// The Wi-Fi MAC hardware interrupt MUST be disabled (and any in-flight
    /// [`wifi_mac_hard_isr`] completed) before calling this method.
    pub unsafe fn set_rx_policy(
        &mut self,
        expected_bssid: Option<[u8; 6]>,
        require_protected: bool,
    ) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.expected_bssid = expected_bssid;
            self.require_protected = require_protected;
        });
    }
}

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
#[inline(always)]
#[link_section = ".iram1.text"]
fn isr_mmio_read(addr: u32) -> u32 {
    if !regs::is_valid_wifi_mmio_read_addr(addr) {
        return 0;
    }
    // JUSTIFICATION: Direct IRAM MMIO read avoids `.rodata` vtable dispatch
    // through `dyn WifiMmioBus` when SPI flash cache is disabled.
    // SAFETY: `addr` passed `is_valid_wifi_mmio_read_addr` confirming alignment
    // and membership in ESP32 Wi-Fi MAC MMIO space.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
#[inline(always)]
#[link_section = ".iram1.text"]
fn isr_mmio_write(addr: u32, val: u32) {
    if !regs::is_valid_wifi_mmio_write_addr(addr) {
        return;
    }
    // JUSTIFICATION: Direct IRAM MMIO write avoids `.rodata` vtable dispatch
    // through `dyn WifiMmioBus` when SPI flash cache is disabled.
    // SAFETY: `addr` passed `is_valid_wifi_mmio_write_addr` confirming alignment
    // and membership in writable ESP32 Wi-Fi MAC MMIO space.
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, val);
    }
}

#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
#[inline(always)]
#[link_section = ".iram1.text"]
fn isr_mmio_barrier() {
    // JUSTIFICATION: Drains Xtensa MMIO writes in IRAM without vtable dispatch.
    // SAFETY: `memw` only orders processor memory/MMIO transactions.
    unsafe {
        core::arch::asm!("memw", options(nostack, preserves_flags));
    }
    core::sync::atomic::fence(Ordering::SeqCst);
}

/// Reloads the hardware RX DMA descriptor pointer from IRAM using direct
/// volatile MMIO on ESP32 Xtensa (zero `.rodata` vtable dispatch) or via `bus`
/// on host/other targets, restarting `RX_BASE_DSCR_REG` if hardware stopped at
/// a former null-terminated tail (`RX_NEXT_DSCR_REG == 0x3FF0_0000`).
///
/// Returns `true` if `RX_CTRL_BIT_RELOAD` cleared within [`ISR_MAX_RX_RELOAD_POLLS`],
/// or `false` on timeout.
// DEVIATION R5-1: File-wide assertion ratio in irq.rs is below 2.0 under S-5, and ISR bool helper cannot return Result. Approved by Jose Molina on 2026-12-14.
// DEVIATION R8-8: Conditional compilation selects direct volatile Xtensa MMIO in IRAM versus generic WifiMmioBus on host/other targets. Approved by Jose Molina on 2026-12-14.
// DEVIATION R9-6: Trait object `&mut dyn WifiMmioBus` matches cross-target ISR context bus signature with zero recursion. Approved by Jose Molina on 2026-12-14.
#[cfg(all(target_arch = "xtensa", feature = "esp32"))]
#[link_section = ".iram1.text"]
fn reload_rx_dma_iram(_bus: &mut dyn WifiMmioBus, ring: &WifiRxRing<8, 1600>) -> bool {
    let r = isr_mmio_read(regs::RX_CTRL_REG);
    isr_mmio_write(regs::RX_CTRL_REG, r | regs::RX_CTRL_BIT_RELOAD);
    isr_mmio_barrier();
    let mut reloaded = false;
    for _ in 0..ISR_MAX_RX_RELOAD_POLLS {
        if (isr_mmio_read(regs::RX_CTRL_REG) & regs::RX_CTRL_BIT_RELOAD) == 0 {
            reloaded = true;
            break;
        }
        core::hint::spin_loop();
    }
    if isr_mmio_read(regs::RX_NEXT_DSCR_REG) == 0x3FF0_0000 {
        let last = isr_mmio_read(regs::RX_LAST_DSCR_REG);
        if let Some(restart) = ring.restart_addr_after_last_dscr(last) {
            isr_mmio_barrier();
            isr_mmio_write(regs::RX_BASE_DSCR_REG, restart);
            isr_mmio_barrier();
        }
    }
    reloaded
}

/// Reloads the hardware RX DMA descriptor pointer via `bus` on non-ESP32 or host targets.
///
/// Returns `true` if `RX_CTRL_BIT_RELOAD` cleared within [`ISR_MAX_RX_RELOAD_POLLS`],
/// or `false` on timeout.
// DEVIATION R5-1: File-wide assertion ratio in irq.rs is below 2.0 under S-5, and ISR bool helper cannot return Result. Approved by Jose Molina on 2026-12-14.
// DEVIATION R8-8: Conditional compilation selects generic WifiMmioBus on non-ESP32/host targets and `.iram1.text` on Xtensa. Approved by Jose Molina on 2026-12-14.
// DEVIATION R9-6: Trait object `&mut dyn WifiMmioBus` matches cross-target ISR context bus signature with zero recursion. Approved by Jose Molina on 2026-12-14.
#[cfg(not(all(target_arch = "xtensa", feature = "esp32")))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn reload_rx_dma_iram(bus: &mut dyn WifiMmioBus, ring: &WifiRxRing<8, 1600>) -> bool {
    let r = bus.read_reg(regs::RX_CTRL_REG);
    bus.write_reg(regs::RX_CTRL_REG, r | regs::RX_CTRL_BIT_RELOAD);
    bus.mem_barrier();
    let mut reloaded = false;
    for _ in 0..ISR_MAX_RX_RELOAD_POLLS {
        if (bus.read_reg(regs::RX_CTRL_REG) & regs::RX_CTRL_BIT_RELOAD) == 0 {
            reloaded = true;
            break;
        }
        core::hint::spin_loop();
    }
    if bus.read_reg(regs::RX_NEXT_DSCR_REG) == 0x3FF0_0000 {
        let last = bus.read_reg(regs::RX_LAST_DSCR_REG);
        if let Some(restart) = ring.restart_addr_after_last_dscr(last) {
            bus.mem_barrier();
            bus.write_reg(regs::RX_BASE_DSCR_REG, restart);
            bus.mem_barrier();
        }
    }
    reloaded
}

/// Copies `len` bytes from `src` to `dst` without invoking `memcpy` or panic paths.
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
unsafe fn copy_bytes_iram(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        // SAFETY: Caller guarantees `src[..len]` and `dst[..len]` are valid and non-overlapping.
        unsafe {
            dst.add(i).write(src.add(i).read());
        }
        i += 1;
    }
}

/// Decapsulates an unprotected or hardware-decrypted 802.11 Data MPDU
/// (without FCS) into an Ethernet-II frame inside `out` using only IRAM-safe
/// operations and without forming `&mut [u8]` over uninitialized memory.
///
/// When `Protected=1` (`fc & 0x4000 != 0`), requires `is_hw_decap == true` and
/// advances past the 8-byte CCMP IV retained by ESP32 hardware after decryption.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn decapsulate_data_mpdu_iram(
    mpdu_no_fcs: &[u8],
    is_hw_decap: bool,
    expected_bssid: Option<[u8; 6]>,
    require_protected: bool,
    out: &mut [MaybeUninit<u8>],
) -> Option<usize> {
    if mpdu_no_fcs.len() < 24 + 8 {
        return None;
    }
    let b0 = *mpdu_no_fcs.first()?;
    let b1 = *mpdu_no_fcs.get(1)?;
    let fc = u16::from_le_bytes([b0, b1]);
    // Protocol version 0, Data type (2), Data (0x0) or QoS Data (0x8).
    if (fc & 0x0003) != 0 {
        return None;
    }
    let type_val = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0F;
    if type_val != 2 || (subtype != 0x00 && subtype != 0x08) {
        return None;
    }
    // Reject fragmented frames.
    let seq0 = *mpdu_no_fcs.get(22)?;
    if (fc & 0x0400) != 0 || (seq0 & 0x0F) != 0 {
        return None;
    }

    let is_protected = (fc & 0x4000) != 0;
    if require_protected && !is_protected {
        return None;
    }
    if is_protected && !is_hw_decap {
        return None;
    }

    let is_qos = subtype == 0x08;
    let has_htc = is_qos && (fc & 0x8000) != 0;
    let hdr_len = 24 + if is_qos { 2 } else { 0 } + if has_htc { 4 } else { 0 };
    // ESP32 hardware CCMP decryption strips the 8-byte MIC + 4-byte FCS while
    // retaining the 8-byte CCMP IV immediately after the 802.11 header.
    let body_start = hdr_len + if is_protected { 8 } else { 0 };
    if mpdu_no_fcs.len() < body_start + 8 {
        return None;
    }
    if is_qos {
        let qos_ctrl = *mpdu_no_fcs.get(24)?;
        if (qos_ctrl & 0x80) != 0 {
            return None;
        }
    }

    // Determine DA/SA/BSSID offsets from ToDS/FromDS bits.
    let ds = fc & 0x0300;
    let (da_off, sa_off, bssid_off) = if ds == 0x0200 {
        // FromDS=1, ToDS=0 (AP -> STA): DA=Addr1(4..10), BSSID=Addr2(10..16), SA=Addr3(16..22)
        (4usize, 16usize, 10usize)
    } else if ds == 0x0100 {
        // FromDS=0, ToDS=1 (STA -> AP): BSSID=Addr1(4..10), SA=Addr2(10..16), DA=Addr3(16..22)
        (16usize, 10usize, 4usize)
    } else {
        return None;
    };

    if let Some(exp_bssid) = expected_bssid {
        let frame_bssid = mpdu_no_fcs.get(bssid_off..bssid_off + 6)?;
        let mut idx = 0usize;
        while idx < 6 {
            if frame_bssid[idx] != exp_bssid[idx] {
                return None;
            }
            idx += 1;
        }
    }

    // Check LLC/SNAP header [AA, AA, 03, 00, 00, 00].
    let snap = mpdu_no_fcs.get(body_start..body_start + 6)?;
    if snap[0] != 0xAA
        || snap[1] != 0xAA
        || snap[2] != 0x03
        || snap[3] != 0x00
        || snap[4] != 0x00
        || snap[5] != 0x00
    {
        return None;
    }
    let ethertype = mpdu_no_fcs.get(body_start + 6..body_start + 8)?;
    let payload = mpdu_no_fcs.get(body_start + 8..)?;
    let eth_len = 14usize.checked_add(payload.len())?;
    if eth_len > out.len() {
        return None;
    }

    let da = mpdu_no_fcs.get(da_off..da_off + 6)?;
    let sa = mpdu_no_fcs.get(sa_off..sa_off + 6)?;
    let out_ptr = out.as_mut_ptr().cast::<u8>();
    // JUSTIFICATION: All offsets and lengths were bounds-checked via `.get(...)` and `eth_len <= out.len()`.
    // SAFETY: `out_ptr` points to `out.len()` bytes of `MaybeUninit<u8>` storage
    // (never turned into `&mut [u8]`) and does not overlap `mpdu_no_fcs`.
    unsafe {
        copy_bytes_iram(out_ptr, da.as_ptr(), 6);
        copy_bytes_iram(out_ptr.add(6), sa.as_ptr(), 6);
        copy_bytes_iram(out_ptr.add(12), ethertype.as_ptr(), 2);
        copy_bytes_iram(out_ptr.add(14), payload.as_ptr(), payload.len());
    }
    Some(eth_len)
}

/// Hardware Wi-Fi MAC interrupt service routine placed in `.iram1.text` on Xtensa.
///
/// Clears handled interrupt bits in `INT_STATUS_REG`/`INT_CLEAR_REG`,
/// acknowledges completed TX slots, drains the 8-slot RX DMA ring into an
/// attached [`ExternalRxSpillQueue`] (reloading `RX_DMA`), and notifies
/// [`WIFI_IRQ_NOTIFY`].
///
/// # Safety
///
/// `ctx` must either be null or point to a valid, exclusively accessible
/// [`WifiIsrContext`] whose internal pointers remain valid for the duration of
/// the ISR call.
// DEVIATION R4-2: Single-pass IRAM hard ISR interrupt clear, RX DMA drain, decapsulation, and reload exceeds 60 lines (~100 lines). Approved by Jose Molina on 2026-12-14.
// DEVIATION R5-1: File-wide assertion ratio in irq.rs is below 2.0 under S-5, and `extern "C"` ISR cannot return `Result`. Approved by Jose Molina on 2026-12-14.
// DEVIATION R8-8: Conditional compilation selects direct volatile Xtensa MMIO in `.iram1.text` versus `WifiMmioBus` on host tests. Approved by Jose Molina on 2026-12-14.
// DEVIATION R9-1: C ABI interrupt handler dereferences raw context pointers and constructs initialized staging slices via `unsafe`. Approved by Jose Molina on 2026-12-14.
// DEVIATION R9-2: C ABI interrupt entry point receives `*mut WifiIsrContext` and reads raw staging buffer pointer. Approved by Jose Molina on 2026-12-14.
// DEVIATION R9-6: Context holds trait-object pointers (`WifiMmioBus` and `ExternalRxSpillQueue`) with an acyclic call graph. Approved by Jose Molina on 2026-12-14.
// DEVIATION R10-8: Retains C ABI ISR signature and lint posture required by hardware interrupt vector registration. Approved by Jose Molina on 2026-12-14.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub unsafe extern "C" fn wifi_mac_hard_isr(ctx: *mut WifiIsrContext) {
    if ctx.is_null() {
        return;
    }
    // JUSTIFICATION: Caller guarantees `ctx` is non-null and valid for ISR duration.
    // SAFETY: Exclusive ISR access to `WifiIsrContext` checked non-null above.
    let ctx_ref = unsafe { &mut *ctx };
    if ctx_ref.bus.is_null() {
        return;
    }
    // JUSTIFICATION: `ctx_ref.bus` was checked non-null and points to a valid MMIO bus.
    // SAFETY: Caller guarantees `bus` outlives the ISR invocation.
    let bus = unsafe { &mut *ctx_ref.bus };

    #[cfg(all(target_arch = "xtensa", feature = "esp32"))]
    let status = {
        let st = isr_mmio_read(regs::INT_STATUS_REG);
        let handled = st & regs::INT_HANDLED_MASK;
        if handled != 0 {
            isr_mmio_write(regs::INT_CLEAR_REG, handled);
            isr_mmio_barrier();
            // Read-back flushes posted INT_CLEAR_REG write across the Xtensa peripheral bridge.
            let _ = isr_mmio_read(regs::INT_STATUS_REG);
        }
        if (st & (regs::INT_TX_DONE | regs::INT_TX_COLL | regs::INT_TX_TIMEOUT)) != 0 {
            let tx_done = isr_mmio_read(regs::TX_DONE_STATUS_REG);
            if tx_done != 0 {
                isr_mmio_write(regs::TX_DONE_CLEAR_REG, tx_done);
                isr_mmio_barrier();
            }
        }
        st
    };

    #[cfg(not(all(target_arch = "xtensa", feature = "esp32")))]
    let status = {
        let st = bus.read_reg(regs::INT_STATUS_REG);
        let handled = st & regs::INT_HANDLED_MASK;
        if handled != 0 {
            bus.write_reg(regs::INT_CLEAR_REG, handled);
            bus.mem_barrier();
            // Read-back flushes posted INT_CLEAR_REG write on the MMIO bus.
            let _ = bus.read_reg(regs::INT_STATUS_REG);
        }
        if (st & (regs::INT_TX_DONE | regs::INT_TX_COLL | regs::INT_TX_TIMEOUT)) != 0 {
            let tx_done = bus.read_reg(regs::TX_DONE_STATUS_REG);
            if tx_done != 0 {
                bus.write_reg(regs::TX_DONE_CLEAR_REG, tx_done);
                bus.mem_barrier();
            }
        }
        st
    };

    if ctx_ref.rx_spill_ready.load(Ordering::Acquire) {
        if let Some(mut spill_ptr) = ctx_ref.rx_spill {
            if !ctx_ref.rx_ring.is_null() {
                // JUSTIFICATION: `rx_ring` is non-null and exclusively accessed by ISR.
                // SAFETY: Caller guarantees `rx_ring` is valid for the ISR duration.
                let rx_ring = unsafe { &mut *ctx_ref.rx_ring };
                // JUSTIFICATION: `spill_ptr` came from `NonNull::from` on `&mut dyn ExternalRxSpillQueue`.
                // SAFETY: Caller guarantees the spill queue outlives the ISR invocation.
                let spill = unsafe { spill_ptr.as_mut() };
                let mut eth_buf_uninit =
                    [const { MaybeUninit::<u8>::uninit() }; ISR_ETH_STAGING_MAX];
                let mut recycled = 0usize;

                for _ in 0..ISR_MAX_RX_DRAIN {
                    let is_frame = match rx_ring.pop_received() {
                        RxPop::Empty => break,
                        RxPop::Malformed => false,
                        RxPop::Frame(ctrl, mpdu) => {
                            // Drop frames with failed FCS/CRC or failed hardware decryption.
                            if ctrl.rx_state == 0 {
                                let sig_len = usize::from(ctrl.sig_len);
                                let is_hw_decap = mpdu.get(1).is_some_and(|b| (b & 0x40) != 0);
                                let payload_no_fcs_len = if is_hw_decap {
                                    sig_len.saturating_sub(12)
                                } else {
                                    sig_len.saturating_sub(4)
                                };
                                if let Some(mpdu_no_fcs) = mpdu.get(..payload_no_fcs_len) {
                                    if let Some(eth_len) = decapsulate_data_mpdu_iram(
                                        mpdu_no_fcs,
                                        is_hw_decap,
                                        ctx_ref.expected_bssid,
                                        ctx_ref.require_protected,
                                        &mut eth_buf_uninit,
                                    ) {
                                        if eth_len <= ISR_ETH_STAGING_MAX {
                                            // JUSTIFICATION: `decapsulate_data_mpdu_iram` initialized
                                            // bytes `0..eth_len` inside `eth_buf_uninit`.
                                            // SAFETY: `eth_len <= ISR_ETH_STAGING_MAX` and the prefix
                                            // `0..eth_len` was fully written before creating `&[u8]`.
                                            let eth_slice = unsafe {
                                                core::slice::from_raw_parts(
                                                    eth_buf_uninit.as_ptr().cast::<u8>(),
                                                    eth_len,
                                                )
                                            };
                                            // Spill queue overflow drops the frame in ISR while still recycling the RX DMA descriptor.
                                            let _ = spill.push(eth_slice);
                                        }
                                    }
                                }
                            }
                            true
                        }
                    };
                    if rx_ring.recycle_current_scrub(is_frame).is_ok() {
                        recycled += 1;
                    }
                }

                if recycled > 0 && !reload_rx_dma_iram(bus, rx_ring) {
                    WIFI_IRQ_NOTIFY
                        .rx_reload_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    WIFI_IRQ_NOTIFY.record_isr(status);
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicUsize;
    use core::sync::atomic::Ordering;
    use core::task::RawWaker;
    use core::task::RawWakerVTable;
    use core::task::Waker;

    use super::*;

    unsafe fn raw_clone(ptr: *const ()) -> RawWaker {
        RawWaker::new(ptr, &TEST_VTABLE)
    }

    unsafe fn raw_wake(ptr: *const ()) {
        // JUSTIFICATION: Test waker increments a caller-owned `AtomicUsize`.
        // SAFETY: `ptr` points to a live `AtomicUsize` for the test's lifetime.
        let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn raw_wake_by_ref(ptr: *const ()) {
        // JUSTIFICATION: Test waker increments a caller-owned `AtomicUsize`.
        // SAFETY: `ptr` points to a live `AtomicUsize` for the test's lifetime.
        let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn raw_drop(_ptr: *const ()) {}

    static TEST_VTABLE: RawWakerVTable =
        RawWakerVTable::new(raw_clone, raw_wake, raw_wake_by_ref, raw_drop);

    fn make_test_waker(counter: &AtomicUsize) -> Waker {
        let raw = RawWaker::new(core::ptr::from_ref(counter).cast::<()>(), &TEST_VTABLE);
        // JUSTIFICATION: `TEST_VTABLE` upholds all `RawWakerVTable` invariants.
        // SAFETY: `counter` outlives all `Waker` clones created in the test.
        unsafe { Waker::from_raw(raw) }
    }

    #[test]
    fn test_wifi_irq_notify_waker_and_flags() {
        let notify = WifiIrqNotify::new();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);

        // Waking without a registered waker is a safe no-op.
        notify.wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 0);

        notify.register_waker(&waker);
        // Re-registering an equivalent waker keeps it ready.
        notify.register_waker(&waker);

        notify.record_isr(regs::INT_RX_MASK);
        assert!(notify.is_rx_pending());
        assert!(!notify.is_tx_done());
        assert!(!notify.is_scan_done());
        assert_eq!(notify.rx_count(), 1);
        assert_eq!(notify.tx_count(), 0);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        // Second wake without re-registering is a no-op since waker was consumed.
        notify.record_isr(regs::INT_TX_DONE);
        assert!(notify.is_tx_done());
        assert_eq!(notify.tx_count(), 1);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        assert!(notify.take_rx_pending());
        assert!(!notify.is_rx_pending());
        assert!(notify.take_tx_done());
        assert!(!notify.is_tx_done());
    }

    #[test]
    fn test_on_wifi_mac_isr_updates_counters_and_wakes() {
        WIFI_IRQ_NOTIFY.reset();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);
        WIFI_IRQ_NOTIFY.register_waker(&waker);

        on_wifi_mac_isr(regs::INT_RX_MASK | regs::INT_TX_DONE | INT_SCAN_DONE);

        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert_eq!(WIFI_IRQ_NOTIFY.rx_count(), 1);
        assert_eq!(WIFI_IRQ_NOTIFY.tx_count(), 1);
        assert!(WIFI_IRQ_NOTIFY.take_rx_pending());
        assert!(WIFI_IRQ_NOTIFY.take_tx_done());
        assert!(WIFI_IRQ_NOTIFY.take_scan_done());

        WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn test_per_vif_waker_slots_are_independent() {
        let notify = WifiIrqNotify::new();
        let sta_rx = AtomicUsize::new(0);
        let sta_tx = AtomicUsize::new(0);
        let sta_link = AtomicUsize::new(0);
        let ap_rx = AtomicUsize::new(0);

        let w_sta_rx = make_test_waker(&sta_rx);
        let w_sta_tx = make_test_waker(&sta_tx);
        let w_sta_link = make_test_waker(&sta_link);
        let w_ap_rx = make_test_waker(&ap_rx);

        notify.register_vif_rx_waker(VifId::Sta, &w_sta_rx);
        notify.register_vif_tx_waker(VifId::Sta, &w_sta_tx);
        notify.register_vif_link_waker(VifId::Sta, &w_sta_link);
        notify.register_vif_rx_waker(VifId::Ap, &w_ap_rx);

        notify.wake_vif_rx(VifId::Sta);
        assert_eq!(sta_rx.load(Ordering::SeqCst), 1);
        assert_eq!(sta_tx.load(Ordering::SeqCst), 0);
        assert_eq!(sta_link.load(Ordering::SeqCst), 0);
        assert_eq!(ap_rx.load(Ordering::SeqCst), 0);

        notify.wake_vif_tx(VifId::Sta);
        notify.wake_vif_link(VifId::Sta);
        assert_eq!(sta_tx.load(Ordering::SeqCst), 1);
        assert_eq!(sta_link.load(Ordering::SeqCst), 1);
        assert_eq!(ap_rx.load(Ordering::SeqCst), 0);

        notify.wake_vif_rx(VifId::Ap);
        assert_eq!(ap_rx.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_atomic_waker_slot_does_not_lose_wake_during_register() {
        // Simulate an ISR calling `wake()` while a registrant holds `STATE_REGISTERING`.
        let slot = AtomicWakerSlot::new();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);

        // Manually enter `STATE_REGISTERING`, store waker, trigger `wake()`, then release.
        slot.state.store(STATE_REGISTERING, Ordering::Release);
        // SAFETY: Single-threaded test owns `slot`.
        unsafe {
            *slot.slot.get() = Some(waker.clone());
        }
        // ISR calls wake() while STATE_REGISTERING is active -> sets STATE_WAKING.
        slot.wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        assert_ne!(slot.state.load(Ordering::Acquire) & STATE_WAKING, 0);

        // Release as register() does when CAS(STATE_REGISTERING -> STATE_WAITING) fails.
        assert!(slot
            .state
            .compare_exchange(
                STATE_REGISTERING,
                STATE_WAITING,
                Ordering::AcqRel,
                Ordering::Acquire
            )
            .is_err());
        // SAFETY: Single-threaded test holds STATE_REGISTERING.
        let taken = unsafe { (*slot.slot.get()).take() };
        let final_state = slot.state.swap(STATE_WAITING, Ordering::AcqRel);
        assert_ne!(final_state & STATE_WAKING, 0);
        if let Some(w) = taken {
            w.wake();
        }
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_atomic_waker_slot_bounded_register_and_reset_race() {
        let slot = AtomicWakerSlot::new();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);

        // Hold STATE_REGISTERING to simulate preempted lower-priority registrant.
        slot.state.store(STATE_REGISTERING, Ordering::Release);
        // register() must terminate in bounded iterations and wake_by_ref() instead of livelocking.
        slot.register(&waker);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        // Concurrent reset() while STATE_REGISTERING is held sets STATE_RESET_PENDING.
        slot.reset();
        assert_ne!(slot.state.load(Ordering::Acquire) & STATE_RESET_PENDING, 0);
        slot.state.store(STATE_WAITING, Ordering::Release);
    }

    #[test]
    fn test_atomic_waker_slot_defers_wake_when_flash_cache_disabled() {
        let slot = AtomicWakerSlot::new();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);

        slot.register(&waker);
        set_flash_cache_disabled(true);
        slot.wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 0);

        set_flash_cache_disabled(false);
        slot.drain_deferred_wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_decapsulate_ccmp_iv_and_reject_forged_protected_and_rx_state_err() {
        let da = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let sa = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];

        // 1. Hardware-decrypted CCMP Protected Data frame: 24-byte hdr + 8-byte CCMP IV + LLC/SNAP + payload.
        let mut ccmp_mpdu = [0u8; 44];
        ccmp_mpdu[0] = 0x08;
        ccmp_mpdu[1] = 0x42; // FromDS=1, Protected=1
        ccmp_mpdu[4..10].copy_from_slice(&da);
        ccmp_mpdu[10..16].copy_from_slice(&bssid);
        ccmp_mpdu[16..22].copy_from_slice(&sa);
        ccmp_mpdu[24..32].copy_from_slice(&[0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]); // 8B CCMP IV
        ccmp_mpdu[32..38].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        ccmp_mpdu[38..40].copy_from_slice(&[0x08, 0x00]);
        ccmp_mpdu[40..44].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let mut out = [const { MaybeUninit::<u8>::uninit() }; 128];
        let len = decapsulate_data_mpdu_iram(&ccmp_mpdu, true, Some(bssid), true, &mut out)
            .expect("valid hw-decrypted CCMP frame");
        assert_eq!(len, 18);
        // SAFETY: `0..len` was initialized by `decapsulate_data_mpdu_iram`.
        let eth = unsafe { core::slice::from_raw_parts(out.as_ptr().cast::<u8>(), len) };
        assert_eq!(&eth[0..6], &da);
        assert_eq!(&eth[6..12], &sa);
        assert_eq!(&eth[12..14], &[0x08, 0x00]);
        assert_eq!(&eth[14..18], &[0xDE, 0xAD, 0xBE, 0xEF]);

        // 2. Forged frame with Protected=1 and is_hw_decap=false must be rejected.
        assert!(
            decapsulate_data_mpdu_iram(&ccmp_mpdu, false, Some(bssid), true, &mut out).is_none()
        );

        // 3. Forged frame with Protected=1 and plaintext SNAP directly at hdr_len must be rejected.
        let mut forged = [0u8; 36];
        forged[0] = 0x08;
        forged[1] = 0x42; // Protected=1
        forged[4..10].copy_from_slice(&da);
        forged[10..16].copy_from_slice(&bssid);
        forged[16..22].copy_from_slice(&sa);
        forged[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        forged[30..32].copy_from_slice(&[0x08, 0x00]);
        forged[32..36].copy_from_slice(&[1, 2, 3, 4]);
        assert!(decapsulate_data_mpdu_iram(&forged, true, Some(bssid), false, &mut out).is_none());

        // 4. Wrong BSSID or plaintext when require_protected=true must be rejected.
        let wrong_bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
        assert!(
            decapsulate_data_mpdu_iram(&ccmp_mpdu, true, Some(wrong_bssid), true, &mut out)
                .is_none()
        );
        let mut plain = forged;
        plain[1] = 0x02; // Protected=0
        assert!(decapsulate_data_mpdu_iram(&plain, false, Some(bssid), true, &mut out).is_none());
        assert!(decapsulate_data_mpdu_iram(&plain, false, Some(bssid), false, &mut out).is_some());
    }

    struct StuckReloadBus {
        regs_status: u32,
        reload_reads: core::cell::Cell<u32>,
    }

    impl WifiMmioBus for StuckReloadBus {
        fn read_reg(&self, addr: u32) -> u32 {
            if addr == regs::RX_CTRL_REG {
                self.reload_reads.set(self.reload_reads.get() + 1);
                return regs::RX_CTRL_BIT_RELOAD;
            }
            if addr == regs::INT_STATUS_REG {
                return self.regs_status;
            }
            0
        }

        fn write_reg(&mut self, addr: u32, val: u32) {
            if addr == regs::INT_CLEAR_REG {
                self.regs_status &= !val;
            }
        }

        fn delay_us(&mut self, _us: u32) {}
        fn mem_barrier(&mut self) {}
    }

    struct VecSpill {
        pushed: usize,
    }

    impl ExternalRxSpillQueue for VecSpill {
        fn push(&mut self, _frame: &[u8]) -> bool {
            self.pushed += 1;
            true
        }
        fn pop(&mut self, _out: &mut [u8]) -> Option<usize> {
            None
        }
        fn len(&self) -> usize {
            self.pushed
        }
    }

    #[test]
    fn test_hard_isr_drops_nonzero_rx_state_and_bounds_reload_timeout() {
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<8, 1600>::new();
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        // Inject a frame with non-zero rx_state (0x01 = FCS/decrypt error) into slot 0.
        let mut mpdu = [0u8; 40];
        mpdu[0] = 0x08;
        mpdu[1] = 0x02;
        mpdu[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        mpdu[30..32].copy_from_slice(&[0x08, 0x00]);
        ring.test_inject_hw_rx_frame(0, 40, &mpdu);
        // Set rx_state byte (offset 27 inside rx_ctrl) to 0x05 (error).
        if let Some(buf) = ring.raw_buffer_mut(0) {
            buf[27] = 0x05;
        }

        let mut spill = VecSpill { pushed: 0 };
        let mut bus = StuckReloadBus {
            regs_status: regs::INT_RX_MASK,
            reload_reads: core::cell::Cell::new(0),
        };
        let bus_ptr: *mut dyn WifiMmioBus = &mut bus;
        // SAFETY: All pointers live for the ISR call.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&mut spill), bus_ptr) };
        // SAFETY: `ctx` pointers are valid.
        unsafe {
            wifi_mac_hard_isr(&mut ctx);
        }

        assert_eq!(spill.pushed, 0, "nonzero rx_state frame must not spill");
        assert_eq!(WIFI_IRQ_NOTIFY.rx_reload_timeouts(), 1);
        assert!(bus.reload_reads.get() <= ISR_MAX_RX_RELOAD_POLLS + 2);
        WIFI_IRQ_NOTIFY.reset();
    }
}
