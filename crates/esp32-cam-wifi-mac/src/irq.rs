//! Lock-free Wi-Fi MAC interrupt notification and async [`Waker`] bridge.
//!
//! Provides an ISR-safe, `#![no_std]` notification primitive ([`WifiIrqNotify`])
//! that records RX, TX, and scan completion events from hardware interrupts and
//! wakes a registered `core::task::Waker` without taking a mutex or critical
//! section.

use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize};
use core::task::Waker;
#[cfg(not(target_has_atomic = "32"))]
use portable_atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize};

use crate::dma_ring::{RxPop, WifiRxCtrl, WifiRxRing, DEFAULT_RX_SLOTS};
use crate::lmac_mmio::VifId;
use crate::regs;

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

/// Bounded spin limit for [`AtomicWakerSlot::register`] and
/// [`AtomicWakerSlot::restore_deferred_waker`] to prevent priority-inversion
/// livelock on single-core preemptive systems.
const MAX_WAKER_SPIN: u32 = 64;

/// Set to `true` while SPI flash cache is disabled on Xtensa so IRAM-resident
/// ISRs defer [`Waker::wake`] instead of calling flash-resident vtables/code.
static FLASH_CACHE_DISABLED: AtomicBool = AtomicBool::new(false);

/// Nesting depth of active [`FlashCacheDisabledGuard`] instances.
static FLASH_CACHE_DISABLE_DEPTH: AtomicU32 = AtomicU32::new(0);

/// Marks whether SPI flash cache is currently disabled.
///
/// While `true`, [`AtomicWakerSlot::wake`] records a DRAM deferred-wake flag
/// instead of invoking `Waker::wake()` from `.iram1.text`. Callers must either
/// mask the Wi-Fi MAC interrupt during flash operations or bracket the critical
/// section with [`FlashCacheDisabledGuard::enter`] (or paired
/// `set_flash_cache_disabled(true)` / `set_flash_cache_disabled(false)` calls
/// followed by [`WifiIrqNotify::drain_deferred_wakes`]).
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub fn set_flash_cache_disabled(disabled: bool) {
    FLASH_CACHE_DISABLED.store(disabled, Ordering::Release);
}

/// Returns whether SPI flash cache is currently marked disabled.
#[inline]
#[must_use]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub fn is_flash_cache_disabled() -> bool {
    FLASH_CACHE_DISABLED.load(Ordering::Acquire)
        || FLASH_CACHE_DISABLE_DEPTH.load(Ordering::Acquire) != 0
}

/// RAII guard that marks SPI flash cache disabled for the scope duration and
/// drains deferred Wi-Fi IRQ wakes when the outermost guard drops.
///
/// Nesting-safe via [`FLASH_CACHE_DISABLE_DEPTH`]: nested guards increment the
/// depth without clearing `FLASH_CACHE_DISABLED` early when an inner guard
/// drops.
///
/// Callers must only drop the outermost guard after hardware SPI flash cache
/// has been re-enabled, because [`WifiIrqNotify::drain_deferred_wakes`] may
/// invoke flash-resident [`Waker`] vtables.
#[must_use = "FlashCacheDisabledGuard re-enables wakers and drains deferred wakes on drop"]
pub struct FlashCacheDisabledGuard {
    active: bool,
}

impl FlashCacheDisabledGuard {
    /// Marks SPI flash cache disabled and returns an RAII guard that restores
    /// normal waking and drains deferred wakes when the outermost guard drops.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn enter() -> Self {
        let mut prev = FLASH_CACHE_DISABLE_DEPTH.load(Ordering::Acquire);
        loop {
            let Some(next) = prev.checked_add(1) else {
                set_flash_cache_disabled(true);
                return Self { active: false };
            };
            match FLASH_CACHE_DISABLE_DEPTH.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if prev == 0 {
                        set_flash_cache_disabled(true);
                    }
                    return Self { active: true };
                }
                Err(cur) => prev = cur,
            }
        }
    }
}

impl Drop for FlashCacheDisabledGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut cur = FLASH_CACHE_DISABLE_DEPTH.load(Ordering::Acquire);
        let transitioned_to_zero = loop {
            if cur == 0 {
                break false;
            }
            let next = cur - 1;
            match FLASH_CACHE_DISABLE_DEPTH.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next == 0,
                Err(observed) => cur = observed,
            }
        };
        if transitioned_to_zero {
            set_flash_cache_disabled(false);
            WIFI_IRQ_NOTIFY.drain_deferred_wakes();
        }
    }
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

        // RAII guard ensures `STATE_REGISTERING` (and any concurrent wake/reset
        // bits) cannot remain stuck if `Waker::will_wake` or `clone` unwinds.
        struct RegisterGuard<'a> {
            slot: &'a AtomicWakerSlot,
            armed: bool,
        }

        impl<'a> RegisterGuard<'a> {
            fn new(slot: &'a AtomicWakerSlot) -> Self {
                Self { slot, armed: true }
            }

            fn disarm(&mut self) {
                self.armed = false;
            }
        }

        impl Drop for RegisterGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.slot.state.store(STATE_WAITING, Ordering::Release);
                }
            }
        }

        let mut guard = RegisterGuard::new(self);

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

        let deferred =
            !is_flash_cache_disabled() && self.deferred_wake.swap(false, Ordering::AcqRel);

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
            guard.disarm();
            drop(replaced);
            return;
        }

        // Either a concurrent `wake()`, `reset()`, or prior deferred wake
        // arrived while we held `STATE_REGISTERING`. If flash cache is disabled
        // and no reset is pending, keep the registered waker in `self.slot` and
        // mark `deferred_wake` so `drain_deferred_wake()` can wake it later.
        if is_flash_cache_disabled()
            && (self.state.load(Ordering::Acquire) & STATE_RESET_PENDING) == 0
        {
            guard.disarm();
            let final_state = self.state.swap(STATE_WAITING, Ordering::AcqRel);
            drop(replaced);
            if (final_state & STATE_RESET_PENDING) != 0 {
                self.reset();
            } else if deferred || (final_state & STATE_WAKING) != 0 {
                self.deferred_wake.store(true, Ordering::Release);
            }
            return;
        }

        // Extract the waker under our exclusive lock before clearing `state`
        // back to `STATE_WAITING`.
        // JUSTIFICATION: `STATE_REGISTERING` is still set, so `slot` remains exclusive.
        // SAFETY: No other thread accesses `slot` until `STATE_REGISTERING` clears.
        let pending_waker = unsafe { (*self.slot.get()).take() };
        guard.disarm();
        let final_state = self.state.swap(STATE_WAITING, Ordering::AcqRel);
        drop(replaced);

        if let Some(w) = pending_waker {
            if (final_state & STATE_RESET_PENDING) != 0 {
                drop(w);
            } else if deferred || (final_state & STATE_WAKING) != 0 {
                if is_flash_cache_disabled() {
                    self.restore_deferred_waker(w);
                } else {
                    w.wake();
                }
            }
        }
    }

    fn restore_deferred_waker(&self, w: Waker) {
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
                // JUSTIFICATION: Transitioned `WAITING -> REGISTERING`, granting
                // exclusive mutable access to `slot`.
                // SAFETY: No other caller can access `slot` while `STATE_REGISTERING` is set.
                unsafe {
                    let cell = &mut *self.slot.get();
                    if cell.is_none() {
                        *cell = Some(w);
                    }
                }
                let final_state = self.state.swap(STATE_WAITING, Ordering::AcqRel);
                if (final_state & STATE_RESET_PENDING) != 0 {
                    self.reset();
                } else {
                    self.deferred_wake.store(true, Ordering::Release);
                }
                return;
            }
            core::hint::spin_loop();
            spins += 1;
        }
        self.deferred_wake.store(true, Ordering::Release);
        drop(w);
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
        if is_flash_cache_disabled() {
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
        if !is_flash_cache_disabled() && self.deferred_wake.swap(false, Ordering::AcqRel) {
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
        loop {
            if cur == STATE_WAITING {
                match self.state.compare_exchange(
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
                match self.state.compare_exchange(
                    cur,
                    cur | STATE_RESET_PENDING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return,
                    Err(next) => cur = next,
                }
            }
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

/// Increments a standalone diagnostic `AtomicU32` counter without wrapping
/// past `u32::MAX`.
#[inline]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn saturating_inc_u32(counter: &AtomicU32) {
    let mut cur = counter.load(Ordering::Relaxed);
    while let Some(next) = cur.checked_add(1) {
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

/// Bit flag in `tx_slot_latches` indicating the hardware TX slot completed.
const TX_SLOT_LATCH_DONE: u8 = 0x80;

/// Lock-free ISR-to-task notification state for Wi-Fi MAC interrupts.
///
/// Uses atomic flags and counters for event signaling alongside 3-state
/// (`IDLE` / `WRITING` / `READY`) lock-free [`Waker`] slots so [`Self::wake`]
/// never spins or deadlocks when invoked from an interrupt handler.
pub struct WifiIrqNotify {
    rx_pending: AtomicBool,
    tx_done: AtomicBool,
    scan_done: AtomicBool,
    tx_timeout: AtomicBool,
    rx_reload_deferred: AtomicBool,
    rx_service_request: AtomicBool,
    tx_slot_latches: [AtomicU8; 5],
    rx_count: AtomicU32,
    tx_count: AtomicU32,
    rx_reload_timeouts: AtomicU32,
    raw_rx_overflows: AtomicU32,
    rx_recycle_errors: AtomicU32,
    rx_skipped_heads: AtomicU32,
    rx_services: AtomicU32,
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
            tx_timeout: AtomicBool::new(false),
            rx_reload_deferred: AtomicBool::new(false),
            rx_service_request: AtomicBool::new(false),
            tx_slot_latches: [
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
            ],
            rx_count: AtomicU32::new(0),
            tx_count: AtomicU32::new(0),
            rx_reload_timeouts: AtomicU32::new(0),
            raw_rx_overflows: AtomicU32::new(0),
            rx_recycle_errors: AtomicU32::new(0),
            rx_skipped_heads: AtomicU32::new(0),
            rx_services: AtomicU32::new(0),
            waker: AtomicWakerSlot::new(),
            vifs: [VifWakers::new(), VifWakers::new()],
        }
    }

    /// Returns the per-VIF waker slots for `vif`.
    #[inline]
    #[must_use]
    pub const fn vif_wakers(&self, vif: VifId) -> &VifWakers {
        match vif {
            VifId::Sta => &self.vifs[0],
            VifId::Ap => &self.vifs[1],
        }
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
            let _ = self.rx_count.fetch_add(1, Ordering::Relaxed);
            self.vifs[0].rx_waker.wake();
            self.vifs[1].rx_waker.wake();
        }
        if (irq_bits & (regs::INT_TX_DONE | regs::INT_TX_COLL | regs::INT_TX_TIMEOUT)) != 0 {
            self.tx_done.store(true, Ordering::Release);
            let _ = self.tx_count.fetch_add(1, Ordering::Relaxed);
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

    /// Latches a completed hardware TX slot and its 4-bit `TX_PMD_REG` status nibble
    /// from the hard ISR before clearing `TX_DONE_CLEAR_REG`.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn latch_tx_slot_done(&self, slot: regs::HwTxSlot, pmd_status_nibble: u8) {
        self.tx_slot_latches[slot.index()].store(
            TX_SLOT_LATCH_DONE | (pmd_status_nibble & 0x0F),
            Ordering::Release,
        );
    }

    /// Returns `true` if `slot` has a latched TX completion or global TX timeout
    /// without clearing either latch.
    #[inline]
    #[must_use]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn is_tx_slot_done_or_timeout(&self, slot: regs::HwTxSlot) -> bool {
        (self.tx_slot_latches[slot.index()].load(Ordering::Acquire) & TX_SLOT_LATCH_DONE) != 0
            || self.tx_timeout.load(Ordering::Acquire)
    }

    /// Atomically consumes a latched completion and `TX_PMD_REG` status nibble for `slot`.
    #[inline]
    pub fn take_tx_slot_done(&self, slot: regs::HwTxSlot) -> Option<u32> {
        let val = self.tx_slot_latches[slot.index()].swap(0, Ordering::AcqRel);
        if (val & TX_SLOT_LATCH_DONE) != 0 {
            Some(u32::from(val & 0x0F))
        } else {
            None
        }
    }

    /// Latches an `INT_TX_TIMEOUT` event cleared by the hard ISR.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn latch_tx_timeout(&self) {
        self.tx_timeout.store(true, Ordering::Release);
    }

    /// Atomically reads and clears the latched `tx_timeout` flag.
    #[inline]
    pub fn take_tx_timeout(&self) -> bool {
        self.tx_timeout.swap(false, Ordering::AcqRel)
    }

    /// Latches a deferred `RX_CTRL_BIT_RELOAD` request when
    /// [`wifi_mac_hard_isr`] cannot acquire `MMIO_RMW_LOCK` without blocking.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn latch_rx_reload_deferred(&self) {
        self.rx_reload_deferred.store(true, Ordering::Release);
    }

    /// Returns `true` if a deferred `RX_CTRL_BIT_RELOAD` request is pending.
    #[inline]
    #[must_use]
    pub fn is_rx_reload_deferred(&self) -> bool {
        self.rx_reload_deferred.load(Ordering::Acquire)
    }

    /// Atomically reads and clears the latched `rx_reload_deferred` flag.
    #[inline]
    #[must_use]
    pub fn take_rx_reload_deferred(&self) -> bool {
        self.rx_reload_deferred.swap(false, Ordering::AcqRel)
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
    /// [`wifi_mac_hard_isr`] (saturating standalone `Relaxed` diagnostic counter).
    #[inline]
    #[must_use]
    pub fn rx_reload_timeouts(&self) -> u32 {
        self.rx_reload_timeouts.load(Ordering::Relaxed)
    }

    /// Saturating-increments the `RX_CTRL_BIT_RELOAD` timeout counter from the hard ISR.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn record_rx_reload_timeout(&self) {
        saturating_inc_u32(&self.rx_reload_timeouts);
    }

    /// Returns the cumulative number of raw MPDUs dropped because
    /// [`IsrRawRxQueue`] was full inside [`wifi_mac_hard_isr`] (saturating
    /// standalone `Relaxed` diagnostic counter capped at `u32::MAX`).
    #[inline]
    #[must_use]
    pub fn raw_rx_overflows(&self) -> u32 {
        self.raw_rx_overflows.load(Ordering::Relaxed)
    }

    /// Saturating-increments the raw RX queue overflow counter from the hard ISR.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn record_raw_rx_overflow(&self) {
        saturating_inc_u32(&self.raw_rx_overflows);
    }

    /// Returns the cumulative number of RX DMA descriptor recycle failures inside
    /// [`wifi_mac_hard_isr`] (saturating standalone `Relaxed` diagnostic counter
    /// capped at `u32::MAX`).
    #[inline]
    #[must_use]
    pub fn rx_recycle_errors(&self) -> u32 {
        self.rx_recycle_errors.load(Ordering::Relaxed)
    }

    /// Saturating-increments the RX DMA descriptor recycle error counter from the hard ISR.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn record_rx_recycle_error(&self) {
        saturating_inc_u32(&self.rx_recycle_errors);
    }

    /// Asks for one run of [`wifi_mac_hard_isr`] that restarts a halted RX DMA.
    ///
    /// A halted DMA gives no receive interrupt, so the owner of the interrupt
    /// must call the handler with the Wi-Fi MAC interrupt masked while
    /// [`Self::is_rx_service_requested`] returns `true`.
    #[inline]
    pub fn request_rx_service(&self) {
        self.rx_service_request.store(true, Ordering::Release);
    }

    /// Returns `true` while a run of [`wifi_mac_hard_isr`] is necessary.
    #[inline]
    #[must_use]
    pub fn is_rx_service_requested(&self) -> bool {
        self.rx_service_request.load(Ordering::Acquire)
    }

    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn take_rx_service_request(&self) -> bool {
        if !self.rx_service_request.swap(false, Ordering::AcqRel) {
            return false;
        }
        saturating_inc_u32(&self.rx_services);
        true
    }

    /// Returns the number of RX DMA restarts that the task had to request.
    #[inline]
    #[must_use]
    pub fn rx_services(&self) -> u32 {
        self.rx_services.load(Ordering::Relaxed)
    }

    /// Returns the number of empty RX slots that the hardware skipped and the
    /// hard ISR recycled.
    #[inline]
    #[must_use]
    pub fn rx_skipped_heads(&self) -> u32 {
        self.rx_skipped_heads.load(Ordering::Relaxed)
    }

    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn record_rx_skipped_head(&self) {
        saturating_inc_u32(&self.rx_skipped_heads);
    }

    /// Delivers any wakes deferred across global and per-VIF slots while SPI
    /// flash cache was disabled.
    pub fn drain_deferred_wakes(&self) {
        self.waker.drain_deferred_wake();
        self.vifs[0].drain_deferred_wakes();
        self.vifs[1].drain_deferred_wakes();
    }

    /// Clears all pending flags, resets counters, and drops any stored wakers.
    ///
    /// Brackets the flag and standalone diagnostic counter stores inside
    /// `with_mmio_rmw_lock` to mask local-core interrupts during the clear
    /// (without holding interrupts masked while dropping registered [`Waker`]s).
    /// Callers requiring a tear-free cross-core epoch reset must also mask or
    /// disable the Wi-Fi MAC IRQ and wait for any in-flight peer-core
    /// [`wifi_mac_hard_isr`] invocation to complete before calling `reset()`.
    pub fn reset(&self) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.rx_pending.store(false, Ordering::Release);
            self.tx_done.store(false, Ordering::Release);
            self.scan_done.store(false, Ordering::Release);
            self.tx_timeout.store(false, Ordering::Release);
            self.rx_reload_deferred.store(false, Ordering::Release);
            self.rx_service_request.store(false, Ordering::Release);
            for slot in &self.tx_slot_latches {
                slot.store(0, Ordering::Release);
            }
            self.rx_count.store(0, Ordering::Relaxed);
            self.tx_count.store(0, Ordering::Relaxed);
            self.rx_reload_timeouts.store(0, Ordering::Relaxed);
            self.raw_rx_overflows.store(0, Ordering::Relaxed);
            self.rx_recycle_errors.store(0, Ordering::Relaxed);
            self.rx_skipped_heads.store(0, Ordering::Relaxed);
            self.rx_services.store(0, Ordering::Relaxed);
        });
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

/// Maximum number of MPDUs drained per [`wifi_mac_hard_isr`] invocation.
///
/// One descriptor can hold many short MPDUs of a received A-MPDU, so this is
/// larger than the number of descriptors.
const ISR_MAX_RX_DRAIN: usize = 64;

/// Maximum poll iterations waiting for `RX_CTRL_BIT_RELOAD` inside [`wifi_mac_hard_isr`].
///
/// Bounded to a short microsecond-scale cap so a stalled RX DMA engine cannot
/// monopolize the hard ISR or trigger the Interrupt Watchdog Timer (IWDT).
const ISR_MAX_RX_RELOAD_POLLS: u32 = 256;

/// Slot capacity of the default ISR-to-controller raw MPDU SPSC queue
/// (`65` backing slots yield `64` usable queued MPDUs).
pub const ISR_RAW_RX_CAP: usize = 65;

/// Maximum raw 802.11 MPDU length (including hardware-retained bytes) stored
/// per slot in [`IsrRawRxQueue`].
pub const ISR_RAW_MPDU_MAX: usize = 1600;

/// Single-slot storage for a raw received 802.11 MPDU and its hardware [`WifiRxCtrl`] metadata.
#[repr(C, align(4))]
struct RawRxSlot {
    ctrl: WifiRxCtrl,
    mpdu: [u8; ISR_RAW_MPDU_MAX],
    len: u16,
}

const _: () = assert!(core::mem::offset_of!(RawRxSlot, mpdu) % 4 == 0);
const _: () = assert!(core::mem::size_of::<RawRxSlot>() == 1624);

impl RawRxSlot {
    const fn zeroed() -> Self {
        Self {
            ctrl: WifiRxCtrl::zeroed(),
            mpdu: [0u8; ISR_RAW_MPDU_MAX],
            len: 0,
        }
    }
}

struct HeadReleaseGuard<'a> {
    head: &'a AtomicUsize,
    next: usize,
}

impl Drop for HeadReleaseGuard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        self.head.store(self.next, Ordering::Release);
    }
}

/// Lock-free single-producer / single-consumer (SPSC) ring buffer routing raw
/// 802.11 MPDUs and [`WifiRxCtrl`] metadata from [`wifi_mac_hard_isr`] to
/// `WifiController` (`StaMacCore::handle_rx_mpdu` / `ApMacCore::handle_rx_mpdu`).
///
/// The ISR producer only writes `slots[tail]` and advances `tail` with
/// `Ordering::Release`, while the controller consumer only reads `slots[head]`
/// and advances `head` with `Ordering::Release`. `N` backing slots yield
/// `N - 1` usable queued MPDUs (e.g., `N = 8` yields `7` usable MPDUs in
/// ~13 KiB DRAM instead of `ISR_RAW_RX_CAP = 65` in ~105 KiB).
#[repr(C, align(4))]
pub struct IsrRawRxQueue<const N: usize = ISR_RAW_RX_CAP> {
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: UnsafeCell<[RawRxSlot; N]>,
}

// JUSTIFICATION: `IsrRawRxQueue` shares a fixed slot ring between the hard ISR
// producer and controller consumer without blocking mutexes.
// SAFETY: `IsrRawRxQueue` enforces single-producer (ISR) / single-consumer
// (controller) disjoint slot ownership via Acquire/Release `head`/`tail` indices.
unsafe impl<const N: usize> Sync for IsrRawRxQueue<N> {}

/// Type-erased raw SPSC producer handle stored in [`WifiIsrContext`] so
/// `extern "C" fn wifi_mac_hard_isr` supports any `IsrRawRxQueue<N>` without
/// indirect calls or monomorphizing the C ABI ISR entry point.
#[derive(Clone, Copy)]
struct RawRxQueueRef {
    head: NonNull<AtomicUsize>,
    tail: NonNull<AtomicUsize>,
    slots: NonNull<RawRxSlot>,
    cap: usize,
}

impl RawRxQueueRef {
    #[inline]
    fn from_queue<const N: usize>(queue: &IsrRawRxQueue<N>) -> Self {
        let slots_ptr = queue.slots.get().cast::<RawRxSlot>();
        // JUSTIFICATION: `queue.slots` is an owned field inside a live
        // `&IsrRawRxQueue<N>`, so `UnsafeCell::get()` is always non-null and
        // retains provenance over all `N` elements.
        // SAFETY: Valid references never yield a null pointer.
        let slots = unsafe { NonNull::new_unchecked(slots_ptr) };
        Self {
            head: NonNull::from(&queue.head),
            tail: NonNull::from(&queue.tail),
            slots,
            cap: N,
        }
    }
}

/// Pushes a raw MPDU into the SPSC ring parts described by `(head, tail, slots, cap)`.
///
/// # Safety
///
/// - `slots` must be valid for writes across `0..cap` when `cap > 1` and share
///   single-producer / single-consumer ownership governed by `head`/`tail`.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
unsafe fn push_to_raw_rx_parts(
    head: &AtomicUsize,
    tail: &AtomicUsize,
    slots: *mut RawRxSlot,
    cap: usize,
    ctrl: WifiRxCtrl,
    mpdu: &[u8],
) -> bool {
    if cap <= 1 || mpdu.len() > ISR_RAW_MPDU_MAX {
        return false;
    }
    let cur_tail = tail.load(Ordering::Relaxed);
    if cur_tail >= cap {
        return false;
    }
    let next = if cur_tail + 1 >= cap { 0 } else { cur_tail + 1 };
    if next == head.load(Ordering::Acquire) {
        return false;
    }
    // JUSTIFICATION: `next != head` after the full check above guarantees
    // exclusive producer ownership of `slots[cur_tail]` until `tail` is published.
    // SAFETY: `cur_tail < cap` was verified above, and the consumer cannot read
    // `slots[cur_tail]` before `tail.store(next, Release)`.
    let slot = unsafe { &mut *slots.add(cur_tail) };
    slot.ctrl = ctrl;
    slot.len = mpdu.len() as u16;
    // JUSTIFICATION: `mpdu.len() <= ISR_RAW_MPDU_MAX` was verified above.
    // SAFETY: `slot.mpdu` and `mpdu` are non-overlapping and valid for `mpdu.len()` bytes.
    unsafe {
        copy_bytes_iram(slot.mpdu.as_mut_ptr(), mpdu.as_ptr(), mpdu.len());
    }
    tail.store(next, Ordering::Release);
    true
}

impl<const N: usize> IsrRawRxQueue<N> {
    /// Creates an empty [`IsrRawRxQueue`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: UnsafeCell::new([const { RawRxSlot::zeroed() }; N]),
        }
    }

    /// Returns the maximum number of MPDUs that can be queued simultaneously
    /// (`N - 1` usable slots, or `0` when `N <= 1`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N.saturating_sub(1)
    }

    /// Returns the number of queued raw MPDUs currently in the ring.
    #[must_use]
    pub fn len(&self) -> usize {
        if N == 0 {
            return 0;
        }
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        if tail >= head {
            tail - head
        } else {
            N - head + tail
        }
    }

    /// Returns `true` when the queue contains no raw MPDUs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.head.load(Ordering::Acquire) == self.tail.load(Ordering::Acquire)
    }

    /// Pushes a raw MPDU and its [`WifiRxCtrl`] metadata from the hard ISR.
    ///
    /// Returns `false` if the queue is full or `mpdu.len() > ISR_RAW_MPDU_MAX`.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn push(&self, ctrl: WifiRxCtrl, mpdu: &[u8]) -> bool {
        // JUSTIFICATION: `self.slots.get()` points to `[RawRxSlot; N]` with
        // provenance over all `N` slots, synchronized by `&self.head`/`&self.tail`.
        // SAFETY: SPSC ownership ensures slot `tail` is exclusive to the producer
        // until `tail` advances with `Ordering::Release`.
        unsafe {
            push_to_raw_rx_parts(
                &self.head,
                &self.tail,
                self.slots.get().cast::<RawRxSlot>(),
                N,
                ctrl,
                mpdu,
            )
        }
    }

    /// Pops the next queued raw MPDU into `out_mpdu`, returning `(ctrl, len)`.
    pub fn pop(&self, out_mpdu: &mut [u8]) -> Option<(WifiRxCtrl, usize)> {
        if N <= 1 {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        if head == self.tail.load(Ordering::Acquire) {
            return None;
        }
        // JUSTIFICATION: `head != tail` with Acquire ordering guarantees the
        // producer finished writing `slots[head]`.
        // SAFETY: `head < N` and the producer cannot overwrite `slots[head]` until `head.store(next, Release)`.
        let slot = unsafe { &(*self.slots.get())[head] };
        let ctrl = slot.ctrl;
        let len = usize::from(slot.len).min(ISR_RAW_MPDU_MAX);
        let copy_len = len.min(out_mpdu.len());
        out_mpdu[..copy_len].copy_from_slice(&slot.mpdu[..copy_len]);
        let next = if head + 1 >= N { 0 } else { head + 1 };
        self.head.store(next, Ordering::Release);
        Some((ctrl, copy_len))
    }

    /// Pops the next queued raw MPDU in-place without copying it out of the
    /// ring slot, passing `(ctrl, mpdu)` to `f` before releasing the slot.
    pub fn pop_with<R>(&self, f: impl FnOnce(WifiRxCtrl, &[u8]) -> R) -> Option<R> {
        if N <= 1 {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        if head >= N || head == self.tail.load(Ordering::Acquire) {
            return None;
        }
        let next = if head + 1 >= N { 0 } else { head + 1 };
        let _release = HeadReleaseGuard {
            head: &self.head,
            next,
        };
        // JUSTIFICATION: Zero-copy consumer access avoids a 1,600-byte stack
        // buffer and `memcpy` per RX frame on the controller hot path.
        // SAFETY:
        // 1. `N > 1` and `head < N` was checked above before indexing.
        // 2. `head != tail` with `Ordering::Acquire` synchronizes with the
        //    producer's `Ordering::Release` store of `tail`.
        // 3. The single ISR producer never writes `slots[head]` until `head`
        //    advances past it.
        // 4. Only a shared `&RawRxSlot` reference is created (no `&mut` alias).
        // 5. `len` is clamped to `ISR_RAW_MPDU_MAX` before slicing `slot.mpdu`.
        // 6. `_release` is declared before `slot`, so `slot` and the borrow in
        //    `f` end before `HeadReleaseGuard::drop` stores `next` with
        //    `Ordering::Release` (even if `f` unwinds).
        let slot = unsafe { &(*self.slots.get())[head] };
        let ctrl = slot.ctrl;
        let len = usize::from(slot.len).min(ISR_RAW_MPDU_MAX);
        Some(f(ctrl, &slot.mpdu[..len]))
    }
}

impl<const N: usize> Default for IsrRawRxQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Host/test-only `&self + Sync` MMIO bus interface for [`WifiIsrContext`] so
/// [`wifi_mac_hard_isr`] never materializes `&mut dyn WifiMmioBus` on host.
pub trait IsrMmioBus: Sync {
    /// Reads a 32-bit register from `addr`.
    fn isr_read_reg(&self, addr: u32) -> u32;
    /// Writes `val` to the 32-bit register at `addr`.
    fn isr_write_reg(&self, addr: u32, val: u32);
    /// Issues a memory write barrier / fence.
    fn isr_mem_barrier(&self);
}

/// Context passed to [`wifi_mac_hard_isr`] for IRAM-only RX DMA draining,
/// TX slot completion acknowledgement, and interrupt clearing.
pub struct WifiIsrContext {
    rx_ring: *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
    raw_rx_ready: AtomicBool,
    isr_active: AtomicBool,
    raw_rx_queue: Option<RawRxQueueRef>,
    #[cfg_attr(target_os = "none", allow(dead_code))]
    bus: Option<NonNull<dyn IsrMmioBus>>,
}

struct IsrActiveGuard<'a>(&'a AtomicBool);

impl Drop for IsrActiveGuard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl WifiIsrContext {
    /// Creates a new [`WifiIsrContext`] bound to `rx_ring`, optional
    /// `raw_rx_queue` of any capacity `N`, and optional host/test MMIO `bus`
    /// (`&dyn IsrMmioBus`).
    ///
    /// # Safety
    ///
    /// - All non-null pointers (`rx_ring`, `raw_rx_queue`, `bus`) must remain
    ///   valid and unaliased for the entire lifetime of this [`WifiIsrContext`]
    ///   and any [`wifi_mac_hard_isr`] invocations using it.
    #[must_use]
    pub unsafe fn new<'a, const N: usize>(
        rx_ring: *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
        raw_rx_queue: Option<&'a IsrRawRxQueue<N>>,
        bus: Option<&'a (dyn IsrMmioBus + 'a)>,
    ) -> Self {
        let raw_rx_queue = raw_rx_queue.map(RawRxQueueRef::from_queue);
        let has_queue = raw_rx_queue.is_some();
        let erased_bus = bus.map(|b| {
            let ptr: *const (dyn IsrMmioBus + 'a) = core::ptr::from_ref(b);
            // JUSTIFICATION: Erase lifetime on `&dyn IsrMmioBus` for C ABI context.
            // SAFETY: Caller guarantees `bus` outlives `WifiIsrContext` and is `Sync`.
            let static_ptr: *mut (dyn IsrMmioBus + 'static) =
                unsafe { core::mem::transmute(ptr.cast_mut()) };
            // JUSTIFICATION: Store the erased `&dyn IsrMmioBus` pointer inside
            // `NonNull` so `WifiIsrContext` encodes optionality in a niche.
            // SAFETY: `ptr` came from a valid reference, so `static_ptr` is non-null.
            unsafe { NonNull::new_unchecked(static_ptr) }
        });
        Self {
            rx_ring,
            raw_rx_ready: AtomicBool::new(has_queue),
            isr_active: AtomicBool::new(false),
            raw_rx_queue,
            bus: erased_bus,
        }
    }

    /// Attaches or detaches an [`IsrRawRxQueue`] of any capacity `N` for raw ISR
    /// RX draining.
    ///
    /// Masks local interrupts via `with_mmio_rmw_lock` and toggles
    /// `raw_rx_ready` around the pointer update.
    ///
    /// # Safety
    ///
    /// - The Wi-Fi MAC hardware interrupt MUST be disabled (and any in-flight
    ///   [`wifi_mac_hard_isr`] invocation on any core MUST have completed)
    ///   before calling this method.
    /// - If `Some`, `raw_rx_queue` must remain valid for the entire duration it
    ///   stays attached to this [`WifiIsrContext`].
    pub unsafe fn set_raw_rx_queue<const N: usize>(
        &mut self,
        raw_rx_queue: Option<&IsrRawRxQueue<N>>,
    ) {
        let next = raw_rx_queue.map(RawRxQueueRef::from_queue);
        let has_queue = next.is_some();
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.raw_rx_ready.store(false, Ordering::Release);
            self.raw_rx_queue = next;
            self.raw_rx_ready.store(has_queue, Ordering::Release);
        });
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
const fn isr_reg_map() -> crate::hal::ChipRegOffsets {
    use crate::hal::ChipLmacHal;
    #[cfg(feature = "esp32")]
    {
        crate::hal::Esp32Chip::REG_MAP
    }
    #[cfg(feature = "esp32s2")]
    {
        crate::hal::Esp32S2Chip::REG_MAP
    }
    #[cfg(feature = "esp32s3")]
    {
        crate::hal::Esp32S3Chip::REG_MAP
    }
    #[cfg(feature = "esp32c2")]
    {
        crate::hal::Esp32C2Chip::REG_MAP
    }
    #[cfg(feature = "esp32c3")]
    {
        crate::hal::Esp32C3Chip::REG_MAP
    }
    #[cfg(feature = "esp32c6")]
    {
        crate::hal::Esp32C6Chip::REG_MAP
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn isr_is_valid_read_addr(addr: u32) -> bool {
    use crate::hal::ChipLmacHal;
    #[cfg(feature = "esp32")]
    {
        crate::hal::Esp32Chip::is_valid_mmio_read_addr(addr)
    }
    #[cfg(feature = "esp32s2")]
    {
        crate::hal::Esp32S2Chip::is_valid_mmio_read_addr(addr)
    }
    #[cfg(feature = "esp32s3")]
    {
        crate::hal::Esp32S3Chip::is_valid_mmio_read_addr(addr)
    }
    #[cfg(feature = "esp32c2")]
    {
        crate::hal::Esp32C2Chip::is_valid_mmio_read_addr(addr)
    }
    #[cfg(feature = "esp32c3")]
    {
        crate::hal::Esp32C3Chip::is_valid_mmio_read_addr(addr)
    }
    #[cfg(feature = "esp32c6")]
    {
        crate::hal::Esp32C6Chip::is_valid_mmio_read_addr(addr)
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn isr_is_valid_write_addr(addr: u32) -> bool {
    use crate::hal::ChipLmacHal;
    #[cfg(feature = "esp32")]
    {
        crate::hal::Esp32Chip::is_valid_mmio_write_addr(addr)
    }
    #[cfg(feature = "esp32s2")]
    {
        crate::hal::Esp32S2Chip::is_valid_mmio_write_addr(addr)
    }
    #[cfg(feature = "esp32s3")]
    {
        crate::hal::Esp32S3Chip::is_valid_mmio_write_addr(addr)
    }
    #[cfg(feature = "esp32c2")]
    {
        crate::hal::Esp32C2Chip::is_valid_mmio_write_addr(addr)
    }
    #[cfg(feature = "esp32c3")]
    {
        crate::hal::Esp32C3Chip::is_valid_mmio_write_addr(addr)
    }
    #[cfg(feature = "esp32c6")]
    {
        crate::hal::Esp32C6Chip::is_valid_mmio_write_addr(addr)
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn isr_mmio_read(addr: u32) -> u32 {
    if !isr_is_valid_read_addr(addr) {
        return 0;
    }
    // JUSTIFICATION: Direct IRAM MMIO read avoids `.rodata` vtable dispatch
    // and `&mut dyn WifiMmioBus` aliasing when SPI flash cache is disabled.
    // SAFETY: `addr` passed chip-specific `is_valid_mmio_read_addr` confirming
    // alignment and membership in Wi-Fi MAC MMIO space.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[cfg(target_os = "none")]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn isr_mmio_write(addr: u32, val: u32) {
    if !isr_is_valid_write_addr(addr) {
        return;
    }
    // JUSTIFICATION: Direct IRAM MMIO write avoids `.rodata` vtable dispatch
    // and `&mut dyn WifiMmioBus` aliasing when SPI flash cache is disabled.
    // SAFETY: `addr` passed chip-specific `is_valid_mmio_write_addr` confirming
    // alignment and membership in writable Wi-Fi MAC MMIO space.
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, val);
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn isr_mmio_barrier() {
    #[cfg(target_arch = "xtensa")]
    // JUSTIFICATION: Drains Xtensa MMIO writes in IRAM without vtable dispatch.
    // SAFETY: `memw` only orders processor memory/MMIO transactions.
    unsafe {
        core::arch::asm!("memw", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv32")]
    crate::hal::riscv_memory_fence();
    core::sync::atomic::fence(Ordering::SeqCst);
}

/// Reloads the hardware RX DMA descriptor pointer from IRAM using direct
/// volatile MMIO on bare-metal MCU targets (zero `.rodata` vtable dispatch and
/// zero `&mut dyn WifiMmioBus` aliasing), restarting `rx_base_dscr` if
/// hardware stopped at a former null-terminated tail (`rx_next_dscr == 0x3FF0_0000`).
///
/// Returns `true` if `RX_CTRL_BIT_RELOAD` cleared within [`ISR_MAX_RX_RELOAD_POLLS`],
/// or `false` on timeout.
// DEVIATION R5-1: File-wide assertion ratio in irq.rs is below 2.0 under S-5, and ISR bool helper cannot return Result. Approved by Jose Molina on 2026-12-14.
// DEVIATION R8-8: Conditional compilation selects direct volatile MCU MMIO in IRAM versus `&dyn IsrMmioBus` on host targets. Approved by Jose Molina on 2026-12-14.
#[cfg(target_os = "none")]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn pulse_rx_reload_iram(rx_ctrl_reg: u32) -> bool {
    let r = isr_mmio_read(rx_ctrl_reg);
    isr_mmio_write(rx_ctrl_reg, r | regs::RX_CTRL_BIT_RELOAD);
    isr_mmio_barrier();
    for _ in 0..ISR_MAX_RX_RELOAD_POLLS {
        if (isr_mmio_read(rx_ctrl_reg) & regs::RX_CTRL_BIT_RELOAD) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

#[cfg(target_os = "none")]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn reload_rx_dma_iram(ring: &WifiRxRing<DEFAULT_RX_SLOTS, 1600>) -> Option<bool> {
    let map = isr_reg_map();
    crate::phy_bridge::try_with_mmio_rmw_lock_isr(|| {
        let mut reloaded = pulse_rx_reload_iram(map.rx_ctrl);
        if isr_mmio_read(map.rx_next_dscr) == 0x3FF0_0000 {
            let last = isr_mmio_read(map.rx_last_dscr);
            if let Some(restart) = ring.restart_addr_after_last_dscr(last) {
                isr_mmio_barrier();
                isr_mmio_write(map.rx_base_dscr, restart);
                isr_mmio_barrier();
                reloaded = pulse_rx_reload_iram(map.rx_ctrl);
            }
        }
        reloaded
    })
}

/// Reloads the hardware RX DMA descriptor pointer via `&dyn IsrMmioBus` on host targets.
///
/// Returns `true` if `RX_CTRL_BIT_RELOAD` cleared within [`ISR_MAX_RX_RELOAD_POLLS`],
/// or `false` on timeout.
// DEVIATION R5-1: File-wide assertion ratio in irq.rs is below 2.0 under S-5, and ISR bool helper cannot return Result. Approved by Jose Molina on 2026-12-14.
// DEVIATION R8-8: Conditional compilation selects `&dyn IsrMmioBus` on host targets and direct volatile MMIO on MCU targets. Approved by Jose Molina on 2026-12-14.
#[cfg(not(target_os = "none"))]
fn pulse_rx_reload_bus(bus: &dyn IsrMmioBus) -> bool {
    let r = bus.isr_read_reg(regs::RX_CTRL_REG);
    bus.isr_write_reg(regs::RX_CTRL_REG, r | regs::RX_CTRL_BIT_RELOAD);
    bus.isr_mem_barrier();
    for _ in 0..ISR_MAX_RX_RELOAD_POLLS {
        if (bus.isr_read_reg(regs::RX_CTRL_REG) & regs::RX_CTRL_BIT_RELOAD) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

#[cfg(not(target_os = "none"))]
fn reload_rx_dma_iram(
    bus: &dyn IsrMmioBus,
    ring: &WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
) -> Option<bool> {
    crate::phy_bridge::try_with_mmio_rmw_lock_isr(|| {
        let mut reloaded = pulse_rx_reload_bus(bus);
        if bus.isr_read_reg(regs::RX_NEXT_DSCR_REG) == 0x3FF0_0000 {
            let last = bus.isr_read_reg(regs::RX_LAST_DSCR_REG);
            if let Some(restart) = ring.restart_addr_after_last_dscr(last) {
                bus.isr_mem_barrier();
                bus.isr_write_reg(regs::RX_BASE_DSCR_REG, restart);
                bus.isr_mem_barrier();
                reloaded = pulse_rx_reload_bus(bus);
            }
        }
        reloaded
    })
}

/// Returns the interrupt status bits cleared by [`wifi_mac_hard_isr`].
///
/// Includes every bit in [`regs::INT_ENABLE_OPERATIONAL`] so unhandled enabled
/// bits cannot trigger a persistent interrupt storm on silicon, while keeping
/// host unit tests identical to MCU behavior.
#[inline(always)]
#[must_use]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
const fn isr_int_clear_mask(status: u32) -> u32 {
    status & (regs::INT_HANDLED_MASK | regs::INT_ENABLE_OPERATIONAL)
}

/// Copies `len` bytes from `src` to `dst` without invoking `memcpy` or panic paths.
///
/// # Safety
///
/// - `src` must be valid for reads of `len` bytes.
/// - `dst` must be valid for writes of `len` bytes.
/// - The memory regions `[src, src + len)` and `[dst, dst + len)` must not overlap.
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
unsafe fn copy_bytes_iram(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    if (((dst as usize) | (src as usize)) & 3) == 0 {
        let words = len / 4;
        let dst_w = dst.cast::<u32>();
        let src_w = src.cast::<u32>();
        let mut w = 0usize;
        while w < words {
            // JUSTIFICATION: Aligned 32-bit word copy stays in `.iram1.text`
            // without flash-resident `memcpy` calls in hard ISR context.
            // SAFETY: Both pointers are 4-byte aligned, non-overlapping, and
            // `words * 4 <= len` stays within the caller-guaranteed region.
            unsafe {
                dst_w.add(w).write(src_w.add(w).read());
            }
            w += 1;
        }
        i = words * 4;
    }
    while i < len {
        // JUSTIFICATION: Byte-wise loop stays inside `.iram1.text` and avoids
        // flash-resident `memcpy` calls or slice-bounds panic paths in hard ISR context.
        // SAFETY: Caller guarantees `src[..len]` and `dst[..len]` are valid and non-overlapping.
        unsafe {
            dst.add(i).write(src.add(i).read());
        }
        i += 1;
    }
}

/// Hardware Wi-Fi MAC interrupt service routine placed in `.iram1.text` on Xtensa.
///
/// Clears handled interrupt bits in `INT_STATUS_REG`/`INT_CLEAR_REG`,
/// acknowledges completed TX slots, drains the 8-slot RX DMA ring into an
/// attached [`IsrRawRxQueue`] (reloading `RX_DMA`), and notifies
/// [`WIFI_IRQ_NOTIFY`]. Raw MPDUs and [`WifiRxCtrl`] metadata are routed to
/// `StaMacCore::handle_rx_mpdu` / `ApMacCore::handle_rx_mpdu` on the controller
/// thread so hardware-decryption checks, CCMP PN replay windows, and 802.1X
/// controlled-port enforcement are never bypassed.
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
// DEVIATION R9-6: Context holds host/test trait-object pointer (`IsrMmioBus`) and concrete IRAM-resident `IsrRawRxQueue` with an acyclic call graph. Approved by Jose Molina on 2026-12-14.
// DEVIATION R10-8: Retains C ABI ISR signature and lint posture required by hardware interrupt vector registration. Approved by Jose Molina on 2026-12-14.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub unsafe extern "C" fn wifi_mac_hard_isr(ctx: *mut WifiIsrContext) {
    if ctx.is_null() {
        return;
    }
    // JUSTIFICATION: Caller guarantees `ctx` is non-null and valid for ISR duration.
    // SAFETY: Shared `&WifiIsrContext` never materializes `&mut`, and `isr_active`
    // rejects reentrant ISR invocations atomically.
    let ctx_ref = unsafe { &*ctx };
    if ctx_ref.isr_active.swap(true, Ordering::AcqRel) {
        return;
    }
    let _active_guard = IsrActiveGuard(&ctx_ref.isr_active);

    #[cfg(target_os = "none")]
    let status = {
        let map = isr_reg_map();
        let st = isr_mmio_read(map.int_status);
        // Clear every enabled operational bit so unhandled bits in
        // `INT_ENABLE_OPERATIONAL` cannot trigger a persistent Core 0 IRQ storm.
        let handled = isr_int_clear_mask(st);
        if handled != 0 {
            isr_mmio_write(map.int_clear, handled);
            isr_mmio_barrier();
            // Read-back flushes posted int_clear write across the peripheral bridge.
            let _ = isr_mmio_read(map.int_status);
        }
        if (st & regs::INT_TX_TIMEOUT) != 0 {
            WIFI_IRQ_NOTIFY.latch_tx_timeout();
        }
        st
    };

    #[cfg(not(target_os = "none"))]
    let bus = {
        let Some(bus_ptr) = ctx_ref.bus else {
            return;
        };
        // JUSTIFICATION: `ctx_ref.bus` was checked `Some` and points to a `Sync` `IsrMmioBus`.
        // SAFETY: Caller guarantees `bus` outlives the ISR invocation; shared `&dyn IsrMmioBus`
        // never materializes `&mut`.
        unsafe { bus_ptr.as_ref() }
    };

    #[cfg(not(target_os = "none"))]
    let status = {
        let st = bus.isr_read_reg(regs::INT_STATUS_REG);
        let handled = isr_int_clear_mask(st);
        if handled != 0 {
            bus.isr_write_reg(regs::INT_CLEAR_REG, handled);
            bus.isr_mem_barrier();
            // Read-back flushes posted INT_CLEAR_REG write on the MMIO bus.
            let _ = bus.isr_read_reg(regs::INT_STATUS_REG);
        }
        if (st & regs::INT_TX_TIMEOUT) != 0 {
            WIFI_IRQ_NOTIFY.latch_tx_timeout();
        }
        st
    };

    if ctx_ref.raw_rx_ready.load(Ordering::Acquire) {
        if let Some(queue_ref) = ctx_ref.raw_rx_queue {
            if !ctx_ref.rx_ring.is_null() {
                // JUSTIFICATION: `rx_ring` is non-null and exclusively accessed by ISR.
                // SAFETY: Caller guarantees `rx_ring` is valid for the ISR duration.
                let rx_ring = unsafe { &mut *ctx_ref.rx_ring };
                let mut recycled = 0usize;
                let mut held = false;
                let service = WIFI_IRQ_NOTIFY.take_rx_service_request();

                for _ in 0..ISR_MAX_RX_DRAIN {
                    let _is_frame = match rx_ring.pop_received() {
                        RxPop::Empty => {
                            // Hardware can skip an empty slot. Without this step
                            // the full slots behind it stay unread, the ring
                            // fills up, and the receiver stops for good.
                            #[cfg(target_os = "none")]
                            let healed = rx_ring.recycle_skipped_non_eof_head_isr(|| {
                                isr_mmio_read(isr_reg_map().rx_next_dscr)
                            });
                            #[cfg(not(target_os = "none"))]
                            let healed = rx_ring.recycle_skipped_non_eof_head_isr(|| {
                                bus.isr_read_reg(regs::RX_NEXT_DSCR_REG)
                            });
                            match healed {
                                Ok(true) => {
                                    WIFI_IRQ_NOTIFY.record_rx_skipped_head();
                                    recycled += 1;
                                    continue;
                                }
                                Ok(false) => break,
                                Err(_) => {
                                    WIFI_IRQ_NOTIFY.record_rx_recycle_error();
                                    break;
                                }
                            }
                        }
                        RxPop::Malformed => false,
                        RxPop::Frame(ctrl, mpdu) => {
                            // Drop frames with failed FCS/CRC or failed hardware decryption.
                            if ctrl.rx_state == 0 {
                                // JUSTIFICATION: `queue_ref` came from `RawRxQueueRef::from_queue` on a live `&IsrRawRxQueue<N>`.
                                // SAFETY: Caller guarantees the SPSC queue outlives the ISR invocation, and `slots` retains provenance over `0..cap`.
                                let pushed = unsafe {
                                    push_to_raw_rx_parts(
                                        queue_ref.head.as_ref(),
                                        queue_ref.tail.as_ref(),
                                        queue_ref.slots.as_ptr(),
                                        queue_ref.cap,
                                        ctrl,
                                        mpdu,
                                    )
                                };
                                if !pushed {
                                    if queue_ref.cap > 1 && mpdu.len() <= ISR_RAW_MPDU_MAX {
                                        // The queue is full. The hardware already
                                        // acknowledged this MPDU, so a drop is a
                                        // permanent loss. Keep it in the ring until
                                        // the task empties the queue.
                                        held = true;
                                        break;
                                    }
                                    WIFI_IRQ_NOTIFY.record_raw_rx_overflow();
                                }
                            }
                            true
                        }
                    };
                    match rx_ring.recycle_current_scrub(false) {
                        Ok(()) => recycled += 1,
                        Err(_) => {
                            WIFI_IRQ_NOTIFY.record_rx_recycle_error();
                            break;
                        }
                    }
                }

                if held {
                    WIFI_IRQ_NOTIFY.request_rx_service();
                }
                if recycled > 0 || (service && !held) {
                    #[cfg(target_os = "none")]
                    let reloaded = reload_rx_dma_iram(rx_ring);
                    #[cfg(not(target_os = "none"))]
                    let reloaded = reload_rx_dma_iram(bus, rx_ring);
                    match reloaded {
                        Some(true) => {}
                        Some(false) => {
                            WIFI_IRQ_NOTIFY.record_rx_reload_timeout();
                        }
                        None => {
                            WIFI_IRQ_NOTIFY.latch_rx_reload_deferred();
                        }
                    }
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
        let _ = counter.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn raw_wake_by_ref(ptr: *const ()) {
        // JUSTIFICATION: Test waker increments a caller-owned `AtomicUsize`.
        // SAFETY: `ptr` points to a live `AtomicUsize` for the test's lifetime.
        let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
        let _ = counter.fetch_add(1, Ordering::SeqCst);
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

    static FLASH_CACHE_TEST_LOCK: AtomicBool = AtomicBool::new(false);

    struct FlashCacheTestGuard;

    impl FlashCacheTestGuard {
        fn acquire() -> Self {
            while FLASH_CACHE_TEST_LOCK
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
            FLASH_CACHE_DISABLE_DEPTH.store(0, Ordering::Release);
            set_flash_cache_disabled(false);
            Self
        }
    }

    impl Drop for FlashCacheTestGuard {
        fn drop(&mut self) {
            FLASH_CACHE_DISABLE_DEPTH.store(0, Ordering::Release);
            set_flash_cache_disabled(false);
            WIFI_IRQ_NOTIFY.reset();
            FLASH_CACHE_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    #[test]
    fn test_wifi_irq_notify_waker_and_flags() {
        let _guard = FlashCacheTestGuard::acquire();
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
        let _guard = FlashCacheTestGuard::acquire();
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
        let _guard = FlashCacheTestGuard::acquire();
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
        let _guard = FlashCacheTestGuard::acquire();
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
        let _guard = FlashCacheTestGuard::acquire();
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
    fn test_atomic_waker_slot_reset_sets_pending_on_waking_and_survives_contention() {
        let _guard = FlashCacheTestGuard::acquire();
        let slot = AtomicWakerSlot::new();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);

        // Reset when idle clears stored waker and deferred_wake without waking.
        slot.register(&waker);
        slot.deferred_wake.store(true, Ordering::Release);
        slot.reset();
        assert_eq!(slot.state.load(Ordering::Acquire), STATE_WAITING);
        assert!(!slot.deferred_wake.load(Ordering::Acquire));
        slot.wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 0);

        // Reset while STATE_WAKING is held sets STATE_RESET_PENDING.
        slot.state.store(STATE_WAKING, Ordering::Release);
        slot.reset();
        assert_eq!(
            slot.state.load(Ordering::Acquire),
            STATE_WAKING | STATE_RESET_PENDING
        );
        slot.state.store(STATE_WAITING, Ordering::Release);

        // Reset while STATE_REGISTERING | STATE_WAKING is held sets STATE_RESET_PENDING.
        slot.state
            .store(STATE_REGISTERING | STATE_WAKING, Ordering::Release);
        slot.reset();
        assert_eq!(
            slot.state.load(Ordering::Acquire),
            STATE_REGISTERING | STATE_WAKING | STATE_RESET_PENDING
        );

        // Reset when STATE_RESET_PENDING is already set is an idempotent no-op.
        slot.reset();
        assert_eq!(
            slot.state.load(Ordering::Acquire),
            STATE_REGISTERING | STATE_WAKING | STATE_RESET_PENDING
        );
        slot.state.store(STATE_WAITING, Ordering::Release);
    }

    #[test]
    fn test_atomic_waker_slot_defers_wake_when_flash_cache_disabled() {
        let _guard = FlashCacheTestGuard::acquire();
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
    fn test_atomic_waker_slot_register_keeps_waker_when_flash_cache_disabled() {
        let _guard = FlashCacheTestGuard::acquire();
        use core::task::{RawWaker, RawWakerVTable};

        struct HookCtx<'a> {
            slot: &'a AtomicWakerSlot,
            wakes: &'a AtomicUsize,
        }

        unsafe fn hook_clone(data: *const ()) -> RawWaker {
            // SAFETY: `data` points to a live `HookCtx` for the test duration.
            let ctx = unsafe { &*(data as *const HookCtx<'_>) };
            let _ = ctx.slot.state.fetch_or(STATE_WAKING, Ordering::AcqRel);
            set_flash_cache_disabled(true);
            RawWaker::new(data, &HOOK_VTABLE)
        }
        unsafe fn hook_wake(data: *const ()) {
            // SAFETY: `data` points to a live `HookCtx` for the test duration.
            let ctx = unsafe { &*(data as *const HookCtx<'_>) };
            let _ = ctx.wakes.fetch_add(1, Ordering::SeqCst);
        }
        unsafe fn hook_wake_by_ref(data: *const ()) {
            // SAFETY: `data` points to a live `HookCtx` for the test duration.
            unsafe { hook_wake(data) };
        }
        unsafe fn hook_drop(_: *const ()) {}

        static HOOK_VTABLE: RawWakerVTable =
            RawWakerVTable::new(hook_clone, hook_wake, hook_wake_by_ref, hook_drop);

        let slot = AtomicWakerSlot::new();
        let wakes = AtomicUsize::new(0);
        let ctx = HookCtx {
            slot: &slot,
            wakes: &wakes,
        };
        // SAFETY: `ctx` outlives `waker` and `slot`, and `HOOK_VTABLE` functions match `HookCtx`.
        let waker =
            unsafe { Waker::from_raw(RawWaker::new((&raw const ctx).cast::<()>(), &HOOK_VTABLE)) };

        slot.register(&waker);
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        assert!(slot.deferred_wake.load(Ordering::Acquire));
        assert_eq!(slot.state.load(Ordering::Acquire), STATE_WAITING);

        set_flash_cache_disabled(false);
        slot.drain_deferred_wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_atomic_waker_slot_register_restores_waker_on_flash_cache_toctou() {
        let _guard = FlashCacheTestGuard::acquire();
        use core::task::{RawWaker, RawWakerVTable};

        struct OldCtx;
        unsafe fn old_clone(data: *const ()) -> RawWaker {
            RawWaker::new(data, &OLD_VTABLE)
        }
        unsafe fn old_wake(_: *const ()) {}
        unsafe fn old_wake_by_ref(_: *const ()) {}
        unsafe fn old_drop(_: *const ()) {
            // Simulate flash cache becoming disabled right after `take()` and
            // `swap(STATE_WAITING)` during `drop(replaced)`.
            set_flash_cache_disabled(true);
        }
        static OLD_VTABLE: RawWakerVTable =
            RawWakerVTable::new(old_clone, old_wake, old_wake_by_ref, old_drop);

        struct NewCtx<'a> {
            slot: &'a AtomicWakerSlot,
            wakes: &'a AtomicUsize,
        }
        unsafe fn new_clone(data: *const ()) -> RawWaker {
            // SAFETY: `data` points to a live `NewCtx` for the test duration.
            let ctx = unsafe { &*(data as *const NewCtx<'_>) };
            let _ = ctx.slot.state.fetch_or(STATE_WAKING, Ordering::AcqRel);
            RawWaker::new(data, &NEW_VTABLE)
        }
        unsafe fn new_wake(data: *const ()) {
            // SAFETY: `data` points to a live `NewCtx` for the test duration.
            let ctx = unsafe { &*(data as *const NewCtx<'_>) };
            let _ = ctx.wakes.fetch_add(1, Ordering::SeqCst);
        }
        unsafe fn new_wake_by_ref(data: *const ()) {
            // SAFETY: `data` points to a live `NewCtx` for the test duration.
            unsafe { new_wake(data) };
        }
        unsafe fn new_drop(_: *const ()) {}
        static NEW_VTABLE: RawWakerVTable =
            RawWakerVTable::new(new_clone, new_wake, new_wake_by_ref, new_drop);

        let slot = AtomicWakerSlot::new();
        let old_ctx = OldCtx;
        // SAFETY: `old_ctx` outlives `old_waker` and `OLD_VTABLE` matches `OldCtx`.
        let old_waker = unsafe {
            Waker::from_raw(RawWaker::new(
                (&raw const old_ctx).cast::<()>(),
                &OLD_VTABLE,
            ))
        };
        set_flash_cache_disabled(false);
        slot.register(&old_waker);

        let wakes = AtomicUsize::new(0);
        let new_ctx = NewCtx {
            slot: &slot,
            wakes: &wakes,
        };
        // SAFETY: `new_ctx` outlives `new_waker` and `slot`, and `NEW_VTABLE` matches `NewCtx`.
        let new_waker = unsafe {
            Waker::from_raw(RawWaker::new(
                (&raw const new_ctx).cast::<()>(),
                &NEW_VTABLE,
            ))
        };

        slot.register(&new_waker);
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        assert!(slot.deferred_wake.load(Ordering::Acquire));
        assert_eq!(slot.state.load(Ordering::Acquire), STATE_WAITING);

        set_flash_cache_disabled(false);
        slot.drain_deferred_wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[should_panic(expected = "simulated waker clone panic")]
    fn test_atomic_waker_slot_register_recovers_state_on_clone_panic() {
        let _guard = FlashCacheTestGuard::acquire();
        use core::task::{RawWaker, RawWakerVTable};

        struct StateCheck<'a>(&'a AtomicWakerSlot);
        impl Drop for StateCheck<'_> {
            fn drop(&mut self) {
                assert_eq!(self.0.state.load(Ordering::Acquire), STATE_WAITING);
                let wakes = AtomicUsize::new(0);
                let normal_waker = make_test_waker(&wakes);
                self.0.register(&normal_waker);
                self.0.wake();
                assert_eq!(wakes.load(Ordering::SeqCst), 1);
            }
        }

        unsafe fn panic_clone(_: *const ()) -> RawWaker {
            panic!("simulated waker clone panic");
        }
        unsafe fn noop_wake(_: *const ()) {}
        unsafe fn noop_wake_by_ref(_: *const ()) {}
        unsafe fn noop_drop(_: *const ()) {}

        static PANIC_VTABLE: RawWakerVTable =
            RawWakerVTable::new(panic_clone, noop_wake, noop_wake_by_ref, noop_drop);

        let slot = AtomicWakerSlot::new();
        let _check = StateCheck(&slot);
        // SAFETY: `PANIC_VTABLE` functions are valid for null pointer data.
        let panicking_waker =
            unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &PANIC_VTABLE)) };

        slot.register(&panicking_waker);
    }

    #[test]
    fn test_isr_raw_rx_queue_preserves_ctrl_and_bounds_capacity() {
        let queue = IsrRawRxQueue::<3>::new();
        assert!(queue.is_empty());

        let mut ctrl1 = WifiRxCtrl::zeroed();
        ctrl1.rssi = -42;
        ctrl1.sig_len = 44;
        ctrl1.rx_state = 0;

        let mut ctrl2 = WifiRxCtrl::zeroed();
        ctrl2.rssi = -55;
        ctrl2.sig_len = 36;
        ctrl2.rx_state = 0;

        assert!(queue.push(ctrl1, &[0x08, 0x42, 0xAA, 0xBB]));
        assert!(queue.push(ctrl2, &[0x80, 0x00, 0xCC]));
        assert!(
            !queue.push(ctrl1, &[0x00]),
            "capacity-2 SPSC ring must reject third push without overwrite"
        );
        assert_eq!(queue.len(), 2);

        let mut out = [0u8; 64];
        let (got_ctrl1, len1) = queue.pop(&mut out).expect("first frame");
        assert_eq!(got_ctrl1, ctrl1);
        assert_eq!(&out[..len1], &[0x08, 0x42, 0xAA, 0xBB]);

        let (got_ctrl2, len2) = queue.pop(&mut out).expect("second frame");
        assert_eq!(got_ctrl2, ctrl2);
        assert_eq!(&out[..len2], &[0x80, 0x00, 0xCC]);
        assert!(queue.is_empty());
    }

    struct StuckReloadBus {
        regs_status: core::sync::atomic::AtomicU32,
        reload_reads: core::sync::atomic::AtomicU32,
    }

    impl IsrMmioBus for StuckReloadBus {
        fn isr_read_reg(&self, addr: u32) -> u32 {
            if addr == regs::RX_CTRL_REG {
                let _ = self.reload_reads.fetch_add(1, Ordering::Relaxed);
                return regs::RX_CTRL_BIT_RELOAD;
            }
            if addr == regs::INT_STATUS_REG {
                return self.regs_status.load(Ordering::Acquire);
            }
            0
        }

        fn isr_write_reg(&self, addr: u32, val: u32) {
            if addr == regs::INT_CLEAR_REG {
                let _ = self.regs_status.fetch_and(!val, Ordering::Release);
            }
        }

        fn isr_mem_barrier(&self) {}
    }

    #[test]
    fn test_hard_isr_drops_nonzero_rx_state_and_bounds_reload_timeout() {
        let _guard = FlashCacheTestGuard::acquire();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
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

        let raw_queue = IsrRawRxQueue::<ISR_RAW_RX_CAP>::new();
        let bus = StuckReloadBus {
            regs_status: core::sync::atomic::AtomicU32::new(regs::INT_RX_MASK),
            reload_reads: core::sync::atomic::AtomicU32::new(0),
        };
        // SAFETY: All pointers live for the ISR call.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };
        // SAFETY: `ctx` pointers are valid.
        unsafe {
            wifi_mac_hard_isr(&mut ctx);
        }

        assert_eq!(raw_queue.len(), 0, "nonzero rx_state frame must not queue");
        assert_eq!(WIFI_IRQ_NOTIFY.rx_reload_timeouts(), 1);
        assert!(bus.reload_reads.load(Ordering::Relaxed) <= ISR_MAX_RX_RELOAD_POLLS + 2);
        WIFI_IRQ_NOTIFY.reset();
    }

    struct TxLatchBus {
        int_status: core::sync::atomic::AtomicU32,
        tx_done_status: core::sync::atomic::AtomicU32,
        tx_pmd_vo: u32,
        tx_pmd_be: u32,
    }

    impl IsrMmioBus for TxLatchBus {
        fn isr_read_reg(&self, addr: u32) -> u32 {
            if addr == regs::INT_STATUS_REG {
                return self.int_status.load(Ordering::Acquire);
            }
            if addr == regs::TX_DONE_STATUS_REG {
                return self.tx_done_status.load(Ordering::Acquire);
            }
            if addr == regs::tx_pmd_reg(regs::HwTxSlot::AcVo) {
                return self.tx_pmd_vo;
            }
            if addr == regs::tx_pmd_reg(regs::HwTxSlot::AcBe) {
                return self.tx_pmd_be;
            }
            0
        }

        fn isr_write_reg(&self, addr: u32, val: u32) {
            if addr == regs::INT_CLEAR_REG {
                let _ = self.int_status.fetch_and(!val, Ordering::Release);
            } else if addr == regs::TX_DONE_CLEAR_REG {
                let _ = self.tx_done_status.fetch_and(!val, Ordering::Release);
            }
        }

        fn isr_mem_barrier(&self) {}
    }

    #[test]
    fn test_hard_isr_preserves_tx_done_status_and_latches_timeout() {
        let _guard = FlashCacheTestGuard::acquire();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        let expected_done = regs::tx_done_slot_mask(regs::HwTxSlot::AcVo)
            | regs::tx_done_slot_mask(regs::HwTxSlot::AcBe);
        let bus = TxLatchBus {
            int_status: core::sync::atomic::AtomicU32::new(
                regs::INT_TX_DONE | regs::INT_TX_TIMEOUT,
            ),
            tx_done_status: core::sync::atomic::AtomicU32::new(expected_done),
            tx_pmd_vo: 0x0000_0000,
            tx_pmd_be: 0x0000_5000,
        };
        // SAFETY: `ring` and `bus` remain valid for the ISR invocation.
        let mut ctx =
            unsafe { WifiIsrContext::new(&mut ring, None::<&IsrRawRxQueue<0>>, Some(&bus)) };
        // SAFETY: `ctx` is valid.
        unsafe {
            wifi_mac_hard_isr(&mut ctx);
        }

        assert_eq!(bus.tx_done_status.load(Ordering::Acquire), expected_done);
        assert_eq!(
            bus.int_status.load(Ordering::Acquire) & regs::INT_TX_TIMEOUT,
            0
        );
        assert!(WIFI_IRQ_NOTIFY.take_tx_timeout());
        assert!(!WIFI_IRQ_NOTIFY.take_tx_timeout());
        WIFI_IRQ_NOTIFY.reset();
    }

    struct RxReloadOkBus {
        int_status: core::sync::atomic::AtomicU32,
    }

    impl IsrMmioBus for RxReloadOkBus {
        fn isr_read_reg(&self, addr: u32) -> u32 {
            if addr == regs::INT_STATUS_REG {
                return self.int_status.load(Ordering::Acquire);
            }
            0
        }

        fn isr_write_reg(&self, addr: u32, val: u32) {
            if addr == regs::INT_CLEAR_REG {
                let _ = self.int_status.fetch_and(!val, Ordering::Release);
            }
        }

        fn isr_mem_barrier(&self) {}
    }

    #[test]
    fn test_hard_isr_drains_rx_to_concrete_iram_queue_with_flash_cache_disabled() {
        let _guard = FlashCacheTestGuard::acquire();
        WIFI_IRQ_NOTIFY.reset();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);
        WIFI_IRQ_NOTIFY.register_waker(&waker);

        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        let mut mpdu = [0u8; 40];
        mpdu[0] = 0x08;
        mpdu[1] = 0x02;
        mpdu[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        mpdu[30..32].copy_from_slice(&[0x08, 0x00]);
        ring.test_inject_hw_rx_frame(0, 40, &mpdu);

        let raw_queue = IsrRawRxQueue::<ISR_RAW_RX_CAP>::new();
        let bus = RxReloadOkBus {
            int_status: core::sync::atomic::AtomicU32::new(regs::INT_RX_MASK),
        };
        // SAFETY: All pointers live for the ISR call.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };

        set_flash_cache_disabled(true);
        // SAFETY: `ctx` pointers are valid.
        unsafe {
            wifi_mac_hard_isr(&mut ctx);
        }
        assert_eq!(wakes.load(Ordering::SeqCst), 0);

        set_flash_cache_disabled(false);
        WIFI_IRQ_NOTIFY.drain_deferred_wakes();
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        assert_eq!(raw_queue.len(), 1);
        let mut out = [0u8; 64];
        let (ctrl, len) = raw_queue.pop(&mut out).expect("queued frame");
        assert_eq!(ctrl.rx_state, 0);
        assert_eq!(len, 40);
        assert_eq!(&out[..len], &mpdu);
        assert_eq!(WIFI_IRQ_NOTIFY.rx_reload_timeouts(), 0);
        WIFI_IRQ_NOTIFY.reset();
    }

    struct HaltedRestartBus {
        rx_next_dscr: u32,
        rx_last_dscr: u32,
        rx_base_dscr: core::sync::atomic::AtomicU32,
        reload_pulses: core::sync::atomic::AtomicU32,
    }

    impl IsrMmioBus for HaltedRestartBus {
        fn isr_read_reg(&self, addr: u32) -> u32 {
            match addr {
                regs::RX_NEXT_DSCR_REG => self.rx_next_dscr,
                regs::RX_LAST_DSCR_REG => self.rx_last_dscr,
                regs::RX_BASE_DSCR_REG => self.rx_base_dscr.load(Ordering::Acquire),
                _ => 0,
            }
        }

        fn isr_write_reg(&self, addr: u32, val: u32) {
            if addr == regs::RX_CTRL_REG && (val & regs::RX_CTRL_BIT_RELOAD) != 0 {
                let _ = self.reload_pulses.fetch_add(1, Ordering::Relaxed);
            } else if addr == regs::RX_BASE_DSCR_REG {
                self.rx_base_dscr.store(val, Ordering::Release);
            }
        }

        fn isr_mem_barrier(&self) {}
    }

    #[test]
    fn test_reload_rx_dma_iram_pulses_reload_after_rx_base_dscr_restart() {
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        let stride = core::mem::size_of::<crate::dma_ring::WifiRxDmaDesc>() as u32;
        let desc0_addr = ring.base_desc_addr();
        let desc1_addr = desc0_addr + stride;
        let bus = HaltedRestartBus {
            rx_next_dscr: 0x3FF0_0000,
            rx_last_dscr: desc0_addr,
            rx_base_dscr: core::sync::atomic::AtomicU32::new(0),
            reload_pulses: core::sync::atomic::AtomicU32::new(0),
        };

        assert_eq!(reload_rx_dma_iram(&bus, &ring), Some(true));
        assert_eq!(bus.rx_base_dscr.load(Ordering::Acquire), desc1_addr);
        assert_eq!(
            bus.reload_pulses.load(Ordering::Relaxed),
            2,
            "Halted-tail RX_BASE_DSCR_REG restart in ISR must pulse a follow-up RX_CTRL_BIT_RELOAD"
        );
    }

    fn halted_bus(last: u32) -> HaltedRestartBus {
        HaltedRestartBus {
            rx_next_dscr: 0x3FF0_0000,
            rx_last_dscr: last,
            rx_base_dscr: core::sync::atomic::AtomicU32::new(0),
            reload_pulses: core::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Silicon capture of 2026-12-25: head slot empty, the 15 other slots full,
    /// `rx_next_dscr == 0x3FF0_0000`, and no receive interrupt any more.
    #[test]
    fn test_hard_isr_heals_skipped_head_and_restarts_halted_ring() {
        let _guard = FlashCacheTestGuard::acquire();
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        let mpdu = [0x08u8; 40];
        for idx in 1..DEFAULT_RX_SLOTS {
            ring.test_inject_hw_rx_frame(idx, mpdu.len(), &mpdu);
        }
        let stride = core::mem::size_of::<crate::dma_ring::WifiRxDmaDesc>() as u32;
        let slot0 = ring.base_desc_addr();
        let bus = halted_bus(slot0 + (DEFAULT_RX_SLOTS as u32 - 1) * stride);
        let raw_queue = IsrRawRxQueue::<32>::new();
        // JUSTIFICATION: The ISR context keeps raw pointers to test values.
        // SAFETY: All pointers live for the ISR call.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };
        // JUSTIFICATION: The test calls the `unsafe extern "C"` ISR entry.
        // SAFETY: `ctx` pointers are valid.
        unsafe { wifi_mac_hard_isr(&mut ctx) };

        assert_eq!(raw_queue.len(), DEFAULT_RX_SLOTS - 1, "no frame is lost");
        assert_eq!(WIFI_IRQ_NOTIFY.rx_skipped_heads(), 1);
        assert_eq!(
            bus.rx_base_dscr.load(Ordering::Acquire),
            slot0,
            "DMA must restart at the healed slot"
        );
    }

    /// Three full aggregates hold more MPDUs than the ring has slots.
    #[test]
    fn test_hard_isr_queues_every_mpdu_of_received_aggregates() {
        let _guard = FlashCacheTestGuard::acquire();
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        let mut mpdu = [0u8; 98];
        mpdu[0] = 0x88;
        mpdu[1] = 0x42;
        let parts = [(&mpdu[..], 0u8); 8];
        for idx in 0..3 {
            assert_eq!(ring.test_inject_hw_aggregate(idx, &parts), 1);
        }
        let bus = halted_bus(ring.base_desc_addr());
        let raw_queue = IsrRawRxQueue::<32>::new();
        // JUSTIFICATION: The ISR context keeps raw pointers to test values.
        // SAFETY: All pointers live for the ISR call.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };
        // JUSTIFICATION: The test calls the `unsafe extern "C"` ISR entry.
        // SAFETY: `ctx` pointers are valid.
        unsafe { wifi_mac_hard_isr(&mut ctx) };

        assert_eq!(raw_queue.len(), 24);
        assert_eq!(WIFI_IRQ_NOTIFY.rx_skipped_heads(), 0);
        assert_eq!(ring.head_index(), 3);
    }

    /// The hardware acknowledges an MPDU before the ISR sees it, so a drop
    /// here is a permanent loss. A full queue must stop the drain instead.
    #[test]
    fn test_hard_isr_keeps_mpdus_in_the_ring_while_the_queue_is_full() {
        let _guard = FlashCacheTestGuard::acquire();
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        for idx in 0..2u8 {
            let mut mpdus = [[0u8; 60]; 8];
            for (n, mpdu) in mpdus.iter_mut().enumerate() {
                mpdu[0] = 0x88;
                mpdu[1] = 0x42;
                mpdu[22] = idx * 8 + n as u8;
            }
            let parts = mpdus.each_ref().map(|m| (&m[..], 0u8));
            assert_eq!(ring.test_inject_hw_aggregate(usize::from(idx), &parts), 1);
        }
        let bus = halted_bus(ring.base_desc_addr());
        let raw_queue = IsrRawRxQueue::<8>::new();
        // JUSTIFICATION: The ISR context keeps raw pointers to test values.
        // SAFETY: All pointers live for the ISR calls.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };
        let mut next_seq = 0u8;
        for batch in [7usize, 7, 2] {
            // JUSTIFICATION: The test calls the `unsafe extern "C"` ISR entry.
            // SAFETY: `ctx` pointers are valid.
            unsafe { wifi_mac_hard_isr(&mut ctx) };
            assert_eq!(raw_queue.len(), batch);
            assert_eq!(
                WIFI_IRQ_NOTIFY.is_rx_service_requested(),
                batch == 7,
                "the task must start the next pass only when MPDUs remain"
            );
            let mut out = [0u8; ISR_RAW_MPDU_MAX];
            while raw_queue.pop(&mut out).is_some() {
                assert_eq!(out[22], next_seq);
                next_seq += 1;
            }
        }
        assert_eq!(next_seq, 16);
        assert_eq!(WIFI_IRQ_NOTIFY.raw_rx_overflows(), 0);
        assert_eq!(ring.head_index(), 2);
    }

    /// One interrupt can recycle a full ring. The last descriptor of the
    /// hardware is then the new tail, but the DMA still needs a restart.
    #[test]
    fn test_hard_isr_restarts_dma_after_it_drains_a_full_ring() {
        let _guard = FlashCacheTestGuard::acquire();
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        let mpdu = [0x08u8; 40];
        for idx in 0..DEFAULT_RX_SLOTS {
            ring.test_inject_hw_rx_frame(idx, mpdu.len(), &mpdu);
        }
        let stride = core::mem::size_of::<crate::dma_ring::WifiRxDmaDesc>() as u32;
        let slot0 = ring.base_desc_addr();
        let bus = halted_bus(slot0 + (DEFAULT_RX_SLOTS as u32 - 1) * stride);
        let raw_queue = IsrRawRxQueue::<32>::new();
        // JUSTIFICATION: The ISR context keeps raw pointers to test values.
        // SAFETY: All pointers live for the ISR call.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };
        // JUSTIFICATION: The test calls the `unsafe extern "C"` ISR entry.
        // SAFETY: `ctx` pointers are valid.
        unsafe { wifi_mac_hard_isr(&mut ctx) };

        assert_eq!(raw_queue.len(), DEFAULT_RX_SLOTS);
        assert_eq!(bus.rx_base_dscr.load(Ordering::Acquire), slot0);
    }

    /// A halted ring with free slots gives no interrupt, so the task requests
    /// the service and the ISR must restart the DMA without a new frame.
    #[test]
    fn test_hard_isr_restarts_empty_halted_ring_only_on_service_request() {
        let _guard = FlashCacheTestGuard::acquire();
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        let stride = core::mem::size_of::<crate::dma_ring::WifiRxDmaDesc>() as u32;
        let slot0 = ring.base_desc_addr();
        let bus = halted_bus(slot0 + (DEFAULT_RX_SLOTS as u32 - 1) * stride);
        let raw_queue = IsrRawRxQueue::<32>::new();
        // JUSTIFICATION: The ISR context keeps raw pointers to test values.
        // SAFETY: All pointers live for the ISR calls.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };
        // JUSTIFICATION: The test calls the `unsafe extern "C"` ISR entry.
        // SAFETY: `ctx` pointers are valid.
        unsafe { wifi_mac_hard_isr(&mut ctx) };
        assert_eq!(bus.reload_pulses.load(Ordering::Relaxed), 0);

        WIFI_IRQ_NOTIFY.request_rx_service();
        // JUSTIFICATION: The test calls the `unsafe extern "C"` ISR entry.
        // SAFETY: `ctx` pointers are valid.
        unsafe { wifi_mac_hard_isr(&mut ctx) };
        assert_eq!(bus.rx_base_dscr.load(Ordering::Acquire), slot0);
        assert!(!WIFI_IRQ_NOTIFY.is_rx_service_requested());
        assert_eq!(WIFI_IRQ_NOTIFY.rx_services(), 1);
    }

    #[test]
    fn test_isr_raw_rx_queue_8_layout_and_degenerate_capacities() {
        assert_eq!(core::mem::align_of::<RawRxSlot>(), 4);
        assert_eq!(core::mem::size_of::<RawRxSlot>() % 4, 0);
        assert!(core::mem::align_of::<IsrRawRxQueue<8>>() >= 4);
        assert_eq!(
            core::mem::size_of::<IsrRawRxQueue<8>>(),
            2 * core::mem::size_of::<AtomicUsize>() + 8 * core::mem::size_of::<RawRxSlot>()
        );
        assert_eq!(
            core::mem::size_of::<IsrRawRxQueue<8>>(),
            2 * core::mem::size_of::<AtomicUsize>() + 12_992
        );

        assert_eq!(core::mem::offset_of!(RawRxSlot, mpdu) % 4, 0);
        assert_eq!(core::mem::size_of::<RawRxSlot>(), 1624);

        let q0 = IsrRawRxQueue::<0>::new();
        assert_eq!(q0.capacity(), 0);
        assert!(q0.is_empty());
        assert!(!q0.push(WifiRxCtrl::zeroed(), &[1, 2, 3]));
        let mut out = [0u8; 8];
        assert!(q0.pop(&mut out).is_none());
        assert!(q0.pop_with(|_, _| 1u8).is_none());

        let q1 = IsrRawRxQueue::<1>::new();
        assert_eq!(q1.capacity(), 0);
        assert!(q1.is_empty());
        assert!(!q1.push(WifiRxCtrl::zeroed(), &[1, 2, 3]));
        assert!(q1.pop(&mut out).is_none());
        assert!(q1.pop_with(|_, _| 1u8).is_none());
    }

    #[test]
    fn test_isr_raw_rx_queue_pop_with_zero_copy_and_wraparound() {
        let q = IsrRawRxQueue::<4>::new();
        assert!(q.pop_with(|_, _| ()).is_none());
        for round in 0u8..10 {
            let mut ctrl = WifiRxCtrl::zeroed();
            ctrl.rssi = -50 - (round as i8);
            let payload = [round, round.wrapping_add(1), round.wrapping_add(2), 0xA5];
            assert!(q.push(ctrl, &payload));
            assert_eq!(q.len(), 1);
            let seen = q.pop_with(|c, mpdu| {
                assert_eq!(c.rssi, ctrl.rssi);
                assert_eq!(mpdu, &payload);
                mpdu.len()
            });
            assert_eq!(seen, Some(payload.len()));
            assert!(q.is_empty());
        }
    }

    #[test]
    fn test_hard_isr_supports_generic_isr_raw_rx_queue_8() {
        let _guard = FlashCacheTestGuard::acquire();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        let raw_queue = IsrRawRxQueue::<8>::new();
        assert_eq!(raw_queue.capacity(), 7);
        let bus = RxReloadOkBus {
            int_status: core::sync::atomic::AtomicU32::new(regs::INT_RX_MASK),
        };
        // SAFETY: All pointers live for the ISR calls.
        let mut ctx = unsafe { WifiIsrContext::new(&mut ring, Some(&raw_queue), Some(&bus)) };

        // Inject 8 frames; `IsrRawRxQueue<8>` holds 7 and drops the 8th while recycling descriptors.
        for seq in 0u8..8 {
            let mut mpdu = [0u8; 40];
            mpdu[0] = 0x08;
            mpdu[1] = 0x02;
            mpdu[22] = seq;
            mpdu[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
            mpdu[30..32].copy_from_slice(&[0x08, 0x00]);
            let slot_idx = ring.head_index();
            ring.test_inject_hw_rx_frame(slot_idx, 40, &mpdu);
            bus.int_status.store(regs::INT_RX_MASK, Ordering::Release);
            // SAFETY: `ctx` pointers are valid.
            unsafe {
                wifi_mac_hard_isr(&mut ctx);
            }
        }

        assert_eq!(raw_queue.len(), 7);
        let mut out = [0u8; 64];
        for expected_seq in 0u8..7 {
            let (ctrl, len) = raw_queue.pop(&mut out).expect("queued frame");
            assert_eq!(ctrl.rx_state, 0);
            assert_eq!(len, 40);
            assert_eq!(out[22], expected_seq);
        }
        assert!(raw_queue.is_empty());

        // Detach the queue and verify subsequent ISR calls leave it empty.
        // SAFETY: No concurrent ISR is active on host test.
        unsafe {
            ctx.set_raw_rx_queue(None::<&IsrRawRxQueue<0>>);
        }
        let mut mpdu = [0u8; 40];
        mpdu[0] = 0x08;
        let slot_idx = ring.head_index();
        ring.test_inject_hw_rx_frame(slot_idx, 40, &mpdu);
        bus.int_status.store(regs::INT_RX_MASK, Ordering::Release);
        // SAFETY: `ctx` pointers are valid.
        unsafe {
            wifi_mac_hard_isr(&mut ctx);
        }
        assert!(raw_queue.is_empty());
        WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn test_flash_cache_disabled_guard_brackets_and_drains_deferred_wakes() {
        let _lock = FlashCacheTestGuard::acquire();
        let global_wakes = AtomicUsize::new(0);
        let vif_rx_wakes = AtomicUsize::new(0);
        let global_waker = make_test_waker(&global_wakes);
        let vif_rx_waker = make_test_waker(&vif_rx_wakes);

        WIFI_IRQ_NOTIFY.register_waker(&global_waker);
        WIFI_IRQ_NOTIFY.register_vif_rx_waker(VifId::Sta, &vif_rx_waker);
        assert!(!is_flash_cache_disabled());

        {
            let _guard = FlashCacheDisabledGuard::enter();
            assert!(is_flash_cache_disabled());
            WIFI_IRQ_NOTIFY.wake();
            WIFI_IRQ_NOTIFY.wake_vif_rx(VifId::Sta);
            assert_eq!(global_wakes.load(Ordering::SeqCst), 0);
            assert_eq!(vif_rx_wakes.load(Ordering::SeqCst), 0);
        }

        assert!(!is_flash_cache_disabled());
        assert_eq!(global_wakes.load(Ordering::SeqCst), 1);
        assert_eq!(vif_rx_wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_flash_cache_disabled_guard_nesting_only_drains_on_outer_drop() {
        let _lock = FlashCacheTestGuard::acquire();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);
        WIFI_IRQ_NOTIFY.register_waker(&waker);

        let outer = FlashCacheDisabledGuard::enter();
        assert!(is_flash_cache_disabled());
        {
            let _inner = FlashCacheDisabledGuard::enter();
            assert!(is_flash_cache_disabled());
            WIFI_IRQ_NOTIFY.wake();
            assert_eq!(wakes.load(Ordering::SeqCst), 0);
        }

        // Inner drop must keep flash cache marked disabled and defer draining.
        assert!(is_flash_cache_disabled());
        assert_eq!(wakes.load(Ordering::SeqCst), 0);

        drop(outer);
        assert!(!is_flash_cache_disabled());
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_diagnostic_counters_saturate_and_reset_clears_deferred_flag() {
        let _guard = FlashCacheTestGuard::acquire();
        WIFI_IRQ_NOTIFY.reset();

        WIFI_IRQ_NOTIFY
            .raw_rx_overflows
            .store(u32::MAX, Ordering::Relaxed);
        WIFI_IRQ_NOTIFY.record_raw_rx_overflow();
        assert_eq!(WIFI_IRQ_NOTIFY.raw_rx_overflows(), u32::MAX);

        WIFI_IRQ_NOTIFY
            .rx_reload_timeouts
            .store(u32::MAX, Ordering::Relaxed);
        WIFI_IRQ_NOTIFY.record_rx_reload_timeout();
        assert_eq!(WIFI_IRQ_NOTIFY.rx_reload_timeouts(), u32::MAX);

        WIFI_IRQ_NOTIFY.record_rx_recycle_error();
        assert_eq!(WIFI_IRQ_NOTIFY.rx_recycle_errors(), 1);
        WIFI_IRQ_NOTIFY
            .rx_recycle_errors
            .store(u32::MAX, Ordering::Relaxed);
        WIFI_IRQ_NOTIFY.record_rx_recycle_error();
        assert_eq!(WIFI_IRQ_NOTIFY.rx_recycle_errors(), u32::MAX);

        assert!(!WIFI_IRQ_NOTIFY.is_rx_reload_deferred());
        WIFI_IRQ_NOTIFY.latch_rx_reload_deferred();
        assert!(WIFI_IRQ_NOTIFY.is_rx_reload_deferred());
        assert!(WIFI_IRQ_NOTIFY.take_rx_reload_deferred());
        assert!(!WIFI_IRQ_NOTIFY.is_rx_reload_deferred());

        WIFI_IRQ_NOTIFY.latch_rx_reload_deferred();
        WIFI_IRQ_NOTIFY.reset();
        assert!(!WIFI_IRQ_NOTIFY.is_rx_reload_deferred());
        assert_eq!(WIFI_IRQ_NOTIFY.raw_rx_overflows(), 0);
        assert_eq!(WIFI_IRQ_NOTIFY.rx_reload_timeouts(), 0);
        assert_eq!(WIFI_IRQ_NOTIFY.rx_recycle_errors(), 0);
    }

    #[test]
    fn test_hard_isr_clears_int_enable_operational_bits_on_host() {
        let _guard = FlashCacheTestGuard::acquire();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        let operational = regs::INT_HANDLED_MASK | regs::INT_ENABLE_OPERATIONAL;
        let bus = RxReloadOkBus {
            int_status: core::sync::atomic::AtomicU32::new(operational | (1 << 31)),
        };
        assert_eq!(isr_int_clear_mask(u32::MAX), operational);
        // SAFETY: `ring` and `bus` remain valid for the ISR invocation.
        let mut ctx =
            unsafe { WifiIsrContext::new(&mut ring, None::<&IsrRawRxQueue<0>>, Some(&bus)) };
        // SAFETY: `ctx` is valid.
        unsafe {
            wifi_mac_hard_isr(&mut ctx);
        }
        assert_eq!(
            bus.int_status.load(Ordering::Acquire) & operational,
            0,
            "Host ISR must clear every INT_HANDLED_MASK | INT_ENABLE_OPERATIONAL bit"
        );
        WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn test_reload_rx_dma_iram_returns_none_when_mmio_rmw_lock_contended() {
        let _guard = FlashCacheTestGuard::acquire();
        WIFI_IRQ_NOTIFY.reset();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        let bus = HaltedRestartBus {
            rx_next_dscr: 0x3FF0_0000,
            rx_last_dscr: ring.base_desc_addr(),
            rx_base_dscr: core::sync::atomic::AtomicU32::new(0),
            reload_pulses: core::sync::atomic::AtomicU32::new(0),
        };

        let reload_res = crate::phy_bridge::with_mmio_rmw_lock(|| reload_rx_dma_iram(&bus, &ring));
        assert_eq!(reload_res, None);
        assert_eq!(bus.reload_pulses.load(Ordering::Relaxed), 0);
        assert_eq!(bus.rx_base_dscr.load(Ordering::Acquire), 0);
        WIFI_IRQ_NOTIFY.reset();
    }
}
