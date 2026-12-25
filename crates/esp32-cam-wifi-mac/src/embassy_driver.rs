//! Optional `embassy-net-driver` 0.2 adapter for [`StaNetDevice`] and
//! [`ApNetDevice`].

use core::task::Context;

use embassy_net_driver::Capabilities;
use embassy_net_driver::Driver;
use embassy_net_driver::HardwareAddress;
use embassy_net_driver::LinkState;
use embassy_net_driver::RxToken;
use embassy_net_driver::TxToken;

use crate::controller::ApNetDevice;
use crate::controller::StaNetDevice;
use crate::controller::VifTxToken;
use crate::irq::WIFI_IRQ_NOTIFY;
use crate::lmac_mmio::VifId;
use crate::lmac_mmio::WifiMmioBus;
use crate::smoltcp_phy::reclaim_tx_slot_if_drained;
use crate::smoltcp_phy::EthTxOrigin;
use crate::smoltcp_phy::RX_ETH_QUEUE_CAP;
use crate::smoltcp_phy::STA_MAX_TRANSMISSION_UNIT;
use crate::sta_fsm::StaState;

/// `embassy-net-driver` RX token borrowing a single decapsulated Ethernet frame
/// from a VIF's [`RxEthQueue`](crate::smoltcp_phy::RxEthQueue).
pub struct EmbassyRxToken<'a>(pub(crate) &'a mut [u8]);

impl RxToken for EmbassyRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(self.0)
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> TxToken for VifTxToken<'_, C, B> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.tx.consume_tx_token_for_vif(self.vif, len, f)
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> Driver for StaNetDevice<'_, C, B> {
    type RxToken<'r>
        = EmbassyRxToken<'r>
    where
        Self: 'r;
    type TxToken<'r>
        = VifTxToken<'r, C, B>
    where
        Self: 'r;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let ready = self
            .tx
            .try_with_mut(|tx| {
                if !tx.initialized || !tx.sta_active {
                    return false;
                }
                if tx.tx_pending_idle() {
                    reclaim_tx_slot_if_drained(&mut tx.lmac, &mut tx.tx_slot);
                }
                tx.has_eth_tx_place(EthTxOrigin::Reply)
            })
            .unwrap_or(false);
        let has_rx =
            self.rx_spill.as_deref().is_some_and(|s| !s.is_empty()) || self.rx_queue.len() > 0;
        if !ready || !has_rx {
            WIFI_IRQ_NOTIFY.register_vif_rx_waker(VifId::Sta, cx.waker());
            WIFI_IRQ_NOTIFY.register_vif_tx_waker(VifId::Sta, cx.waker());
            let ready_recheck = self
                .tx
                .try_with_mut(|tx| {
                    if !tx.initialized || !tx.sta_active {
                        return false;
                    }
                    if tx.tx_pending_idle() {
                        reclaim_tx_slot_if_drained(&mut tx.lmac, &mut tx.tx_slot);
                    }
                    tx.has_eth_tx_place(EthTxOrigin::Reply)
                })
                .unwrap_or(false);
            let has_rx_recheck =
                self.rx_spill.as_deref().is_some_and(|s| !s.is_empty()) || self.rx_queue.len() > 0;
            if !ready_recheck || !has_rx_recheck {
                return None;
            }
        }
        let frame = if let Some(spill) = self.rx_spill {
            if let Some(len) = spill.pop(self.spill_staging) {
                let bounded = len.min(self.spill_staging.len());
                &mut self.spill_staging[..bounded]
            } else {
                self.rx_queue.pop_slice_mut()?
            }
        } else {
            self.rx_queue.pop_slice_mut()?
        };
        Some((
            EmbassyRxToken(frame),
            VifTxToken {
                tx: self.tx,
                vif: VifId::Sta,
            },
        ))
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        let check_ready = || {
            self.tx
                .try_with_mut(|tx| {
                    if !tx.initialized || !tx.sta_active {
                        return false;
                    }
                    if tx.tx_pending_idle() {
                        reclaim_tx_slot_if_drained(&mut tx.lmac, &mut tx.tx_slot);
                    }
                    tx.has_eth_tx_place(EthTxOrigin::New)
                })
                .unwrap_or(false)
        };
        if !check_ready() {
            WIFI_IRQ_NOTIFY.register_vif_tx_waker(VifId::Sta, cx.waker());
            if !check_ready() {
                return None;
            }
        }
        Some(VifTxToken {
            tx: self.tx,
            vif: VifId::Sta,
        })
    }

    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        WIFI_IRQ_NOTIFY.register_vif_link_waker(VifId::Sta, cx.waker());
        self.tx
            .try_with_ref(|tx| {
                if tx.initialized && tx.sta_active && tx.sta.state() == StaState::Connected {
                    LinkState::Up
                } else {
                    LinkState::Down
                }
            })
            .unwrap_or(LinkState::Down)
    }

    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.max_transmission_unit = STA_MAX_TRANSMISSION_UNIT;
        caps.max_burst_size = Some(RX_ETH_QUEUE_CAP);
        caps
    }

    fn hardware_address(&self) -> HardwareAddress {
        let mac = self
            .tx
            .try_with_ref(|tx| tx.sta.sta_mac())
            .unwrap_or([0; 6]);
        HardwareAddress::Ethernet(mac)
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> Driver for ApNetDevice<'_, C, B> {
    type RxToken<'r>
        = EmbassyRxToken<'r>
    where
        Self: 'r;
    type TxToken<'r>
        = VifTxToken<'r, C, B>
    where
        Self: 'r;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let ready = self
            .tx
            .try_with_mut(|tx| {
                if !tx.initialized || !tx.ap_active {
                    return false;
                }
                if tx.tx_pending_idle() {
                    reclaim_tx_slot_if_drained(&mut tx.lmac, &mut tx.tx_slot);
                }
                tx.has_eth_tx_place(EthTxOrigin::Reply)
            })
            .unwrap_or(false);
        let has_rx =
            self.rx_spill.as_deref().is_some_and(|s| !s.is_empty()) || self.rx_queue.len() > 0;
        if !ready || !has_rx {
            WIFI_IRQ_NOTIFY.register_vif_rx_waker(VifId::Ap, cx.waker());
            WIFI_IRQ_NOTIFY.register_vif_tx_waker(VifId::Ap, cx.waker());
            let ready_recheck = self
                .tx
                .try_with_mut(|tx| {
                    if !tx.initialized || !tx.ap_active {
                        return false;
                    }
                    if tx.tx_pending_idle() {
                        reclaim_tx_slot_if_drained(&mut tx.lmac, &mut tx.tx_slot);
                    }
                    tx.has_eth_tx_place(EthTxOrigin::Reply)
                })
                .unwrap_or(false);
            let has_rx_recheck =
                self.rx_spill.as_deref().is_some_and(|s| !s.is_empty()) || self.rx_queue.len() > 0;
            if !ready_recheck || !has_rx_recheck {
                return None;
            }
        }
        let frame = if let Some(spill) = self.rx_spill {
            if let Some(len) = spill.pop(self.spill_staging) {
                let bounded = len.min(self.spill_staging.len());
                &mut self.spill_staging[..bounded]
            } else {
                self.rx_queue.pop_slice_mut()?
            }
        } else {
            self.rx_queue.pop_slice_mut()?
        };
        Some((
            EmbassyRxToken(frame),
            VifTxToken {
                tx: self.tx,
                vif: VifId::Ap,
            },
        ))
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        let check_ready = || {
            self.tx
                .try_with_mut(|tx| {
                    if !tx.initialized || !tx.ap_active {
                        return false;
                    }
                    if tx.tx_pending_idle() {
                        reclaim_tx_slot_if_drained(&mut tx.lmac, &mut tx.tx_slot);
                    }
                    tx.has_eth_tx_place(EthTxOrigin::New)
                })
                .unwrap_or(false)
        };
        if !check_ready() {
            WIFI_IRQ_NOTIFY.register_vif_tx_waker(VifId::Ap, cx.waker());
            if !check_ready() {
                return None;
            }
        }
        Some(VifTxToken {
            tx: self.tx,
            vif: VifId::Ap,
        })
    }

    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        WIFI_IRQ_NOTIFY.register_vif_link_waker(VifId::Ap, cx.waker());
        self.tx
            .try_with_ref(|tx| {
                if tx.initialized && tx.ap_active {
                    LinkState::Up
                } else {
                    LinkState::Down
                }
            })
            .unwrap_or(LinkState::Down)
    }

    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.max_transmission_unit = STA_MAX_TRANSMISSION_UNIT;
        caps.max_burst_size = Some(RX_ETH_QUEUE_CAP);
        caps
    }

    fn hardware_address(&self) -> HardwareAddress {
        let mac = self
            .tx
            .try_with_ref(|tx| tx.ap_ref().map_or([0; 6], |ap| ap.config().ap_mac))
            .unwrap_or([0; 6]);
        HardwareAddress::Ethernet(mac)
    }
}

#[cfg(test)]
mod tests {
    use core::mem::MaybeUninit;
    use core::sync::atomic::AtomicUsize;
    use core::sync::atomic::Ordering;
    use core::task::Context;
    use core::task::RawWaker;
    use core::task::RawWakerVTable;
    use core::task::Waker;

    use embassy_net_driver::Driver;
    use embassy_net_driver::HardwareAddress;
    use embassy_net_driver::LinkState;
    use embassy_net_driver::RxToken;

    use crate::ap_fsm::ApConfig;
    use crate::controller::WifiController;
    use crate::irq::on_wifi_mac_isr;
    use crate::irq::WIFI_IRQ_NOTIFY;
    use crate::lmac_mmio::MockWifiMmioBus;
    use crate::lmac_mmio::VifId;
    use crate::regs;
    use crate::sta_fsm::StaConnectConfig;

    unsafe fn raw_clone(ptr: *const ()) -> RawWaker {
        RawWaker::new(ptr, &TEST_VTABLE)
    }

    unsafe fn raw_wake(ptr: *const ()) {
        // SAFETY: `ptr` points to a live `AtomicUsize` for the test's lifetime.
        let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn raw_wake_by_ref(ptr: *const ()) {
        // SAFETY: `ptr` points to a live `AtomicUsize` for the test's lifetime.
        let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn raw_drop(_ptr: *const ()) {}

    static TEST_VTABLE: RawWakerVTable =
        RawWakerVTable::new(raw_clone, raw_wake, raw_wake_by_ref, raw_drop);

    struct IrqNotifyResetGuard;
    impl Drop for IrqNotifyResetGuard {
        fn drop(&mut self) {
            WIFI_IRQ_NOTIFY.reset();
        }
    }

    fn make_test_waker(counter: &AtomicUsize) -> Waker {
        let raw = RawWaker::new(core::ptr::from_ref(counter).cast::<()>(), &TEST_VTABLE);
        // SAFETY: `TEST_VTABLE` upholds all `RawWakerVTable` invariants and `IrqNotifyResetGuard`
        // resets `WIFI_IRQ_NOTIFY` before `counter` is dropped even on unwind.
        unsafe { Waker::from_raw(raw) }
    }

    #[test]
    fn test_sta_poll_receive_registers_waker_and_wakes_on_rx() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        WIFI_IRQ_NOTIFY.reset();

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut slot =
            MaybeUninit::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::uninit();
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // SAFETY: `ctrl` is initialized in `slot` for the duration of this test.
        unsafe { ctrl.init(Some(sta_mac)) }.expect("init");

        let rx_wakes = AtomicUsize::new(0);
        let _irq_reset = IrqNotifyResetGuard;
        let rx_waker = make_test_waker(&rx_wakes);
        let mut rx_cx = Context::from_waker(&rx_waker);

        {
            let (mut sta_dev, _ap_dev) = ctrl.split_devices();
            assert_eq!(
                sta_dev.hardware_address(),
                HardwareAddress::Ethernet(sta_mac)
            );
            assert_eq!(sta_dev.capabilities().max_transmission_unit, 1514);
            assert!(sta_dev.receive(&mut rx_cx).is_none());
        }
        assert_eq!(rx_wakes.load(Ordering::SeqCst), 0);

        // Connect STA and verify RX waker wakes on RX ISR and per-VIF RX wake.
        let mut ssid = [0u8; 32];
        ssid[..4].copy_from_slice(b"TEST");
        let cfg = StaConnectConfig {
            ssid,
            ssid_len: 4,
            target_bssid: Some(bssid),
            min_rssi: -100,
            ..StaConnectConfig::new()
        };
        ctrl.connect(cfg, 100).expect("connect");

        on_wifi_mac_isr(regs::INT_RX_MASK);
        assert_eq!(rx_wakes.load(Ordering::SeqCst), 1);

        // Re-register and verify per-VIF RX wakeup.
        {
            let (mut sta_dev, _ap_dev) = ctrl.split_devices();
            assert!(sta_dev.receive(&mut rx_cx).is_none());
        }
        WIFI_IRQ_NOTIFY.wake_vif_rx(VifId::Sta);
        assert_eq!(rx_wakes.load(Ordering::SeqCst), 2);

        WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn test_sta_poll_transmit_registers_waker_and_wakes_on_tx_done() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        WIFI_IRQ_NOTIFY.reset();

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut slot =
            MaybeUninit::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::uninit();
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // SAFETY: `ctrl` is initialized in `slot` for the duration of this test.
        unsafe { ctrl.init(Some(sta_mac)) }.expect("init");

        let tx_wakes = AtomicUsize::new(0);
        let _irq_reset = IrqNotifyResetGuard;
        let tx_waker = make_test_waker(&tx_wakes);
        let mut tx_cx = Context::from_waker(&tx_waker);

        // Uninitialized TX/ready check: before init, transmit returns None and registers waker.
        // After init, transmit is ready immediately.
        {
            let (mut sta_dev, _ap_dev) = ctrl.split_devices();
            assert!(sta_dev.transmit(&mut tx_cx).is_some());
        }
        assert_eq!(tx_wakes.load(Ordering::SeqCst), 0);

        // Register TX waker explicitly when simulating full queue, then fire TX_DONE ISR.
        WIFI_IRQ_NOTIFY.register_vif_tx_waker(VifId::Sta, &tx_waker);
        on_wifi_mac_isr(regs::INT_TX_DONE);
        assert_eq!(tx_wakes.load(Ordering::SeqCst), 1);

        WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn test_sta_link_state_registers_waker_and_wakes_on_connect_disconnect() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        WIFI_IRQ_NOTIFY.reset();

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut slot =
            MaybeUninit::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::uninit();
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // SAFETY: `ctrl` is initialized in `slot` for the duration of this test.
        unsafe { ctrl.init(Some(sta_mac)) }.expect("init");

        let link_wakes = AtomicUsize::new(0);
        let _irq_reset = IrqNotifyResetGuard;
        let link_waker = make_test_waker(&link_wakes);
        let mut link_cx = Context::from_waker(&link_waker);

        {
            let (mut sta_dev, mut ap_dev) = ctrl.split_devices();
            assert!(sta_dev.link_state(&mut link_cx) == LinkState::Down);
            assert!(ap_dev.link_state(&mut link_cx) == LinkState::Down);
        }
        assert_eq!(link_wakes.load(Ordering::SeqCst), 0);

        // Entering SoftAP mode wakes the AP link waker and brings AP LinkState::Up.
        let ap_cfg = ApConfig::for_setup_mac(ap_mac, 6);
        ctrl.enter_ap_mode(ap_cfg).expect("enter_ap_mode");
        assert_eq!(link_wakes.load(Ordering::SeqCst), 1);

        {
            let (_sta_dev, mut ap_dev) = ctrl.split_devices();
            assert!(ap_dev.link_state(&mut link_cx) == LinkState::Up);
            assert_eq!(ap_dev.hardware_address(), HardwareAddress::Ethernet(ap_mac));
            assert_eq!(ap_dev.capabilities().max_transmission_unit, 1514);
        }

        // Exiting SoftAP mode wakes the AP link waker and brings AP LinkState::Down.
        ctrl.exit_ap_mode();
        assert_eq!(link_wakes.load(Ordering::SeqCst), 2);
        {
            let (_sta_dev, mut ap_dev) = ctrl.split_devices();
            assert!(ap_dev.link_state(&mut link_cx) == LinkState::Down);
        }

        WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn test_embassy_rx_token_mutates_frame_in_place() {
        let mut buf = [1u8, 2, 3, 4];
        let tok = super::EmbassyRxToken(&mut buf);
        let len = tok.consume(|slice| {
            slice[0] = 9;
            slice.len()
        });
        assert_eq!(len, 4);
        assert_eq!(buf[0], 9);
    }

    #[test]
    fn test_embassy_reentrant_consume_and_spill_receive() {
        use embassy_net_driver::TxToken as _;

        struct SingleSpill {
            frame: core::cell::UnsafeCell<[u8; 64]>,
            len: core::sync::atomic::AtomicUsize,
        }

        // SAFETY: SingleSpill is a single-slot SPSC queue synchronized via `len` Acquire/Release.
        unsafe impl Sync for SingleSpill {}

        impl crate::smoltcp_phy::ExternalRxSpillQueue for SingleSpill {
            fn push(&self, frame: &[u8]) -> bool {
                if self.len.load(core::sync::atomic::Ordering::Acquire) != 0 || frame.len() > 64 {
                    return false;
                }
                // SAFETY: SPSC producer owns `frame` while `len == 0`.
                unsafe {
                    (*self.frame.get())[..frame.len()].copy_from_slice(frame);
                }
                self.len
                    .store(frame.len(), core::sync::atomic::Ordering::Release);
                true
            }

            fn pop(&self, out: &mut [u8]) -> Option<usize> {
                let len = self.len.load(core::sync::atomic::Ordering::Acquire);
                if len == 0 {
                    return None;
                }
                let n = len.min(out.len());
                // SAFETY: SPSC consumer owns `frame` while `len != 0`.
                unsafe {
                    out[..n].copy_from_slice(&(*self.frame.get())[..n]);
                }
                self.len.store(0, core::sync::atomic::Ordering::Release);
                Some(n)
            }

            fn len(&self) -> usize {
                usize::from(self.len.load(core::sync::atomic::Ordering::Acquire) != 0)
            }
        }

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        WIFI_IRQ_NOTIFY.reset();

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut slot =
            MaybeUninit::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::uninit();
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // SAFETY: `ctrl` stays pinned in `slot` for the test duration.
        unsafe { ctrl.init(Some(sta_mac)) }.expect("init");
        ctrl.enter_ap_sta_mode(ApConfig::for_setup_mac(ap_mac, 6), 10)
            .expect("enter_ap_sta_mode");

        let wakes = AtomicUsize::new(0);
        let _irq_reset = IrqNotifyResetGuard;
        let waker = make_test_waker(&wakes);
        let mut cx = Context::from_waker(&waker);

        let spill = SingleSpill {
            frame: core::cell::UnsafeCell::new([0u8; 64]),
            len: core::sync::atomic::AtomicUsize::new(0),
        };
        assert!(crate::smoltcp_phy::ExternalRxSpillQueue::push(
            &spill,
            &[0xAA, 0xBB, 0xCC, 0xDD]
        ));

        let (mut sta_dev, mut ap_dev) = ctrl.split_devices();
        sta_dev.attach_rx_spill(Some(&spill));

        // Re-entering sibling split device methods inside `VifTxToken::consume`
        // must never alias `&mut DriverTxState` or panic.
        let tok = sta_dev.transmit(&mut cx).expect("sta tx token");
        let inner_mac = tok.consume(14, |buf| {
            buf.fill(0x55);
            assert!(ap_dev.link_state(&mut cx) == LinkState::Up);
            let ap_tok = ap_dev.transmit(&mut cx).expect("ap tx token");
            ap_tok.consume(14, |inner_buf| {
                inner_buf.fill(0x66);
            });
            ap_dev.hardware_address()
        });
        assert_eq!(inner_mac, HardwareAddress::Ethernet(ap_mac));

        // Embassy `Driver::receive` must drain attached `ExternalRxSpillQueue`.
        let (rx_tok, _tx_tok) = sta_dev.receive(&mut cx).expect("spilled frame");
        let received = rx_tok.consume(|frame| {
            assert_eq!(frame, &[0xAA, 0xBB, 0xCC, 0xDD]);
            frame.len()
        });
        assert_eq!(received, 4);
    }
}
