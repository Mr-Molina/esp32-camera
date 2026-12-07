//! smoltcp physical device adapter and high-level 802.11 STA Wi-Fi driver.
//!
//! Provides [`Esp32StaWifiDriver`] bridging hardware LMAC DMA rings and
//! IEEE 802.11 STA state management to [`smoltcp::phy::Device`].

use core::fmt::Display;
use core::fmt::Formatter;
use core::fmt::Result as FmtResult;
use core::marker::PhantomPinned;
use core::mem::MaybeUninit;
use core::pin::Pin;

use crate::ap_fsm::ApConfig;
use crate::ap_fsm::ApError;
use crate::ap_fsm::ApMacCore;
use crate::ap_fsm::ApStats;
use crate::ap_fsm::ApTxSink;
use crate::dma_ring::DmaRingError;
use crate::dma_ring::RxPop;
use crate::dma_ring::WifiRxCtrl;
use crate::dma_ring::WifiRxRing;
use crate::dma_ring::WifiTxSlot;
use crate::lmac_mmio::LmacError;
use crate::lmac_mmio::LmacHal;
use crate::lmac_mmio::TxCrypto;
use crate::lmac_mmio::TxPollStatus;
use crate::lmac_mmio::TxSubmitCfg;
use crate::lmac_mmio::WifiMmioBus;
use crate::phy_bridge::PhyBridgeError;
use crate::rate_ctrl::estimate_tx_duration_us;
use crate::rate_ctrl::next_sta_data_fallback_rate;
use crate::rate_ctrl::STA_DATA_FALLBACK_RATES;
use crate::regs::WifiPhyRate;
use crate::sta_fsm::ScanCandidate;
use crate::sta_fsm::StaConnectConfig;
use crate::sta_fsm::StaError;
use crate::sta_fsm::StaMacCore;
use crate::sta_fsm::StaState;
use crate::sta_fsm::StaTxSink;

/// Error type emitted by the Wi-Fi PHY device driver.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError {
    /// DMA ring descriptor allocation or sequencing failure.
    Ring(DmaRingError),
    /// Low-level MAC register access or command failure.
    Lmac(LmacError),
    /// Baseband or RF PHY calibration/channel failure.
    Phy(PhyBridgeError),
    /// 802.11 STA state machine or protocol failure.
    Sta(StaError),
    /// 802.11 Open SoftAP state machine or protocol failure.
    Ap(ApError),
    /// The driver has not been initialized via [`Esp32StaWifiDriver::init`].
    NotInitialized,
}

impl Display for DriverError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Ring(e) => write!(f, "DMA ring error: {e}"),
            Self::Lmac(e) => write!(f, "LMAC MMIO error: {e}"),
            Self::Phy(e) => write!(f, "PHY bridge error: {e}"),
            Self::Sta(e) => write!(f, "STA FSM error: {e}"),
            Self::Ap(e) => write!(f, "AP FSM error: {e}"),
            Self::NotInitialized => write!(f, "Wi-Fi driver not initialized"),
        }
    }
}

impl From<DmaRingError> for DriverError {
    fn from(err: DmaRingError) -> Self {
        Self::Ring(err)
    }
}

impl From<LmacError> for DriverError {
    fn from(err: LmacError) -> Self {
        Self::Lmac(err)
    }
}

impl From<PhyBridgeError> for DriverError {
    fn from(err: PhyBridgeError) -> Self {
        Self::Phy(err)
    }
}

impl From<StaError> for DriverError {
    fn from(err: StaError) -> Self {
        Self::Sta(err)
    }
}

impl From<ApError> for DriverError {
    fn from(err: ApError) -> Self {
        Self::Ap(err)
    }
}

/// smoltcp RX token holding a borrowed slice of a queued Ethernet frame.
pub struct StaRxToken<'a>(&'a [u8]);

impl smoltcp::phy::RxToken for StaRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

/// Maximum number of unique nearby networks returned by
/// [`Esp32StaWifiDriver::scan_nearby_networks`].
pub const MAX_DISCOVERED_NETWORKS: usize = 16;

/// Summary of a nearby 802.11 network discovered during an active scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveredNetwork {
    /// Raw SSID bytes (valid up to `ssid_len`).
    pub ssid: [u8; 32],
    /// Length of the SSID in bytes (`0..=32`).
    pub ssid_len: u8,
    /// Advertised or observed 20 MHz channel (`1..=14`).
    pub channel: u8,
    /// Peak observed RSSI in dBm.
    pub rssi: i8,
    /// `true` if the network advertises WEP/WPA/RSN privacy.
    pub encrypted: bool,
}

impl DiscoveredNetwork {
    /// Returns an empty placeholder network entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ssid: [0u8; 32],
            ssid_len: 0,
            channel: 0,
            rssi: -127,
            encrypted: false,
        }
    }

    /// Returns the SSID as a UTF-8 string slice, if valid UTF-8.
    #[must_use]
    pub fn ssid_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.ssid[..usize::from(self.ssid_len).min(32)]).ok()
    }
}

/// Maximum hardware RX MPDUs processed per [`Esp32StaWifiDriver::poll`] call
/// to prevent remote frame-flood WDT starvation, aligned with the 8-slot RX
/// DMA ring, Ethernet RX queue capacity, and `smoltcp` burst size.
pub const MAX_RX_PER_POLL: usize = 8;

/// Capacity of the driver's decapsulated Ethernet RX ring queue, aligned with
/// [`MAX_RX_PER_POLL`] and [`smoltcp::phy::DeviceCapabilities::max_burst_size`].
const RX_ETH_QUEUE_CAP: usize = MAX_RX_PER_POLL;

/// Batch interval (in recycled RX descriptors) between `reload_rx_dma()` pulses.
const RX_DMA_RELOAD_BATCH: usize = 4;

/// Ethernet-II maximum transmission unit advertised via `smoltcp`
/// [`smoltcp::phy::Device::capabilities`].
const STA_MAX_TRANSMISSION_UNIT: usize = 1514;

/// Maximum outbound Ethernet-II frame length accepted from `smoltcp` staging.
/// Leaves 64 bytes of headroom inside [`WifiTxSlot<1600>`] for 802.11 QoS,
/// CCMP IV/MIC, and 4-byte hardware FCS overhead (`<= 40` bytes).
const TX_ETH_STAGING_MAX: usize = 1536;

const _: () = assert!(STA_MAX_TRANSMISSION_UNIT <= TX_ETH_STAGING_MAX);

/// Cold stack scratch buffer ceiling for [`drop_tx_token_with_scratch`] when a
/// `TxToken` must be consumed and dropped without arming TX DMA (`len <= 2048`).
const TX_TOKEN_FALLBACK_SCRATCH_BYTES: usize = 2048;

const _: () = assert!(TX_ETH_STAGING_MAX <= TX_TOKEN_FALLBACK_SCRATCH_BYTES);

/// Cold stack-allocated drop buffer for `TxToken::consume` fallback paths
/// (contended TX slot/pending frame or oversize `len` up to
/// [`TX_TOKEN_FALLBACK_SCRATCH_BYTES`] = 2048 B).
///
/// Isolating the `[u8; 2048]` temporary in a `#[inline(never)]` helper avoids
/// any permanent `.bss`/`.data` DRAM reservation and keeps the hot path stack
/// frame small. Requests exceeding the 2048 B ceiling receive `&mut []`.
#[inline(never)]
fn drop_tx_token_with_scratch<R, F: FnOnce(&mut [u8]) -> R>(len: usize, f: F) -> R {
    if len <= TX_TOKEN_FALLBACK_SCRATCH_BYTES {
        let mut scratch = [0u8; TX_TOKEN_FALLBACK_SCRATCH_BYTES];
        f(&mut scratch[..len])
    } else {
        f(&mut [])
    }
}

/// Timeout per asynchronous STA data TX rate attempt (`Rate11mL`, `Rate11mS`,
/// `Rate6m`) before aborting and stepping down the rate inside `poll()`.
const ASYNC_TX_ATTEMPT_TIMEOUT_MS: u64 = 50;

/// Hardware `rx_state` (`-0x0b` in `wdev.o`: `wDev_ProcessRxSucData`) emitted
/// when an encrypted MPDU passes through for software crypto decryption.
const RX_STATE_SW_CRYPTO_PASSTHROUGH: u8 = 0xF5;

enum SlotTxError {
    Ring(DmaRingError),
    Lmac(LmacError),
}

fn map_slot_tx_err_to_sta(err: SlotTxError) -> StaError {
    match err {
        SlotTxError::Ring(DmaRingError::TxBusy) | SlotTxError::Lmac(LmacError::TxDrainFailed) => {
            StaError::Hardware(LmacError::TxDrainFailed)
        }
        SlotTxError::Ring(_) => StaError::BufferTooSmall,
        SlotTxError::Lmac(e) => StaError::Hardware(e),
    }
}

fn map_slot_tx_err_to_ap(err: SlotTxError) -> ApError {
    match err {
        SlotTxError::Ring(DmaRingError::TxBusy) | SlotTxError::Lmac(LmacError::TxDrainFailed) => {
            ApError::Hardware(LmacError::TxDrainFailed)
        }
        SlotTxError::Ring(_) => ApError::BufferTooSmall,
        SlotTxError::Lmac(e) => ApError::Hardware(e),
    }
}

fn reclaim_tx_slot_if_drained<B: WifiMmioBus>(
    lmac: &mut LmacHal<B>,
    tx_slot: &mut WifiTxSlot<1600>,
) {
    if tx_slot.is_in_flight() && lmac.try_reclaim_tx_drain() {
        // JUSTIFICATION: Prior `TxDrainFailed` left `tx_slot` in flight;
        // `try_reclaim_tx_drain()` confirmed `TX_ACTIVE == 0` or MAC clocks are
        // gated so hardware TX DMA cannot read `tx_slot`.
        // SAFETY: Hardware TX DMA is quiescent and `tx_slot` is uniquely borrowed.
        unsafe {
            tx_slot.mark_completed();
        }
    }
}

/// # Safety
///
/// Caller guarantees `tx_slot` remains pinned at a fixed address while TX DMA
/// is in flight.
// JUSTIFICATION: Shared pinned TX slot submission and `TxDrainFailed` guard.
unsafe fn send_mpdu_on_slot_with_crypto<B: WifiMmioBus>(
    lmac: &mut LmacHal<B>,
    tx_slot: &mut WifiTxSlot<1600>,
    mpdu: &[u8],
    rate: WifiPhyRate,
    wait_ack: bool,
    tx_crypto: TxCrypto,
) -> Result<(), SlotTxError> {
    reclaim_tx_slot_if_drained(lmac, tx_slot);
    // JUSTIFICATION: Caller guarantees `tx_slot` stays pinned until TX DMA
    // completes or drains.
    // SAFETY: Forwarded from `send_mpdu_on_slot_with_crypto`'s pinned-slot contract.
    let desc_addr = unsafe { tx_slot.tx_prepare(mpdu) }.map_err(SlotTxError::Ring)?;
    let dur = estimate_tx_duration_us(mpdu.len(), rate);
    let res = lmac.submit_and_poll_tx_with_crypto(
        desc_addr,
        mpdu,
        TxSubmitCfg {
            rate,
            dur_us: dur,
            wait_ack,
            tx_crypto,
        },
        50_000,
    );
    // M-074: Only reclaim TX slot ownership when TX succeeded, was never
    // triggered, or was aborted and verified drained (`TX_ACTIVE == 0`).
    // Leave `in_flight = true` on `TxDrainFailed` so subsequent `tx_prepare`
    // fails safely with `TxBusy` instead of overwriting a live DMA buffer.
    if !matches!(res, Err(LmacError::TxDrainFailed)) {
        // JUSTIFICATION: LMAC confirmed TX finished or drained cleanly.
        // SAFETY: Hardware TX DMA is quiescent (`TX_ACTIVE == 0`).
        unsafe {
            tx_slot.mark_completed();
        }
    }
    res.map_err(SlotTxError::Lmac)
}

/// # Safety
///
/// Caller guarantees `tx_slot` remains pinned at a fixed address while TX DMA
/// is in flight.
// JUSTIFICATION: Shared pinned TX slot submission and `TxDrainFailed` guard.
unsafe fn send_mpdu_on_slot<B: WifiMmioBus>(
    lmac: &mut LmacHal<B>,
    tx_slot: &mut WifiTxSlot<1600>,
    mpdu: &[u8],
    rate: WifiPhyRate,
    wait_ack: bool,
) -> Result<(), SlotTxError> {
    let tx_crypto = crate::lmac_mmio::default_tx_crypto(mpdu);
    // JUSTIFICATION: Forward pinned-slot invariant to `send_mpdu_on_slot_with_crypto`.
    // SAFETY: Caller upholds the pinned `tx_slot` invariant.
    unsafe { send_mpdu_on_slot_with_crypto(lmac, tx_slot, mpdu, rate, wait_ack, tx_crypto) }
}

/// # Safety
///
/// Caller guarantees `tx_slot` remains pinned at a fixed address while TX DMA
/// is in flight and that bytes `0..mpdu_len` are already staged in `tx_slot`.
// JUSTIFICATION: Shared pinned TX slot in-place submission without copying
// data payloads a second time.
unsafe fn send_in_place_on_slot<B: WifiMmioBus>(
    lmac: &mut LmacHal<B>,
    tx_slot: &mut WifiTxSlot<1600>,
    mpdu_len: usize,
    rate: WifiPhyRate,
    wait_ack: bool,
) -> Result<(), SlotTxError> {
    reclaim_tx_slot_if_drained(lmac, tx_slot);
    // JUSTIFICATION: Caller guarantees `tx_slot` stays pinned until TX DMA
    // completes or drains.
    // SAFETY: Forwarded from `send_in_place_on_slot`'s pinned-slot contract.
    let desc_addr = unsafe { tx_slot.tx_prepare_in_place(mpdu_len) }.map_err(SlotTxError::Ring)?;
    let res = {
        let mpdu = &tx_slot.buffer_slice()[..mpdu_len];
        let dur = estimate_tx_duration_us(mpdu.len(), rate);
        lmac.submit_and_poll_tx(desc_addr, mpdu, rate, dur, wait_ack, 50_000)
    };
    if !matches!(res, Err(LmacError::TxDrainFailed)) {
        // JUSTIFICATION: LMAC confirmed TX finished or drained cleanly.
        // SAFETY: Hardware TX DMA is quiescent (`TX_ACTIVE == 0`).
        unsafe {
            tx_slot.mark_completed();
        }
    }
    res.map_err(SlotTxError::Lmac)
}

#[inline]
fn is_valid_rx_mpdu(ctrl: &WifiRxCtrl, mpdu: &[u8], payload_no_fcs_len: usize) -> bool {
    let sig_len = usize::from(ctrl.sig_len);
    let mpdu_len = mpdu.len();
    let rx_state_ok = ctrl.rx_state == 0
        || (ctrl.rx_state == RX_STATE_SW_CRYPTO_PASSTHROUGH
            && mpdu_len >= 2
            && (mpdu[1] & 0x40) != 0);
    rx_state_ok
        && sig_len > 4
        && payload_no_fcs_len > 0
        && payload_no_fcs_len <= mpdu_len
        && mpdu_len <= sig_len + 3
}

/// smoltcp TX token providing a staging buffer for an outgoing Ethernet frame.
pub struct StaTxToken<'a, B: WifiMmioBus> {
    tx: &'a mut DriverTxState<B>,
}

impl<'a, B: WifiMmioBus> smoltcp::phy::TxToken for StaTxToken<'a, B> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.tx.consume_tx_token(len, f)
    }
}

/// Bridge adapter fulfilling [`StaTxSink`] via the driver's LMAC and TX slot.
struct DriverTxSink<'a, B: WifiMmioBus> {
    lmac: &'a mut LmacHal<B>,
    tx_slot: &'a mut WifiTxSlot<1600>,
    tx_pending_active: bool,
}

impl<'a, B: WifiMmioBus> StaTxSink for DriverTxSink<'a, B> {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        now_ms: u64,
    ) -> Result<(), StaError> {
        let tx_crypto = crate::lmac_mmio::default_tx_crypto(mpdu);
        self.send_mpdu_with_crypto(mpdu, rate, wait_ack, tx_crypto, now_ms)
    }

    fn send_mpdu_with_crypto(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        tx_crypto: TxCrypto,
        _now_ms: u64,
    ) -> Result<(), StaError> {
        if self.tx_pending_active {
            return Err(StaError::Hardware(LmacError::TxBusy));
        }
        // JUSTIFICATION: `DriverTxSink` is only created on an initialized
        // `Esp32StaWifiDriver`, whose `init` / `init_pinned` contract guarantees
        // `self.tx_slot` remains pinned in place until `shutdown()`.
        // SAFETY: `self.tx_slot` is never moved while TX DMA is in flight.
        unsafe {
            send_mpdu_on_slot_with_crypto(self.lmac, self.tx_slot, mpdu, rate, wait_ack, tx_crypto)
        }
        .map_err(map_slot_tx_err_to_sta)
    }

    fn on_channel_switch(&mut self, channel: u8) -> Result<(), StaError> {
        crate::phy_bridge::phy_switch_channel_20mhz(channel).map_err(StaError::Phy)
    }

    fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
        self.lmac.set_scan_rx_policy();
        Ok(())
    }

    fn on_associated_bssid(&mut self, bssid: [u8; 6]) -> Result<(), StaError> {
        self.lmac.set_associated_bssid(bssid);
        Ok(())
    }

    fn hw_random_u32(&mut self) -> Result<u32, StaError> {
        self.lmac.try_hw_random_u32().map_err(StaError::Hardware)
    }

    fn on_install_ccmp_key(
        &mut self,
        slot: u8,
        key_idx: u8,
        bssid: [u8; 6],
        key: &[u8; 16],
    ) -> Result<(), StaError> {
        self.lmac.install_sta_ccmp_key(slot, key_idx, bssid, key);
        Ok(())
    }

    fn on_clear_crypto_keys(&mut self) -> Result<(), StaError> {
        self.lmac.clear_sta_ccmp_keys();
        Ok(())
    }
}

/// Bridge adapter fulfilling [`ApTxSink`] via the driver's LMAC and TX slot.
struct ApDriverTxSink<'a, B: WifiMmioBus> {
    lmac: &'a mut LmacHal<B>,
    tx_slot: &'a mut WifiTxSlot<1600>,
}

impl<'a, B: WifiMmioBus> ApTxSink for ApDriverTxSink<'a, B> {
    fn send_mpdu(&mut self, mpdu: &[u8], rate: WifiPhyRate, wait_ack: bool) -> Result<(), ApError> {
        // JUSTIFICATION: `ApDriverTxSink` is only created on an initialized
        // `Esp32StaWifiDriver`, whose `init` / `init_pinned` contract guarantees
        // `self.tx_slot` remains pinned in place until `shutdown()`.
        // SAFETY: `self.tx_slot` is never moved while TX DMA is in flight.
        unsafe { send_mpdu_on_slot(self.lmac, self.tx_slot, mpdu, rate, wait_ack) }
            .map_err(map_slot_tx_err_to_ap)
    }
}

/// Fixed-capacity decapsulated Ethernet RX ring queue isolated from TX/LMAC
/// state so [`smoltcp::phy::Device::receive`] can return borrowed
/// [`StaRxToken`] slices alongside [`StaTxToken`].
struct RxEthQueue {
    frames: [[u8; 1536]; RX_ETH_QUEUE_CAP],
    lens: [u16; RX_ETH_QUEUE_CAP],
    head: usize,
    tail: usize,
    count: usize,
}

impl RxEthQueue {
    fn init_in_place(slot: &mut MaybeUninit<Self>) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        let _ = |s: &Self| {
            let Self {
                frames: _,
                lens: _,
                head: _,
                tail: _,
                count: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `RxEthQueue` (~12 KiB) directly inside a
        // caller-provided `MaybeUninit` slot avoids large stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).frames).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).lens).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).head).write(0);
            core::ptr::addr_of_mut!((*ptr).tail).write(0);
            core::ptr::addr_of_mut!((*ptr).count).write(0);
            slot.assume_init_mut()
        }
    }

    const fn new() -> Self {
        Self {
            frames: [[0u8; 1536]; RX_ETH_QUEUE_CAP],
            lens: [0u16; RX_ETH_QUEUE_CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    #[inline]
    const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    const fn is_full(&self) -> bool {
        self.count >= RX_ETH_QUEUE_CAP
    }

    #[inline]
    fn tail_buf_mut(&mut self) -> &mut [u8] {
        &mut self.frames[self.tail]
    }

    #[inline]
    fn commit_tail(&mut self, len: usize) {
        self.lens[self.tail] = len as u16;
        self.tail = (self.tail + 1) % RX_ETH_QUEUE_CAP;
        self.count += 1;
    }

    #[inline]
    fn pop_slice(&mut self) -> Option<&[u8]> {
        if self.count == 0 {
            return None;
        }
        let idx = self.head;
        let len = usize::from(self.lens[idx]).min(self.frames[idx].len());
        self.head = (self.head + 1) % RX_ETH_QUEUE_CAP;
        self.count -= 1;
        Some(&self.frames[idx][..len])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingStaTx {
    mpdu_len: usize,
    rate: WifiPhyRate,
    started_ms: u64,
    used_fallback: bool,
    tx_crypto: TxCrypto,
}

#[inline]
const fn next_sta_fallback_rate(rate: WifiPhyRate) -> Option<WifiPhyRate> {
    next_sta_data_fallback_rate(rate)
}

#[inline]
fn set_tx_retry_bit(tx_slot: &mut WifiTxSlot<1600>) {
    // Set 802.11 Retry bit (FC1 bit 3) on fallback retransmission;
    // FC Retry is masked in CCMP AAD so the MIC remains valid.
    if let Some(buf) = tx_slot.buffer_mut_slice() {
        if buf.len() >= 2 {
            buf[1] |= 0x08;
        }
    }
}

/// TX, LMAC, and MAC state split from [`RxEthQueue`] to allow simultaneous
/// [`StaRxToken`] and [`StaTxToken`] borrows in `Device::receive`.
#[repr(C, align(4))]
struct DriverTxState<B: WifiMmioBus> {
    lmac: LmacHal<B>,
    tx_slot: WifiTxSlot<1600>,
    sta: StaMacCore,
    ap: MaybeUninit<ApMacCore>,
    ap_active: bool,
    now_ms: u64,
    initialized: bool,
    tx_pending: Option<PendingStaTx>,
    pending_eth_tx_failures: u32,
    eth_tx_ok: u32,
    last_sta_error: Option<StaError>,
}

impl<B: WifiMmioBus> Drop for DriverTxState<B> {
    fn drop(&mut self) {
        self.clear_ap();
    }
}

impl<B: WifiMmioBus> DriverTxState<B> {
    fn init_in_place(slot: &mut MaybeUninit<Self>, bus: B) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        let _ = |s: &Self| {
            let Self {
                lmac: _,
                tx_slot: _,
                sta: _,
                ap: _,
                ap_active: _,
                now_ms: _,
                initialized: _,
                tx_pending: _,
                pending_eth_tx_failures: _,
                eth_tx_ok: _,
                last_sta_error: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `DriverTxState` (~7 KiB) directly inside
        // a caller-provided `MaybeUninit` slot avoids large stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field (`ap` remains safely `MaybeUninit`)
        // is initialized before `slot.assume_init_mut()`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).lmac).write(LmacHal::new(bus));
            let tx_slot_slot = &mut *core::ptr::addr_of_mut!((*ptr).tx_slot)
                .cast::<MaybeUninit<WifiTxSlot<1600>>>();
            WifiTxSlot::init_in_place(tx_slot_slot);
            let sta_slot =
                &mut *core::ptr::addr_of_mut!((*ptr).sta).cast::<MaybeUninit<StaMacCore>>();
            StaMacCore::init_in_place(sta_slot, [0; 6]);
            core::ptr::addr_of_mut!((*ptr).ap_active).write(false);
            core::ptr::addr_of_mut!((*ptr).now_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).initialized).write(false);
            core::ptr::addr_of_mut!((*ptr).tx_pending).write(None);
            core::ptr::addr_of_mut!((*ptr).pending_eth_tx_failures).write(0);
            core::ptr::addr_of_mut!((*ptr).eth_tx_ok).write(0);
            core::ptr::addr_of_mut!((*ptr).last_sta_error).write(None);
            slot.assume_init_mut()
        }
    }

    const fn new(bus: B) -> Self {
        Self {
            lmac: LmacHal::new(bus),
            tx_slot: WifiTxSlot::new(),
            sta: StaMacCore::new([0; 6]),
            ap: MaybeUninit::uninit(),
            ap_active: false,
            now_ms: 0,
            initialized: false,
            tx_pending: None,
            pending_eth_tx_failures: 0,
            eth_tx_ok: 0,
            last_sta_error: None,
        }
    }

    #[inline]
    const fn tx_pending_idle(&self) -> bool {
        self.tx_pending.is_none()
    }

    #[inline]
    fn ap_ref(&self) -> Option<&ApMacCore> {
        if self.ap_active {
            // JUSTIFICATION: `ap_active` tracks initialization state of `self.ap`.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place`.
            Some(unsafe { self.ap.assume_init_ref() })
        } else {
            None
        }
    }

    #[inline]
    fn ap_sink_and_core(
        &mut self,
    ) -> (
        &mut LmacHal<B>,
        &mut WifiTxSlot<1600>,
        Option<&mut ApMacCore>,
    ) {
        let ap = if self.ap_active {
            // JUSTIFICATION: `ap_active` tracks initialization state of `self.ap`.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place`.
            Some(unsafe { self.ap.assume_init_mut() })
        } else {
            None
        };
        (&mut self.lmac, &mut self.tx_slot, ap)
    }

    #[inline]
    fn sta_sink_and_core(
        &mut self,
    ) -> (
        &mut LmacHal<B>,
        &mut WifiTxSlot<1600>,
        &mut StaMacCore,
        bool,
    ) {
        let pending = self.tx_pending.is_some();
        (&mut self.lmac, &mut self.tx_slot, &mut self.sta, pending)
    }

    fn clear_ap(&mut self) {
        if self.ap_active {
            self.ap_active = false;
            // JUSTIFICATION: Drop initialized `ApMacCore` in place when leaving AP mode.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place` and
            // `ap_active` is cleared before dropping.
            unsafe {
                core::ptr::drop_in_place(self.ap.as_mut_ptr());
            }
        }
    }

    fn consume_tx_token<R, F: FnOnce(&mut [u8]) -> R>(&mut self, len: usize, f: F) -> R {
        if self.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut self.lmac, &mut self.tx_slot);
        }
        if len > TX_ETH_STAGING_MAX || !self.tx_pending_idle() || self.tx_slot.is_in_flight() {
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            return drop_tx_token_with_scratch(len, f);
        }
        let result = f(&mut self.sta.tx_buf_mut()[..len]);
        self.transmit_smol_tx_buf(len);
        result
    }

    fn transmit_staged_ap_eth(&mut self, len: usize) -> bool {
        let mpdu_meta = {
            // JUSTIFICATION: `ap_active` tracks initialization state of `self.ap`.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place`.
            let ap = unsafe { self.ap.assume_init_mut() };
            let Some(slot_buf) = self.tx_slot.buffer_mut_slice() else {
                return true;
            };
            let Some(eth_frame) = self.sta.tx_buf_slice().get(..len) else {
                return true;
            };
            ap.prepare_eth_mpdu(eth_frame, slot_buf)
        };
        let Ok((mpdu_len, is_group)) = mpdu_meta else {
            return true;
        };
        if is_group {
            // JUSTIFICATION: `DriverTxState::transmit_staged_ap_eth` runs only
            // after `initialized == true`, so `self.tx_slot` stays pinned until
            // `shutdown()`.
            // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
            return unsafe {
                send_in_place_on_slot(
                    &mut self.lmac,
                    &mut self.tx_slot,
                    mpdu_len,
                    WifiPhyRate::Rate1mL,
                    false,
                )
            }
            .is_err();
        }
        // JUSTIFICATION: `self.tx_slot` remains pinned until `shutdown()`.
        // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
        match unsafe {
            send_in_place_on_slot(
                &mut self.lmac,
                &mut self.tx_slot,
                mpdu_len,
                WifiPhyRate::Rate6m,
                true,
            )
        } {
            Ok(()) => false,
            Err(
                SlotTxError::Ring(DmaRingError::TxBusy)
                | SlotTxError::Lmac(LmacError::TxDrainFailed),
            ) => true,
            Err(_) => {
                // JUSTIFICATION: `self.tx_slot` remains pinned until `shutdown()`.
                // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
                unsafe {
                    send_in_place_on_slot(
                        &mut self.lmac,
                        &mut self.tx_slot,
                        mpdu_len,
                        WifiPhyRate::Rate1mL,
                        true,
                    )
                }
                .is_err()
            }
        }
    }

    #[inline]
    fn finish_sta_tx_ok(&mut self, used_fallback: bool) {
        self.tx_pending = None;
        self.sta
            .record_eth_tx_outcome(true, used_fallback, self.now_ms);
        self.eth_tx_ok = self.eth_tx_ok.saturating_add(1);
    }

    #[inline]
    fn finish_sta_tx_err(&mut self, used_fallback: bool, err: StaError) {
        self.tx_pending = None;
        self.sta
            .record_eth_tx_outcome(false, used_fallback, self.now_ms);
        self.last_sta_error = Some(err);
        self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
    }

    #[inline]
    fn mark_tx_slot_completed(&mut self) {
        // JUSTIFICATION: LMAC confirmed TX finished or drained cleanly.
        // SAFETY: Hardware TX DMA is quiescent (`TX_ACTIVE == 0`).
        unsafe {
            self.tx_slot.mark_completed();
        }
    }

    fn drive_sta_tx_from(
        &mut self,
        mpdu_len: usize,
        mut rate: WifiPhyRate,
        mut used_fallback: bool,
        tx_crypto: TxCrypto,
    ) {
        loop {
            // JUSTIFICATION: `DriverTxState::drive_sta_tx_from` runs only after
            // `initialized == true`, so `self.tx_slot` stays pinned until `shutdown()`.
            // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
            let desc_addr = match unsafe { self.tx_slot.tx_prepare_in_place(mpdu_len) } {
                Ok(addr) => addr,
                Err(ring_err) => {
                    self.finish_sta_tx_err(
                        used_fallback,
                        map_slot_tx_err_to_sta(SlotTxError::Ring(ring_err)),
                    );
                    return;
                }
            };
            let submit_res = {
                let mpdu = &self.tx_slot.buffer_slice()[..mpdu_len];
                let dur = estimate_tx_duration_us(mpdu.len(), rate);
                self.lmac
                    .submit_tx_async_with_crypto(desc_addr, mpdu, rate, dur, true, tx_crypto)
            };
            if let Err(err) = submit_res {
                self.mark_tx_slot_completed();
                self.finish_sta_tx_err(used_fallback, StaError::Hardware(err));
                return;
            }

            let fail_err = match self.lmac.poll_tx_once() {
                TxPollStatus::Completed => {
                    self.mark_tx_slot_completed();
                    self.finish_sta_tx_ok(used_fallback);
                    return;
                }
                TxPollStatus::Pending => {
                    self.tx_pending = Some(PendingStaTx {
                        mpdu_len,
                        rate,
                        started_ms: self.now_ms,
                        used_fallback,
                        tx_crypto,
                    });
                    return;
                }
                TxPollStatus::Error(LmacError::TxDrainFailed) => {
                    // Leave `tx_slot.in_flight = true` so subsequent TX cannot
                    // overwrite a live hardware DMA buffer.
                    self.finish_sta_tx_err(
                        used_fallback,
                        StaError::Hardware(LmacError::TxDrainFailed),
                    );
                    return;
                }
                TxPollStatus::Timeout => LmacError::TxTimeout,
                TxPollStatus::Error(err) => err,
            };
            self.mark_tx_slot_completed();
            if let Some(next_rate) = next_sta_fallback_rate(rate) {
                set_tx_retry_bit(&mut self.tx_slot);
                rate = next_rate;
                used_fallback = true;
                continue;
            }
            self.finish_sta_tx_err(used_fallback, StaError::Hardware(fail_err));
            return;
        }
    }

    fn advance_pending_tx(&mut self, hw_tx_timeout_irq: bool) {
        let Some(pending) = self.tx_pending else {
            return;
        };
        let fail_err = match self.lmac.poll_tx_once() {
            TxPollStatus::Completed => {
                self.mark_tx_slot_completed();
                self.finish_sta_tx_ok(pending.used_fallback);
                return;
            }
            TxPollStatus::Error(LmacError::TxDrainFailed) => {
                self.finish_sta_tx_err(
                    pending.used_fallback,
                    StaError::Hardware(LmacError::TxDrainFailed),
                );
                return;
            }
            TxPollStatus::Pending => {
                let timed_out = hw_tx_timeout_irq
                    || self.now_ms.saturating_sub(pending.started_ms)
                        >= ASYNC_TX_ATTEMPT_TIMEOUT_MS;
                if !timed_out {
                    return;
                }
                self.poll_tx_timeout(pending);
                return;
            }
            TxPollStatus::Timeout => LmacError::TxTimeout,
            TxPollStatus::Error(err) => err,
        };
        self.mark_tx_slot_completed();
        self.retry_or_fail_pending_tx(pending, fail_err);
    }

    fn poll_tx_timeout(&mut self, pending: PendingStaTx) {
        let err = self.lmac.abort_tx_timeout();
        if err == LmacError::TxDrainFailed {
            self.finish_sta_tx_err(
                pending.used_fallback,
                StaError::Hardware(LmacError::TxDrainFailed),
            );
            return;
        }
        self.mark_tx_slot_completed();
        self.retry_or_fail_pending_tx(pending, err);
    }

    fn retry_or_fail_pending_tx(&mut self, pending: PendingStaTx, fail_err: LmacError) {
        if let Some(next_rate) = next_sta_fallback_rate(pending.rate) {
            set_tx_retry_bit(&mut self.tx_slot);
            self.drive_sta_tx_from(pending.mpdu_len, next_rate, true, pending.tx_crypto);
        } else {
            self.finish_sta_tx_err(pending.used_fallback, StaError::Hardware(fail_err));
        }
    }

    fn cancel_pending_tx(&mut self) {
        if let Some(pending) = self.tx_pending.take() {
            match self.lmac.poll_tx_once() {
                TxPollStatus::Completed => {
                    self.mark_tx_slot_completed();
                    self.finish_sta_tx_ok(pending.used_fallback);
                    return;
                }
                TxPollStatus::Error(LmacError::TxDrainFailed) => {
                    self.finish_sta_tx_err(
                        pending.used_fallback,
                        StaError::Hardware(LmacError::TxDrainFailed),
                    );
                    return;
                }
                TxPollStatus::Pending => {
                    let err = self.lmac.abort_tx_timeout();
                    if err == LmacError::TxDrainFailed {
                        self.finish_sta_tx_err(
                            pending.used_fallback,
                            StaError::Hardware(LmacError::TxDrainFailed),
                        );
                        return;
                    }
                    self.mark_tx_slot_completed();
                    self.finish_sta_tx_err(pending.used_fallback, StaError::Hardware(err));
                    return;
                }
                TxPollStatus::Timeout => {
                    self.mark_tx_slot_completed();
                    self.finish_sta_tx_err(
                        pending.used_fallback,
                        StaError::Hardware(LmacError::TxTimeout),
                    );
                    return;
                }
                TxPollStatus::Error(err) => {
                    self.mark_tx_slot_completed();
                    self.finish_sta_tx_err(pending.used_fallback, StaError::Hardware(err));
                    return;
                }
            }
        }
        reclaim_tx_slot_if_drained(&mut self.lmac, &mut self.tx_slot);
    }

    fn transmit_staged_sta_eth(&mut self, len: usize) {
        let (bssid, pn, seq) = {
            let mut sink = DriverTxSink {
                lmac: &mut self.lmac,
                tx_slot: &mut self.tx_slot,
                tx_pending_active: self.tx_pending.is_some(),
            };
            match self.sta.begin_staged_eth_tx(self.now_ms, &mut sink) {
                Ok(meta) => meta,
                Err(e) => {
                    self.last_sta_error = Some(e);
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                    return;
                }
            }
        };

        let mpdu_len = {
            let Some(slot_buf) = self.tx_slot.buffer_mut_slice() else {
                self.last_sta_error = Some(StaError::Hardware(LmacError::TxDrainFailed));
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                return;
            };
            match self
                .sta
                .encode_staged_eth_mpdu(len, bssid, pn, seq, slot_buf)
            {
                Ok(n) => n,
                Err(e) => {
                    self.last_sta_error = Some(e);
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                    return;
                }
            }
        };

        let tx_crypto = self.sta.data_tx_crypto();
        self.drive_sta_tx_from(mpdu_len, STA_DATA_FALLBACK_RATES[0], false, tx_crypto);
    }

    fn transmit_smol_tx_buf(&mut self, len: usize) {
        if !self.initialized || len == 0 || len > TX_ETH_STAGING_MAX {
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            return;
        }
        if self.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut self.lmac, &mut self.tx_slot);
        }
        if !self.tx_pending_idle() || self.tx_slot.is_in_flight() {
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            return;
        }
        if self.ap_active {
            if self.transmit_staged_ap_eth(len) {
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            } else {
                self.eth_tx_ok = self.eth_tx_ok.saturating_add(1);
            }
        } else {
            self.transmit_staged_sta_eth(len);
        }
    }
}

struct RxDiagCounters {
    rx_dropped_overflow: u32,
    last_connected_rx_info: Option<(u8, u8, u16)>,
    rx_popped_total: u32,
    rx_malformed_total: u32,
    last_non_beacon_rx: Option<(u8, u8, u8, u16)>,
    rx_protected_total: u32,
    last_protected_rx_info: Option<(u8, u8)>,
    rx_eth_delivered: u32,
    rx_bssid_data_total: u32,
    rx_bssid_err_total: u32,
    last_bssid_data_rx: Option<(u8, u8, u16)>,
    rx_bssid_invalid_frame: u32,
    rx_bssid_not_for_us: u32,
    last_invalid_lens: Option<(u16, u16)>,
}

impl RxDiagCounters {
    const fn new() -> Self {
        Self {
            rx_dropped_overflow: 0,
            last_connected_rx_info: None,
            rx_popped_total: 0,
            rx_malformed_total: 0,
            last_non_beacon_rx: None,
            rx_protected_total: 0,
            last_protected_rx_info: None,
            rx_eth_delivered: 0,
            rx_bssid_data_total: 0,
            rx_bssid_err_total: 0,
            last_bssid_data_rx: None,
            rx_bssid_invalid_frame: 0,
            rx_bssid_not_for_us: 0,
            last_invalid_lens: None,
        }
    }
}

/// Diagnostic snapshot of RX ring & LMAC DMA state returned by
/// [`Esp32StaWifiDriver::take_rx_diag_snapshot`].
pub type RxDiagSnapshot = (u32, u32, u32, u32, u8, Option<(u8, u8, u8, u16)>, u32, u32);

/// High-level ESP32 802.11 STA Wi-Fi driver and smoltcp PHY device.
///
/// Marked `!Unpin` (`PhantomPinned`) because its embedded RX DMA ring and TX
/// DMA slot contain self-referential physical DMA addresses once initialized.
#[repr(C, align(4))]
pub struct Esp32StaWifiDriver<B: WifiMmioBus> {
    rx_ring: WifiRxRing<8, 1600>,
    rx_queue: RxEthQueue,
    tx: DriverTxState<B>,
    diag: RxDiagCounters,
    _pin: PhantomPinned,
}

impl<B: WifiMmioBus> Esp32StaWifiDriver<B> {
    /// Initializes an [`Esp32StaWifiDriver`] directly inside `slot`, avoiding a
    /// large (~32 KiB) stack allocation when instantiating in static or heap
    /// storage.
    pub fn init_in_place(slot: &mut MaybeUninit<Self>, bus: B) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        let _ = |s: &Self| {
            let Self {
                rx_ring: _,
                rx_queue: _,
                tx: _,
                diag: _,
                _pin: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `Esp32StaWifiDriver` directly inside a
        // caller-provided `MaybeUninit` slot avoids allocating ~32 KiB on the
        // stack before moving into pinned heap or static storage.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut`.
        unsafe {
            let rx_ring_slot = &mut *core::ptr::addr_of_mut!((*ptr).rx_ring)
                .cast::<MaybeUninit<WifiRxRing<8, 1600>>>();
            WifiRxRing::init_in_place(rx_ring_slot);
            let rx_queue_slot =
                &mut *core::ptr::addr_of_mut!((*ptr).rx_queue).cast::<MaybeUninit<RxEthQueue>>();
            RxEthQueue::init_in_place(rx_queue_slot);
            let tx_slot =
                &mut *core::ptr::addr_of_mut!((*ptr).tx).cast::<MaybeUninit<DriverTxState<B>>>();
            DriverTxState::init_in_place(tx_slot, bus);
            core::ptr::addr_of_mut!((*ptr).diag).write(RxDiagCounters::new());
            core::ptr::addr_of_mut!((*ptr)._pin).write(PhantomPinned);
            slot.assume_init_mut()
        }
    }

    /// Creates an uninitialized Wi-Fi driver bound to the specified MMIO bus.
    pub const fn new(bus: B) -> Self {
        Self {
            rx_ring: WifiRxRing::new(),
            rx_queue: RxEthQueue::new(),
            tx: DriverTxState::new(bus),
            diag: RxDiagCounters::new(),
            _pin: PhantomPinned,
        }
    }

    /// Initializes hardware MAC, DMA rings, and baseband PHY on a pinned driver.
    #[inline(never)]
    pub fn init_pinned(
        self: Pin<&mut Self>,
        custom_mac: Option<[u8; 6]>,
    ) -> Result<[u8; 6], DriverError> {
        // JUSTIFICATION: `init` arms self-referential DMA descriptors in-place
        // without moving `self`.
        // SAFETY: `self: Pin<&mut Self>` enforces address stability for DMA.
        let this = unsafe { self.get_unchecked_mut() };
        // JUSTIFICATION: Pinned storage satisfies `init`'s fixed-address contract.
        // SAFETY: `this` is pinned and will not be relocated while DMA is active.
        unsafe { this.init(custom_mac) }
    }

    /// Initializes hardware MAC, DMA rings, and baseband PHY.
    ///
    /// Prefer [`Self::init_pinned`] when holding a `Pin<&mut Self>`.
    ///
    /// # Safety
    ///
    /// Caller MUST guarantee that `self` remains at a fixed memory address
    /// (never moved or relocated while initialized and until [`Self::shutdown`]
    /// stops hardware DMA), e.g., when stored in a `'static` slot (`M-014`).
    // JUSTIFICATION: Initializes self-referential hardware RX/TX DMA rings;
    // `unsafe` enforces address stability when `&mut self` is used instead of
    // `init_pinned(Pin<&mut Self>)`.
    #[inline(never)]
    pub unsafe fn init(&mut self, custom_mac: Option<[u8; 6]>) -> Result<[u8; 6], DriverError> {
        if !crate::phy_bridge::is_phy_session_active() {
            return Err(DriverError::Phy(PhyBridgeError::PhySessionInactive));
        }
        // JUSTIFICATION: Caller upholds the pinned-address contract of `init`.
        // SAFETY: `self.rx_ring` stays at a stable physical address until `shutdown`.
        unsafe {
            self.rx_ring.arm_ring()?;
        }
        if let Err(err) = crate::phy_bridge::phy_reset_mac_and_coex() {
            crate::phy_bridge::phy_disable_rx();
            return Err(DriverError::Phy(err));
        }
        let mac = match custom_mac {
            Some(m) => m,
            None => self.tx.lmac.read_efuse_sta_mac(),
        };
        self.tx.sta.reset_with_mac(mac);
        if let Err(err) = self.tx.lmac.init_mac(mac, self.rx_ring.base_desc_addr()) {
            crate::phy_bridge::phy_disable_rx();
            return Err(DriverError::Lmac(err));
        }
        // Enable PHY RX after MAC reset and `init_mac` so `DPORT_WIFIMAC_RST`
        // cannot wipe `phy_wifi_enable_set(1)` state (`esp32-open-mac` hwinit).
        crate::phy_bridge::phy_enable_rx();
        // Tune Channel 1 after `init_mac` ungates `0x3CB8` MAC clocks, matching
        // `esp32-open-mac` / `esp-wifi-hal`.
        if let Err(err) = crate::phy_bridge::phy_switch_channel_20mhz(1) {
            crate::phy_bridge::phy_disable_rx();
            self.tx.lmac.deinit_mac();
            return Err(DriverError::Phy(err));
        }
        crate::phy_bridge::phy_set_low_rate_enabled(true);
        self.tx.lmac.enable_low_rate();
        crate::phy_bridge::phy_arm_bb_wdt(true);
        crate::phy_bridge::phy_set_max_tx_power_qdbm(78);
        crate::phy_bridge::phy_run_tx_pwctrl_bg();
        self.tx.initialized = true;
        Ok(mac)
    }

    /// Precomputes and caches the WPA2 PMK for `config` ahead of [`Self::connect`].
    pub fn warm_pmk_cache(&mut self, config: &StaConnectConfig) -> Result<(), DriverError> {
        self.tx.sta.precompute_pmk(config).map_err(DriverError::Sta)
    }

    /// Initiates association to an access point with the given configuration.
    pub fn connect(&mut self, config: StaConnectConfig, now_ms: u64) -> Result<(), DriverError> {
        if !self.tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        self.tx.last_sta_error = None;
        self.diag.last_connected_rx_info = None;
        self.diag.last_non_beacon_rx = None;
        self.tx.now_ms = now_ms;
        self.tx.cancel_pending_tx();
        let (lmac, tx_slot, sta, tx_pending_active) = self.tx.sta_sink_and_core();
        let mut sink = DriverTxSink {
            lmac,
            tx_slot,
            tx_pending_active,
        };
        sta.start_connect(config, now_ms, &mut sink)?;
        Ok(())
    }

    /// Disconnects from the current access point.
    pub fn disconnect(&mut self, reason: u16, now_ms: u64) -> Result<(), DriverError> {
        if !self.tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        self.tx.now_ms = now_ms;
        self.tx.cancel_pending_tx();
        let (lmac, tx_slot, sta, tx_pending_active) = self.tx.sta_sink_and_core();
        let mut sink = DriverTxSink {
            lmac,
            tx_slot,
            tx_pending_active,
        };
        sta.disconnect(reason, now_ms, &mut sink)?;
        Ok(())
    }

    /// Switches the shared-DMA driver into pure-Rust Open SoftAP mode.
    ///
    /// Reuses the existing `LmacHal`, `WifiRxRing`, and `WifiTxSlot` without
    /// allocating extra DMA buffers, tunes the PHY to `cfg.channel`, and arms
    /// promiscuous-BSSID scan RX policy so wildcard Probe Requests reach
    /// [`ApMacCore`].
    ///
    /// # Errors
    /// Returns [`DriverError::NotInitialized`] if [`Self::init`] has not run,
    /// [`DriverError::Ap`] if `cfg` is invalid, or [`DriverError::Phy`] if
    /// channel tuning fails.
    pub fn enter_ap_mode(&mut self, cfg: ApConfig) -> Result<(), DriverError> {
        if !self.tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        ApMacCore::validate_config(&cfg)?;
        self.tx.cancel_pending_tx();
        crate::phy_bridge::phy_switch_channel_20mhz(cfg.channel)?;
        self.tx.lmac.set_scan_rx_policy();
        self.rx_queue.clear();
        self.tx.clear_ap();
        ApMacCore::init_in_place(&mut self.tx.ap, cfg)?;
        self.tx.ap_active = true;
        Ok(())
    }

    /// Exits Open SoftAP mode, sending best-effort Deauth frames to connected
    /// stations and restoring STA mode on the shared DMA driver.
    pub fn exit_ap_mode(&mut self) {
        if self.tx.ap_active {
            if self.tx.initialized {
                let (lmac, tx_slot, ap) = self.tx.ap_sink_and_core();
                if let Some(ap) = ap {
                    let mut sink = ApDriverTxSink { lmac, tx_slot };
                    ap.deauth_all(&mut sink);
                }
            }
            self.tx.clear_ap();
            self.rx_queue.clear();
        }
    }

    /// Returns `true` when the driver is currently operating in SoftAP mode.
    #[must_use]
    pub const fn is_ap_mode(&self) -> bool {
        self.tx.ap_active
    }

    /// Returns the number of stations currently associated with the SoftAP,
    /// or `0` when operating in STA mode.
    #[must_use]
    pub fn ap_associated_clients(&self) -> usize {
        self.tx
            .ap_ref()
            .map_or(0, ApMacCore::associated_client_count)
    }

    /// Returns the timestamp (in ms) of the last SoftAP client activity,
    /// or `0` when operating in STA mode.
    #[must_use]
    pub fn ap_last_activity_ms(&self) -> u64 {
        self.tx.ap_ref().map_or(0, ApMacCore::last_activity_ms)
    }

    /// Returns a snapshot of the SoftAP TX/RX diagnostic counters, or `None`
    /// when operating in STA mode.
    #[must_use]
    pub fn ap_stats(&self) -> Option<ApStats> {
        self.tx.ap_ref().map(ApMacCore::stats)
    }

    fn dispatch_rx_mpdu(
        tx: &mut DriverTxState<B>,
        rx_queue: &mut RxEthQueue,
        diag: &mut RxDiagCounters,
        mpdu_no_fcs: &[u8],
        ctrl: &WifiRxCtrl,
        now_ms: u64,
    ) {
        if tx.ap_active {
            if !rx_queue.is_full() {
                let eth_len = {
                    let (lmac, tx_slot, ap) = tx.ap_sink_and_core();
                    if let Some(ap) = ap {
                        let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                        ap.handle_rx_mpdu(
                            mpdu_no_fcs,
                            now_ms,
                            &mut ap_sink,
                            rx_queue.tail_buf_mut(),
                        )
                    } else {
                        None
                    }
                };
                if let Some(len) = eth_len {
                    rx_queue.commit_tail(len);
                }
            } else {
                let mut discard = [0u8; 0];
                let (lmac, tx_slot, ap) = tx.ap_sink_and_core();
                if let Some(ap) = ap {
                    let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                    let _ = ap.handle_rx_mpdu(mpdu_no_fcs, now_ms, &mut ap_sink, &mut discard);
                }
                if mpdu_no_fcs.len() >= 24 && ((mpdu_no_fcs[0] >> 2) & 0x03) == 2 {
                    diag.rx_dropped_overflow = diag.rx_dropped_overflow.saturating_add(1);
                }
            }
            return;
        }

        let hw_ccmp_decrypted = ctrl.rx_state == 0 && tx.lmac.is_sta_hw_crypto_enabled();
        let mut discard = [0u8; 0];
        let eth_out = if rx_queue.is_full() {
            &mut discard[..]
        } else {
            rx_queue.tail_buf_mut()
        };
        let (lmac, tx_slot, sta, tx_pending_active) = tx.sta_sink_and_core();
        let mut sink = DriverTxSink {
            lmac,
            tx_slot,
            tx_pending_active,
        };
        let res = sta.handle_rx_mpdu_into(
            mpdu_no_fcs,
            ctrl.rssi,
            hw_ccmp_decrypted,
            now_ms,
            &mut sink,
            eth_out,
        );
        match res {
            Ok(Some(len)) => {
                rx_queue.commit_tail(len);
                diag.rx_eth_delivered = diag.rx_eth_delivered.saturating_add(1);
            }
            Ok(None) => {}
            Err(StaError::Frame(crate::frames_80211::FrameError::BufferTooSmall)) => {
                diag.rx_dropped_overflow = diag.rx_dropped_overflow.saturating_add(1);
            }
            Err(err) => {
                tx.last_sta_error = Some(err);
                diag.rx_bssid_err_total = diag.rx_bssid_err_total.saturating_add(1);
            }
        }
    }

    /// Polls RX descriptors, advances asynchronous TX retries/completions,
    /// handles incoming frames, and advances timers.
    pub fn poll(&mut self, now_ms: u64) -> Result<(), DriverError> {
        if !self.tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        self.tx.now_ms = now_ms;

        let irq = self.tx.lmac.poll_and_clear_irqs();
        if irq.panic_wdt {
            crate::phy_bridge::phy_arm_bb_wdt(true);
        }
        if self.tx.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut self.tx.lmac, &mut self.tx.tx_slot);
        } else {
            self.tx.advance_pending_tx(irq.tx_timeout);
        }

        let mut processed = 0usize;
        let mut recycled = 0usize;
        while processed < MAX_RX_PER_POLL {
            let (ctrl, mpdu) = match self.rx_ring.pop_received() {
                RxPop::Empty => break,
                RxPop::Malformed => {
                    // M-071/M-089: Always recycle malformed SW-owned descriptors
                    // (e.g., multi-descriptor jumbo frames or DMA runts) so a
                    // single bad descriptor can never wedge the RX ring head.
                    processed += 1;
                    self.diag.rx_malformed_total = self.diag.rx_malformed_total.saturating_add(1);
                    if self.rx_ring.recycle_current().is_ok() {
                        recycled += 1;
                        if recycled >= RX_DMA_RELOAD_BATCH {
                            self.tx.lmac.reload_rx_dma();
                            recycled = 0;
                        }
                    }
                    continue;
                }
                RxPop::Frame(ctrl, mpdu) => (ctrl, mpdu),
            };
            processed += 1;
            self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);

            let sig_len = usize::from(ctrl.sig_len);
            let mpdu_len = mpdu.len();
            if mpdu_len >= 2 && (mpdu[1] & 0x40) != 0 {
                self.diag.rx_protected_total = self.diag.rx_protected_total.saturating_add(1);
                self.diag.last_protected_rx_info = Some((ctrl.rx_state, mpdu[0]));
            }
            if self.tx.sta.is_connected() && mpdu_len >= 10 && mpdu[0] != 0x80 {
                self.diag.last_non_beacon_rx =
                    Some((ctrl.rx_state, mpdu[0], mpdu[4], ctrl.sig_len));
            }
            if self.tx.sta.is_connected()
                && mpdu_len >= 10
                && (mpdu[4..10] == self.tx.sta.sta_mac()
                    || ((mpdu[4] & 1) != 0 && ((mpdu[0] >> 2) & 0x03) == 2))
            {
                self.diag.last_connected_rx_info = Some((ctrl.rx_state, mpdu[0], ctrl.sig_len));
            }
            let mut from_bssid_data = false;
            if let Some(bssid) = self.tx.sta.bssid() {
                if self.tx.sta.is_connected()
                    && mpdu_len >= 16
                    && ((mpdu[0] >> 2) & 0x03) == 2
                    && mpdu[10..16] == bssid
                {
                    from_bssid_data = true;
                    self.diag.rx_bssid_data_total = self.diag.rx_bssid_data_total.saturating_add(1);
                    self.diag.last_bssid_data_rx = Some((ctrl.rx_state, mpdu[0], ctrl.sig_len));
                }
            }
            let is_sta_hw_decap = !self.tx.ap_active
                && ctrl.rx_state == 0
                && self.tx.lmac.is_sta_hw_crypto_enabled()
                && mpdu_len >= 2
                && (mpdu[1] & 0x40) != 0;
            // On ESP32 silicon, hardware CCMP RX decryption (`rx_state == 0`,
            // `Protected == 1`) strips both the 4-byte FCS and the 8-byte CCMP
            // MIC (12 bytes total) while keeping the 8-byte CCMP IV, and
            // 4-byte-pads the DMA payload length.
            let payload_no_fcs_len = if is_sta_hw_decap {
                sig_len.saturating_sub(12)
            } else {
                sig_len.saturating_sub(4)
            };
            // Accept silicon RX DMA buffers (4-byte padded) and mock buffers
            // that retain the 4-byte FCS (`mpdu_len == sig_len`).
            // Also accept `RX_STATE_SW_CRYPTO_PASSTHROUGH` (0xF5) when the
            // 802.11 Protected bit (`mpdu[1] & 0x40`) is set so SW-decrypted
            // MPDUs are not dropped. Drop other RX errors, sig_len == 0
            // fallbacks, and runts.
            if is_valid_rx_mpdu(&ctrl, mpdu, payload_no_fcs_len) {
                let mpdu_no_fcs = &mpdu[..payload_no_fcs_len];
                if from_bssid_data
                    && mpdu_no_fcs.len() >= 10
                    && !(mpdu_no_fcs[4..10] == self.tx.sta.sta_mac() || (mpdu_no_fcs[4] & 1) != 0)
                {
                    self.diag.rx_bssid_not_for_us = self.diag.rx_bssid_not_for_us.saturating_add(1);
                }
                Self::dispatch_rx_mpdu(
                    &mut self.tx,
                    &mut self.rx_queue,
                    &mut self.diag,
                    mpdu_no_fcs,
                    &ctrl,
                    now_ms,
                );
            } else if from_bssid_data {
                self.diag.rx_bssid_invalid_frame =
                    self.diag.rx_bssid_invalid_frame.saturating_add(1);
                self.diag.last_invalid_lens = Some((ctrl.sig_len, mpdu_len as u16));
            }

            if self.rx_ring.recycle_current().is_ok() {
                recycled += 1;
                if recycled >= RX_DMA_RELOAD_BATCH {
                    self.tx.lmac.reload_rx_dma();
                    recycled = 0;
                }
            }
        }
        if recycled > 0 {
            self.tx.lmac.reload_rx_dma();
        }

        if self.tx.ap_active {
            let (lmac, tx_slot, ap) = self.tx.ap_sink_and_core();
            if let Some(ap) = ap {
                let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                ap.poll_tick(now_ms, &mut ap_sink);
            }
        } else {
            let (lmac, tx_slot, sta, tx_pending_active) = self.tx.sta_sink_and_core();
            let mut sink = DriverTxSink {
                lmac,
                tx_slot,
                tx_pending_active,
            };
            let tick_res = sta.poll_tick(now_ms, &mut sink);
            if !self.tx.sta.is_connected() && !self.tx.tx_pending_idle() {
                self.tx.cancel_pending_tx();
            }
            if let Err(err) = tick_res {
                self.tx.last_sta_error = Some(err);
                return Err(DriverError::Sta(err));
            }
        }

        Ok(())
    }

    /// Transmits an Ethernet frame staged in the driver's internal TX buffer.
    pub fn transmit_smol_tx_buf(&mut self, len: usize) {
        self.tx.transmit_smol_tx_buf(len);
    }

    /// Injects a mock MPDU into the driver receive pipeline for testing.
    pub fn push_mock_rx_mpdu(&mut self, mpdu: &[u8], rssi: i8) -> Result<(), DriverError> {
        if !self.tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        let now_ms = self.tx.now_ms;
        if self.tx.ap_active {
            if !self.rx_queue.is_full() {
                let eth_len = {
                    let (lmac, tx_slot, ap) = self.tx.ap_sink_and_core();
                    if let Some(ap) = ap {
                        let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                        ap.handle_rx_mpdu(mpdu, now_ms, &mut ap_sink, self.rx_queue.tail_buf_mut())
                    } else {
                        None
                    }
                };
                if let Some(len) = eth_len {
                    self.rx_queue.commit_tail(len);
                }
            } else {
                let mut discard = [0u8; 0];
                let (lmac, tx_slot, ap) = self.tx.ap_sink_and_core();
                if let Some(ap) = ap {
                    let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                    let _ = ap.handle_rx_mpdu(mpdu, now_ms, &mut ap_sink, &mut discard);
                }
                self.diag.rx_dropped_overflow = self.diag.rx_dropped_overflow.saturating_add(1);
            }
            return Ok(());
        }
        let mut discard = [0u8; 0];
        let eth_out = if self.rx_queue.is_full() {
            &mut discard[..]
        } else {
            self.rx_queue.tail_buf_mut()
        };
        let (lmac, tx_slot, sta, tx_pending_active) = self.tx.sta_sink_and_core();
        let mut sink = DriverTxSink {
            lmac,
            tx_slot,
            tx_pending_active,
        };
        let res = sta.handle_rx_mpdu_into(mpdu, rssi, false, now_ms, &mut sink, eth_out);
        match res {
            Ok(Some(len)) => {
                self.rx_queue.commit_tail(len);
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(StaError::Frame(crate::frames_80211::FrameError::BufferTooSmall)) => {
                self.diag.rx_dropped_overflow = self.diag.rx_dropped_overflow.saturating_add(1);
                Ok(())
            }
            Err(err) => Err(DriverError::Sta(err)),
        }
    }

    /// Returns `true` if associated and 4-way handshake completed.
    pub fn is_connected(&self) -> bool {
        self.tx.sta.is_connected()
    }

    /// Returns the current state of the 802.11 STA state machine.
    pub fn state(&self) -> StaState {
        self.tx.sta.state()
    }

    /// Returns the local station MAC address.
    pub fn sta_mac(&self) -> [u8; 6] {
        self.tx.sta.sta_mac()
    }

    /// Returns the BSSID of the associated access point, if connected.
    pub fn bssid(&self) -> Option<[u8; 6]> {
        self.tx.sta.bssid()
    }

    /// Returns the active 20 MHz Wi-Fi channel.
    pub fn channel(&self) -> u8 {
        if let Some(ap) = self.tx.ap_ref() {
            return ap.config().channel;
        }
        self.tx.sta.channel()
    }

    /// Returns the last measured RSSI from the associated AP, or -127 dBm.
    #[must_use]
    pub const fn rssi(&self) -> i8 {
        self.tx.sta.rssi()
    }

    /// Returns the assigned Association Identifier (AID), or 0 if unassigned.
    #[must_use]
    pub const fn aid(&self) -> u16 {
        self.tx.sta.aid()
    }

    /// Returns candidate access points discovered during scanning.
    #[must_use]
    pub fn scan_candidates(&self) -> &[ScanCandidate] {
        self.tx.sta.scan_candidates()
    }

    /// Scans channels `1..=11` for nearby 802.11 networks using active Probe Requests
    /// and passive Beacon/Probe Response reception, returning up to
    /// [`MAX_DISCOVERED_NETWORKS`] deduplicated entries sorted descending by RSSI.
    pub fn scan_nearby_networks(
        &mut self,
        dwell_ms_per_ch: u64,
        mut now_ms_fn: impl FnMut() -> u64,
        mut feed_wdt_fn: impl FnMut(),
        exclude_ssid: &[u8],
        out: &mut [DiscoveredNetwork; MAX_DISCOVERED_NETWORKS],
    ) -> Result<usize, DriverError> {
        if !self.tx.initialized {
            return Err(DriverError::NotInitialized);
        }

        for slot in out.iter_mut() {
            *slot = DiscoveredNetwork::empty();
        }
        self.tx.cancel_pending_tx();

        let saved_ch = self.channel();
        self.tx.lmac.set_scan_rx_policy();
        let mut count = 0usize;
        let sta_mac = self.tx.sta.sta_mac();

        let scan_res: Result<(), DriverError> = (|| {
            for ch in 1u8..=11 {
                feed_wdt_fn();
                crate::phy_bridge::phy_switch_channel_20mhz(ch)?;

                let mut probe_buf = [0u8; 64];
                if let Ok(len) = crate::frames_80211::build_probe_req(
                    &mut probe_buf,
                    sta_mac,
                    None,
                    u16::from(ch),
                ) {
                    let mpdu = &probe_buf[..len];
                    // JUSTIFICATION: `scan_nearby_networks` requires `self.tx.initialized`,
                    // which guarantees `self.tx.tx_slot` remains pinned until `shutdown()`.
                    // SAFETY: `self.tx.tx_slot` is never moved while TX DMA is in flight.
                    let _ = unsafe {
                        send_mpdu_on_slot(
                            &mut self.tx.lmac,
                            &mut self.tx.tx_slot,
                            mpdu,
                            WifiPhyRate::Rate1mL,
                            false,
                        )
                    };
                }

                let ch_start = now_ms_fn();
                let mut first_pass = true;
                while first_pass || now_ms_fn().saturating_sub(ch_start) < dwell_ms_per_ch {
                    first_pass = false;
                    feed_wdt_fn();

                    let mut processed = 0usize;
                    let mut recycled = 0usize;
                    while processed < MAX_RX_PER_POLL {
                        let (ctrl, mpdu) = match self.rx_ring.pop_received() {
                            RxPop::Empty => break,
                            RxPop::Malformed => {
                                processed += 1;
                                self.diag.rx_malformed_total =
                                    self.diag.rx_malformed_total.saturating_add(1);
                                if self.rx_ring.recycle_current().is_ok() {
                                    recycled += 1;
                                    if recycled >= RX_DMA_RELOAD_BATCH {
                                        self.tx.lmac.reload_rx_dma();
                                        recycled = 0;
                                    }
                                }
                                continue;
                            }
                            RxPop::Frame(ctrl, mpdu) => (ctrl, mpdu),
                        };
                        processed += 1;
                        self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);

                        let payload_no_fcs_len = usize::from(ctrl.sig_len).saturating_sub(4);
                        if is_valid_rx_mpdu(&ctrl, mpdu, payload_no_fcs_len) {
                            let mpdu_no_fcs = &mpdu[..payload_no_fcs_len];
                            if let Ok(info) = crate::frames_80211::parse_beacon_or_probe_resp(
                                mpdu_no_fcs,
                                ctrl.rssi,
                            ) {
                                if !info.ssid.is_empty()
                                    && info.ssid != exclude_ssid
                                    && info.ssid.len() <= 32
                                {
                                    let entry_ch = info.channel.unwrap_or(ch);
                                    let encrypted = info.privacy
                                        || info.rsn_ie.is_some()
                                        || info.wpa_ie.is_some();
                                    if let Some(existing) = out[..count]
                                        .iter_mut()
                                        .find(|e| &e.ssid[..usize::from(e.ssid_len)] == info.ssid)
                                    {
                                        if info.rssi > existing.rssi {
                                            existing.rssi = info.rssi;
                                            existing.channel = entry_ch;
                                            existing.encrypted = encrypted;
                                        }
                                    } else if count < MAX_DISCOVERED_NETWORKS {
                                        let mut entry = DiscoveredNetwork::empty();
                                        entry.ssid[..info.ssid.len()].copy_from_slice(info.ssid);
                                        entry.ssid_len = info.ssid.len() as u8;
                                        entry.channel = entry_ch;
                                        entry.rssi = info.rssi;
                                        entry.encrypted = encrypted;
                                        out[count] = entry;
                                        count += 1;
                                    } else if let Some((weakest_idx, _)) =
                                        out[..count].iter().enumerate().min_by_key(|(_, e)| e.rssi)
                                    {
                                        if info.rssi > out[weakest_idx].rssi {
                                            let mut entry = DiscoveredNetwork::empty();
                                            entry.ssid[..info.ssid.len()]
                                                .copy_from_slice(info.ssid);
                                            entry.ssid_len = info.ssid.len() as u8;
                                            entry.channel = entry_ch;
                                            entry.rssi = info.rssi;
                                            entry.encrypted = encrypted;
                                            out[weakest_idx] = entry;
                                        }
                                    }
                                }
                            }
                        }

                        if self.rx_ring.recycle_current().is_ok() {
                            recycled += 1;
                            if recycled >= RX_DMA_RELOAD_BATCH {
                                self.tx.lmac.reload_rx_dma();
                                recycled = 0;
                            }
                        }
                    }
                    if recycled > 0 {
                        self.tx.lmac.reload_rx_dma();
                    }
                }
            }
            Ok(())
        })();

        let _ = crate::phy_bridge::phy_switch_channel_20mhz(saved_ch);
        scan_res?;
        out[..count].sort_unstable_by_key(|a| core::cmp::Reverse(a.rssi));
        Ok(count)
    }

    /// Returns the number of Ethernet frames waiting in the RX queue.
    pub fn rx_queue_len(&self) -> usize {
        self.rx_queue.len()
    }

    /// Returns an immutable reference to the transmit slot.
    #[must_use]
    pub const fn tx_slot(&self) -> &WifiTxSlot<1600> {
        &self.tx.tx_slot
    }

    /// Returns an immutable reference to the low-level MAC controller.
    pub fn lmac(&self) -> &LmacHal<B> {
        &self.tx.lmac
    }

    /// Returns a mutable reference to the low-level MAC controller.
    pub fn lmac_mut(&mut self) -> &mut LmacHal<B> {
        &mut self.tx.lmac
    }

    /// Returns `true` if the driver has completed [`Self::init`].
    pub fn is_initialized(&self) -> bool {
        self.tx.initialized
    }

    /// Enables or disables hardware CCMP encryption for STA data frame TX.
    ///
    /// Defaults to `false` (`TxCrypto::SoftwareBypass`).
    pub fn set_hw_ccmp_tx(&mut self, enabled: bool) {
        self.tx.sta.set_hw_ccmp_tx(enabled);
    }

    /// Returns `true` when hardware CCMP encryption is enabled for STA data TX.
    #[must_use]
    pub const fn hw_ccmp_tx(&self) -> bool {
        self.tx.sta.hw_ccmp_tx()
    }

    /// Returns the cumulative number of failed outbound Ethernet frames.
    pub fn pending_eth_tx_failures(&self) -> u32 {
        self.tx.pending_eth_tx_failures
    }

    /// Returns the cumulative count of dropped RX frames due to ring overflow.
    pub fn rx_dropped_overflow(&self) -> u32 {
        self.diag.rx_dropped_overflow
    }

    /// Returns and clears the most recent [`StaError`] captured during `poll()`.
    pub fn take_last_sta_error(&mut self) -> Option<StaError> {
        self.tx.last_sta_error.take()
    }

    /// Returns and clears `(rx_state, mpdu_fc0, sig_len)` for the most recent
    /// unicast or broadcast/multicast Data RX frame seen while connected.
    pub fn take_last_connected_rx_info(&mut self) -> Option<(u8, u8, u16)> {
        self.diag.last_connected_rx_info.take()
    }

    /// Returns a diagnostic snapshot of RX ring & LMAC DMA state and clears
    /// `last_non_beacon_rx`:
    /// `(rx_popped_total, rx_ctrl_reg, rx_next_dscr_reg, head_word0, eof_mask, last_non_beacon_rx, eth_tx_ok, rx_malformed_total)`.
    pub fn take_rx_diag_snapshot(&mut self) -> RxDiagSnapshot {
        let rx_ctrl_reg = self.tx.lmac.bus().read_reg(crate::regs::RX_CTRL_REG);
        let rx_next_dscr_reg = self.tx.lmac.bus().read_reg(crate::regs::RX_NEXT_DSCR_REG);
        let head_word0 = self.rx_ring.current_desc().map_or(0, |d| d.word0);
        let mut eof_mask = 0u8;
        for idx in 0..8 {
            if self
                .rx_ring
                .desc(idx)
                .is_some_and(|d| (d.word0 & crate::dma_ring::WifiRxDmaDesc::EOF_BIT) != 0)
            {
                eof_mask |= 1u8 << idx;
            }
        }
        (
            self.diag.rx_popped_total,
            rx_ctrl_reg,
            rx_next_dscr_reg,
            head_word0,
            eof_mask,
            self.diag.last_non_beacon_rx.take(),
            self.tx.eth_tx_ok,
            self.diag.rx_malformed_total,
        )
    }

    /// Returns `(data_tx_primary_ok, data_tx_fallback_ok, rx_protected_total, last_protected_rx_info)`.
    #[must_use]
    pub const fn extra_diag_counts(&self) -> (u32, u32, u32, Option<(u8, u8)>) {
        let (pri_ok, fb_ok) = self.tx.sta.data_tx_counts();
        (
            pri_ok,
            fb_ok,
            self.diag.rx_protected_total,
            self.diag.last_protected_rx_info,
        )
    }

    /// Returns `(rx_eth_delivered, rx_bssid_data_total, rx_bssid_err_total, last_bssid_data_rx, rx_bssid_invalid_frame, rx_bssid_not_for_us, last_invalid_lens)`.
    #[allow(clippy::type_complexity)]
    #[must_use]
    pub const fn bssid_rx_diag(
        &self,
    ) -> (
        u32,
        u32,
        u32,
        Option<(u8, u8, u16)>,
        u32,
        u32,
        Option<(u16, u16)>,
    ) {
        (
            self.diag.rx_eth_delivered,
            self.diag.rx_bssid_data_total,
            self.diag.rx_bssid_err_total,
            self.diag.last_bssid_data_rx,
            self.diag.rx_bssid_invalid_frame,
            self.diag.rx_bssid_not_for_us,
            self.diag.last_invalid_lens,
        )
    }

    /// Shuts down the Wi-Fi baseband and resets hardware MAC state.
    ///
    /// Idempotent: returns immediately when the driver is not initialized.
    pub fn shutdown(&mut self) {
        if !self.tx.initialized {
            return;
        }
        crate::phy_bridge::phy_disable_rx();
        crate::phy_bridge::phy_arm_bb_wdt(false);
        self.tx.lmac.deinit_mac();
        if let Some(pending) = self.tx.tx_pending.take() {
            self.tx
                .sta
                .record_eth_tx_outcome(false, pending.used_fallback, self.tx.now_ms);
            self.tx.pending_eth_tx_failures = self.tx.pending_eth_tx_failures.saturating_add(1);
        }
        reclaim_tx_slot_if_drained(&mut self.tx.lmac, &mut self.tx.tx_slot);
        self.tx.clear_ap();
        self.rx_queue.clear();
        self.diag.last_connected_rx_info = None;
        self.diag.last_non_beacon_rx = None;
        self.tx.initialized = false;
    }
}

impl<B: WifiMmioBus> Drop for Esp32StaWifiDriver<B> {
    fn drop(&mut self) {
        if self.tx.initialized {
            self.shutdown();
        }
    }
}

impl<B: WifiMmioBus> smoltcp::phy::Device for Esp32StaWifiDriver<B> {
    type RxToken<'a>
        = StaRxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = StaTxToken<'a, B>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.tx.initialized {
            return None;
        }
        if self.tx.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut self.tx.lmac, &mut self.tx.tx_slot);
        }
        if self.tx.tx_slot.is_in_flight() || !self.tx.tx_pending_idle() {
            return None;
        }
        let frame = self.rx_queue.pop_slice()?;
        let rx_token = StaRxToken(frame);
        let tx_token = StaTxToken { tx: &mut self.tx };
        Some((rx_token, tx_token))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        if !self.tx.initialized {
            return None;
        }
        if self.tx.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut self.tx.lmac, &mut self.tx.tx_slot);
        }
        if !self.tx.tx_slot.is_in_flight() && self.tx.tx_pending_idle() {
            Some(StaTxToken { tx: &mut self.tx })
        } else {
            None
        }
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ethernet;
        caps.max_transmission_unit = STA_MAX_TRANSMISSION_UNIT;
        caps.max_burst_size = Some(RX_ETH_QUEUE_CAP);
        caps
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::dma_ring::DmaBuffer;
    use crate::dma_ring::WifiRxDmaDesc;
    use crate::dma_ring::RX_CTRL_LEN;
    use crate::lmac_mmio::MockWifiMmioBus;
    use esp32_cam_wpa2::ie::gen_wpa_ie;
    use esp32_cam_wpa2::ie::WPA_CIPHER_CCMP;
    use esp32_cam_wpa2::ie::WPA_KEY_MGMT_PSK;
    use esp32_cam_wpa2::ie::WPA_PROTO_RSN;
    use smoltcp::phy::Device;
    use smoltcp::phy::TxToken;
    use smoltcp::time::Instant;

    fn alloc_test_driver<B: WifiMmioBus>(bus: B) -> Pin<std::boxed::Box<Esp32StaWifiDriver<B>>> {
        let mut boxed = std::boxed::Box::<Esp32StaWifiDriver<B>>::new_uninit();
        Esp32StaWifiDriver::init_in_place(&mut boxed, bus);
        // JUSTIFICATION: Every field of `Esp32StaWifiDriver` was initialized
        // in-place by `Esp32StaWifiDriver::init_in_place`.
        // SAFETY: `boxed` is fully initialized and pinned on the heap.
        let init_box = unsafe { boxed.assume_init() };
        std::boxed::Box::into_pin(init_box)
    }

    /// Test-only shadow layout matching `#[repr(C, align(4))] WifiRxRing<8, 1600>`
    /// so driver tests can simulate hardware DMA writes into HW-owned slots.
    #[repr(C, align(4))]
    struct MockRxRingLayout {
        descs: core::cell::UnsafeCell<[WifiRxDmaDesc; 8]>,
        buffers: core::cell::UnsafeCell<[DmaBuffer<1600>; 8]>,
        head: usize,
        armed: bool,
        _pin: core::marker::PhantomPinned,
    }

    fn sim_hw_rx_slot(
        driver: &mut Esp32StaWifiDriver<MockWifiMmioBus>,
        idx: usize,
        rssi_byte: u8,
        rx_state: u8,
        sig_len: u16,
        desc_payload_len: usize,
        body: &[u8],
    ) {
        assert!(idx < 8);
        assert_eq!(
            core::mem::size_of::<WifiRxRing<8, 1600>>(),
            core::mem::size_of::<MockRxRingLayout>()
        );
        assert_eq!(
            core::mem::align_of::<WifiRxRing<8, 1600>>(),
            core::mem::align_of::<MockRxRingLayout>()
        );
        let desc_len = (RX_CTRL_LEN + desc_payload_len) as u32;
        let ring_ptr = core::ptr::addr_of_mut!(driver.rx_ring).cast::<MockRxRingLayout>();
        // JUSTIFICATION: Driver-level test simulating hardware DMA completion
        // into an armed `WifiRxRing<8, 1600>` slot via its `#[repr(C, align(4))]`
        // `UnsafeCell` storage.
        // SAFETY: `MockRxRingLayout` has identical `#[repr(C, align(4))]` field
        // order, size, and alignment as `WifiRxRing<8, 1600>`, `idx < 8`, and
        // `driver` is exclusively borrowed in a single-threaded host test.
        unsafe {
            let b = &mut (*(*ring_ptr).buffers.get())[idx].0;
            let mut words = [0u32; 7];
            words[0] = u32::from(rssi_byte);
            words[6] = (u32::from(rx_state) << 24) | u32::from(sig_len & 0x0FFF);
            for (w_idx, &val) in words.iter().enumerate() {
                let off = w_idx * 4;
                b[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
            let copy_len = body.len().min(1600 - RX_CTRL_LEN);
            b[RX_CTRL_LEN..RX_CTRL_LEN + copy_len].copy_from_slice(&body[..copy_len]);

            let d = &mut (*(*ring_ptr).descs.get())[idx];
            let word0 = WifiRxDmaDesc::SOF_BIT
                | WifiRxDmaDesc::EOF_BIT
                | ((desc_len & 0x0FFF) << 12)
                | (1600u32 & 0x0FFF);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(d.word0), word0);
        }
    }

    fn build_valid_rsn_beacon(bssid: [u8; 6], ssid: &[u8], ch: u8) -> ([u8; 128], usize) {
        let mut rsn = [0u8; 32];
        let rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut rsn,
        )
        .expect("rsn ie");
        let mut b = [0u8; 128];
        b[0] = 0x80;
        b[4..10].fill(0xFF);
        b[10..16].copy_from_slice(&bssid);
        b[16..22].copy_from_slice(&bssid);
        b[34] = 0x11;
        let mut p = 36;
        b[p] = 0;
        b[p + 1] = ssid.len() as u8;
        b[p + 2..p + 2 + ssid.len()].copy_from_slice(ssid);
        p += 2 + ssid.len();
        b[p..p + 3].copy_from_slice(&[3, 1, ch]);
        p += 3;
        b[p..p + rsn_len].copy_from_slice(&rsn[..rsn_len]);
        p += rsn_len;
        (b, p)
    }

    #[test]
    fn test_poll_fcs_stripping_and_runt_rejection() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        assert!(driver_pin
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .is_ok());
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };

        // Slot 0: Runt frame with <= 4 bytes (4 bytes payload + 28 bytes header).
        sim_hw_rx_slot(driver, 0, 0xC4, 0, 4, 4, &[0x11, 0x22, 0x33, 0x44]);

        // Slot 1: Valid frame with > 4 bytes payload (including 4-byte FCS).
        sim_hw_rx_slot(
            driver,
            1,
            0xC4,
            0,
            14,
            14,
            &[
                0x80, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xAA, 0xBB, 0xCC, 0xDD,
            ],
        );

        // Poll should process slot 0 (dropping runt and recycling it) and slot 1.
        assert!(driver.poll(100).is_ok());

        // Verify both descriptors have been recycled back to HW ownership.
        if let Some(d0) = driver.rx_ring.desc(0) {
            assert!(d0.is_owner_hw());
        }
        if let Some(d1) = driver.rx_ring.desc(1) {
            assert!(d1.is_owner_hw());
        }

        // Verify rx_ring is now empty and head advanced past both slots.
        assert_eq!(driver.rx_ring.pop_received(), RxPop::Empty);
        assert_eq!(driver.rx_ring.head_index(), 2);

        // Forward getters check.
        assert_eq!(driver.rssi(), -127);
        assert_eq!(driver.aid(), 0);
        assert_eq!(driver.scan_candidates().len(), 0);
    }

    #[test]
    fn test_poll_padded_descriptor_fcs_stripping_and_rx_state_drop() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        driver_pin
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .expect("init");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };
        #[cfg(miri)]
        let pass: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        #[cfg(not(miri))]
        let pass: &[u8] = b"password123";
        let cfg = StaConnectConfig::from_slices(b"PadNet", pass, None, -90).expect("cfg");
        driver.connect(cfg, 10).expect("connect");
        assert_eq!(driver.state(), StaState::Scanning);

        let bssid_bad = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x01];
        let bssid_fallback = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x02];
        let bssid_padded = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x03];

        // Slot 0: Valid beacon but ctrl.rx_state != 0 -> MUST be dropped.
        let (mut b0, l0) = build_valid_rsn_beacon(bssid_bad, b"PadNet", 1);
        b0[l0..l0 + 4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        sim_hw_rx_slot(
            driver,
            0,
            0xC4,
            0x01,
            (l0 + 4) as u16,
            l0 + 4,
            &b0[..l0 + 4],
        );

        // Slot 1: sig_len == 0 fallback (padded descriptor) -> MUST be dropped.
        let (mut b1, l1) = build_valid_rsn_beacon(bssid_fallback, b"PadNet", 1);
        b1[l1..l1 + 4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let padded_len1 = (l1 + 4 + 3) & !3;
        sim_hw_rx_slot(driver, 1, 0xC4, 0x00, 0, padded_len1, &b1[..padded_len1]);

        // Slot 2: Word-padded DMA descriptor (desc_payload_len > sig_len) with
        // valid sig_len = l2 + 4 -> FCS stripped cleanly at sig_len - 4,
        // preserving exact RSN IE tail bytes and recording candidate!
        let (mut b2, l2) = build_valid_rsn_beacon(bssid_padded, b"PadNet", 1);
        b2[l2..l2 + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]); // 4-byte FCS
        b2[l2 + 4..l2 + 8].copy_from_slice(&[0xEE, 0xEE, 0xEE, 0xEE]); // 4-byte DMA padding
        let sig_len2 = (l2 + 4) as u16;
        let desc_payload_len2 = l2 + 8;
        sim_hw_rx_slot(
            driver,
            2,
            0xC4,
            0x00,
            sig_len2,
            desc_payload_len2,
            &b2[..desc_payload_len2],
        );

        driver.poll(20).expect("poll");
        assert_eq!(driver.scan_candidates().len(), 1);
        assert_eq!(driver.scan_candidates()[0].bssid, bssid_padded);
    }

    #[test]
    fn test_poll_recycles_malformed_rx_descriptor_without_wedging() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        driver_pin
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .expect("init");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };
        #[cfg(miri)]
        let pass: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        #[cfg(not(miri))]
        let pass: &[u8] = b"password123";
        let cfg = StaConnectConfig::from_slices(b"NoWedge", pass, None, -90).expect("cfg");
        driver.connect(cfg, 10).expect("connect");

        // Slot 0: Malformed SW-owned descriptor (missing EOF — multi-descriptor
        // jumbo frame). Previously caused `poll()` to `break` and wedge forever.
        let ring_ptr = core::ptr::addr_of_mut!(driver.rx_ring).cast::<MockRxRingLayout>();
        // JUSTIFICATION: Host test simulates hardware writing a multi-descriptor
        // SOF-only slot without EOF into `WifiRxRing`.
        // SAFETY: `MockRxRingLayout` matches `WifiRxRing<8, 1600>` layout.
        unsafe {
            let d0 = &mut (*(*ring_ptr).descs.get())[0];
            let word0 = WifiRxDmaDesc::SOF_BIT | ((1600u32 & 0x0FFF) << 12) | (1600u32 & 0x0FFF);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(d0.word0), word0);
        }

        // Slot 1: Valid beacon right after the malformed descriptor.
        let bssid_ok = [0x02, 0xBB, 0x00, 0x00, 0x00, 0x01];
        let (mut b1, l1) = build_valid_rsn_beacon(bssid_ok, b"NoWedge", 1);
        b1[l1..l1 + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            driver,
            1,
            0xC4,
            0x00,
            (l1 + 4) as u16,
            l1 + 4,
            &b1[..l1 + 4],
        );

        driver.poll(20).expect("poll");

        // Slot 0 MUST be recycled back to HW and slot 1 MUST be processed!
        assert!(driver.rx_ring.desc(0).expect("d0").is_owner_hw());
        assert!(driver.rx_ring.desc(1).expect("d1").is_owner_hw());
        assert_eq!(driver.rx_ring.head_index(), 2);
        assert_eq!(driver.rx_ring.pop_received(), RxPop::Empty);
        assert_eq!(driver.scan_candidates().len(), 1);
        assert_eq!(driver.scan_candidates()[0].bssid, bssid_ok);
    }

    #[test]
    fn test_tx_drain_failure_keeps_tx_slot_in_flight() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        // Trigger immediate TX HW error while TX_ACTIVE stays stuck high so
        // `abort_and_drain_tx()` pulses MAC_INIT_REG_3C58 and returns
        // `TxDrainFailed` rapidly (including under Miri).
        bus.auto_tx_done = false;
        bus.auto_tx_err = 1;
        let mut driver_pin = alloc_test_driver(bus);
        driver_pin
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .expect("init");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };
        driver.lmac_mut().bus_mut().set_reg(
            crate::regs::MAC_CLK_RST_REG,
            crate::regs::MAC_CLK_RST_BIT_TX_ACTIVE,
        );

        let mut sink = DriverTxSink {
            lmac: &mut driver.tx.lmac,
            tx_slot: &mut driver.tx.tx_slot,
            tx_pending_active: false,
        };
        let frame1 = [0xAAu8; 24];
        let err1 = sink.send_mpdu(&frame1, WifiPhyRate::Rate1mL, false, 100);
        assert_eq!(err1, Err(StaError::Hardware(LmacError::TxDrainFailed)));
        // M-074: Slot MUST remain in_flight so DMA buffer cannot be overwritten.
        assert!(driver.tx_slot().is_in_flight());
        assert_eq!(&driver.tx_slot().buffer_slice()[..24], &frame1);

        // Second TX attempt MUST fail with TxDrainFailed (from TxBusy) and MUST
        // NOT overwrite the in-flight buffer contents.
        let mut sink2 = DriverTxSink {
            lmac: &mut driver.tx.lmac,
            tx_slot: &mut driver.tx.tx_slot,
            tx_pending_active: false,
        };
        let frame2 = [0x55u8; 24];
        let err2 = sink2.send_mpdu(&frame2, WifiPhyRate::Rate1mL, false, 101);
        assert_eq!(err2, Err(StaError::Hardware(LmacError::TxDrainFailed)));
        assert!(driver.tx_slot().is_in_flight());
        assert_eq!(&driver.tx_slot().buffer_slice()[..24], &frame1);

        // LOGIC-003: Once TX_ACTIVE clears (or abort reset drains), poll() and
        // subsequent send_mpdu() reclaim tx_slot cleanly instead of deadlocking.
        driver
            .lmac_mut()
            .bus_mut()
            .set_reg(crate::regs::MAC_CLK_RST_REG, 0);
        driver.poll(102).expect("poll reclaims drained tx_slot");
        assert!(!driver.tx_slot().is_in_flight());

        driver.lmac_mut().bus_mut().auto_tx_err = 0;
        driver.lmac_mut().bus_mut().auto_tx_done = true;
        let mut sink3 = DriverTxSink {
            lmac: &mut driver.tx.lmac,
            tx_slot: &mut driver.tx.tx_slot,
            tx_pending_active: false,
        };
        assert_eq!(
            sink3.send_mpdu(&frame2, WifiPhyRate::Rate1mL, false, 103),
            Ok(())
        );
        assert!(!driver.tx_slot().is_in_flight());
        assert_eq!(&driver.tx_slot().buffer_slice()[..24], &frame2);
    }

    #[test]
    fn test_tx_drain_failure_reclaimed_by_tx_sink_and_shutdown() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = false;
        bus.auto_tx_err = 1;
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .expect("init_pinned");

        // JUSTIFICATION: Driving sink and shutdown on heap-pinned local driver.
        // SAFETY: `driver` remains pinned on the heap for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        drv.lmac_mut().bus_mut().set_reg(
            crate::regs::MAC_CLK_RST_REG,
            crate::regs::MAC_CLK_RST_BIT_TX_ACTIVE,
        );

        let frame1 = [0x11u8; 24];
        {
            let mut sink = DriverTxSink {
                lmac: &mut drv.tx.lmac,
                tx_slot: &mut drv.tx.tx_slot,
                tx_pending_active: false,
            };
            assert_eq!(
                sink.send_mpdu(&frame1, WifiPhyRate::Rate1mL, false, 10),
                Err(StaError::Hardware(LmacError::TxDrainFailed))
            );
        }
        assert!(drv.tx_slot().is_in_flight());

        // Hardware drains before next send_mpdu without an intervening poll().
        drv.lmac_mut().bus_mut().auto_tx_err = 0;
        drv.lmac_mut().bus_mut().auto_tx_done = true;
        drv.lmac_mut()
            .bus_mut()
            .set_reg(crate::regs::MAC_CLK_RST_REG, 0);
        let frame2 = [0x22u8; 24];
        {
            let mut sink2 = DriverTxSink {
                lmac: &mut drv.tx.lmac,
                tx_slot: &mut drv.tx.tx_slot,
                tx_pending_active: false,
            };
            assert_eq!(
                sink2.send_mpdu(&frame2, WifiPhyRate::Rate1mL, false, 20),
                Ok(())
            );
        }
        assert!(!drv.tx_slot().is_in_flight());

        // Trigger another stuck TxDrainFailed, then confirm shutdown() reclaims
        // tx_slot after deinit_mac() gates MAC clocks.
        drv.lmac_mut().bus_mut().auto_tx_done = false;
        drv.lmac_mut().bus_mut().auto_tx_err = 1;
        drv.lmac_mut().bus_mut().set_reg(
            crate::regs::MAC_CLK_RST_REG,
            crate::regs::MAC_CLK_RST_BIT_TX_ACTIVE,
        );
        {
            let mut sink3 = DriverTxSink {
                lmac: &mut drv.tx.lmac,
                tx_slot: &mut drv.tx.tx_slot,
                tx_pending_active: false,
            };
            assert_eq!(
                sink3.send_mpdu(&frame1, WifiPhyRate::Rate1mL, false, 30),
                Err(StaError::Hardware(LmacError::TxDrainFailed))
            );
        }
        assert!(drv.tx_slot().is_in_flight());
        drv.shutdown();
        assert!(!drv.tx_slot().is_in_flight());
    }

    #[test]
    fn test_init_fails_when_phy_session_inactive() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        let mut driver = alloc_test_driver(bus);
        let res = driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]));
        assert_eq!(
            res,
            Err(DriverError::Phy(PhyBridgeError::PhySessionInactive))
        );
        assert!(!driver.is_initialized());
        assert!(!driver.rx_ring.is_armed());
    }

    #[test]
    fn test_oversized_tx_token_rejected_without_truncation() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        let mut driver_pin = alloc_test_driver(bus);
        driver_pin
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .expect("init");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };
        let tx = driver.transmit(Instant::from_millis(0)).expect("tx token");
        let seen_len = tx.consume(2000, |buf| buf.len());
        assert_eq!(seen_len, 2000);
        assert_eq!(driver.pending_eth_tx_failures(), 1);
        assert!(!driver.tx_slot().is_in_flight());
    }

    #[test]
    fn test_init_enables_11b_low_rate() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        let mut driver = alloc_test_driver(bus);
        assert!(driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .is_ok());

        let m = driver.lmac().bus();
        assert_eq!(m.reg(crate::regs::AUTOACK_RATE_INIT_REGS[7]), 0x0B0B_0B0B);
        assert_eq!(m.reg(crate::regs::AUTOACK_RATE_INIT_REGS[6]), 0x0B0B_0B0B);
        assert_eq!(
            m.reg(crate::regs::MAC_LOW_RATE_DISABLE_REG_6860) & 0x0000_0C00,
            0x0000_0C00
        );
        assert_eq!(
            m.reg(crate::regs::MAC_LOW_RATE_DISABLE_REG_687C) & 0x0000_0800,
            0x0000_0800
        );
    }

    struct SharedMockBus<'a>(&'a core::cell::RefCell<MockWifiMmioBus>);

    impl WifiMmioBus for SharedMockBus<'_> {
        fn read_reg(&self, addr: u32) -> u32 {
            self.0.borrow().read_reg(addr)
        }

        fn write_reg(&mut self, addr: u32, val: u32) {
            self.0.borrow_mut().write_reg(addr, val);
        }

        fn delay_us(&mut self, us: u32) {
            self.0.borrow_mut().delay_us(us);
        }

        fn mem_barrier(&mut self) {
            self.0.borrow_mut().mem_barrier();
        }
    }

    #[test]
    fn test_drop_initialized_driver_shuts_down_and_halts_dma() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut raw_bus = MockWifiMmioBus::new();
        raw_bus.auto_init_3d24 = true;
        let shared_bus = core::cell::RefCell::new(raw_bus);

        {
            let mut driver = alloc_test_driver(SharedMockBus(&shared_bus));
            driver
                .as_mut()
                .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
                .expect("init_pinned");

            assert!(driver.is_initialized());
            let snap = crate::phy_bridge::host_mock_snapshot();
            assert!(snap.rx_enabled);
            assert!(snap.bb_wdt_enabled);
            assert_eq!(snap.channel, 1);
            assert_eq!(snap.pwctrl_bg_calls, 1);
            assert_ne!(
                shared_bus.borrow().reg(crate::regs::RX_CTRL_REG) & crate::regs::RX_CTRL_BIT_ENABLE,
                0
            );
            assert_eq!(
                shared_bus.borrow().reg(crate::regs::INT_ENABLE_REG),
                crate::regs::INT_ENABLE_OPERATIONAL
            );
            // Exiting scope drops `driver` without an explicit `shutdown()`.
        }

        let snap_after = crate::phy_bridge::host_mock_snapshot();
        assert!(!snap_after.rx_enabled);
        assert!(!snap_after.bb_wdt_enabled);
        assert_eq!(
            shared_bus.borrow().reg(crate::regs::RX_CTRL_REG) & crate::regs::RX_CTRL_BIT_ENABLE,
            0
        );
        assert_eq!(shared_bus.borrow().reg(crate::regs::INT_ENABLE_REG), 0);
        assert_eq!(
            shared_bus.borrow().reg(crate::regs::MAC_CLK_RST_REG)
                & crate::regs::MAC_CLK_RST_MASK_UNGATE,
            crate::regs::MAC_CLK_RST_MASK_UNGATE
        );
    }

    #[test]
    fn test_init_mac_failure_disables_phy_rx() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        crate::phy_bridge::phy_switch_channel_20mhz(6).expect("pre-seed channel 6");

        // `auto_init_3d24` defaults to false, causing `init_mac` to time out
        // before `phy_enable_rx()`, Channel 1 tuning, or
        // `phy_run_tx_pwctrl_bg()` run.
        let bus = MockWifiMmioBus::new();
        let mut driver = alloc_test_driver(bus);
        let res = driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]));
        assert_eq!(res, Err(DriverError::Lmac(LmacError::MacResetTimeout)));
        assert!(!driver.is_initialized());
        let snap = crate::phy_bridge::host_mock_snapshot();
        assert!(!snap.rx_enabled);
        assert_eq!(snap.channel, 6);
        assert_eq!(snap.pwctrl_bg_calls, 0);
    }

    #[test]
    fn test_enter_ap_mode_shared_dma_rx_tx_and_exit() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let ap_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let cfg = ApConfig::for_setup_mac(ap_mac, 6);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };

        // Must fail before init.
        assert_eq!(driver.enter_ap_mode(cfg), Err(DriverError::NotInitialized));

        driver_pin
            .as_mut()
            .init_pinned(Some(ap_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };

        assert!(!driver.is_ap_mode());
        driver.enter_ap_mode(cfg).expect("enter_ap_mode");
        assert!(driver.is_ap_mode());
        assert_eq!(driver.channel(), 6);
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 6);
        assert_ne!(
            driver.lmac().bus().reg(crate::regs::RX_POLICY_BASE_REG)
                & crate::regs::RX_POLICY_PROMISC_BYPASS,
            0
        );

        // Poll emits initial Beacon through the shared TX DMA slot.
        driver.poll(10).expect("ap poll beacon");
        let mut expected_beacon = [0u8; 128];
        let beacon_len = crate::frames_80211::build_beacon(
            &ap_mac,
            b"KlipperCam-Setup-D4EC",
            6,
            100,
            10_000,
            0,
            &mut expected_beacon,
        )
        .expect("expected beacon");
        assert_eq!(
            &driver.tx_slot().buffer_slice()[..beacon_len],
            &expected_beacon[..beacon_len]
        );
        let beacon = crate::frames_80211::parse_beacon_or_probe_resp(
            &driver.tx_slot().buffer_slice()[..beacon_len],
            -35,
        )
        .expect("valid beacon in shared tx_slot");
        assert_eq!(beacon.bssid, ap_mac);
        assert_eq!(beacon.ssid, b"KlipperCam-Setup-D4EC");
        assert_eq!(beacon.channel, Some(6));

        // Feed AuthReq (slot 0), AssocReq (slot 1), Malformed (slot 2),
        // and ToDS=1 Data (slot 3) through the shared RX DMA ring.
        let mut auth = [0u8; 64];
        let auth_len =
            crate::frames_80211::build_open_auth_req(&mut auth, ap_mac, sta_mac, 1).expect("auth");
        auth[auth_len..auth_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            driver,
            0,
            0xC4,
            0,
            (auth_len + 4) as u16,
            auth_len + 4,
            &auth[..auth_len + 4],
        );

        let mut assoc = [0u8; 128];
        let assoc_len = crate::frames_80211::build_assoc_req(
            &mut assoc,
            ap_mac,
            sta_mac,
            b"KlipperCam-Setup-D4EC",
            &[],
            2,
            10,
        )
        .expect("assoc");
        assoc[assoc_len..assoc_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            driver,
            1,
            0xC4,
            0,
            (assoc_len + 4) as u16,
            assoc_len + 4,
            &assoc[..assoc_len + 4],
        );

        // Malformed SOF-only slot MUST be recycled without wedging AP mode.
        let ring_ptr = core::ptr::addr_of_mut!(driver.rx_ring).cast::<MockRxRingLayout>();
        // JUSTIFICATION: Host test injects a multi-descriptor SOF-only slot.
        // SAFETY: `MockRxRingLayout` matches `WifiRxRing<8, 1600>` layout.
        unsafe {
            let d2 = &mut (*(*ring_ptr).descs.get())[2];
            let word0 = WifiRxDmaDesc::SOF_BIT | ((1600u32 & 0x0FFF) << 12) | (1600u32 & 0x0FFF);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(d2.word0), word0);
        }

        let mut eth_in = [0u8; 32];
        eth_in[0..6].copy_from_slice(&ap_mac);
        eth_in[6..12].copy_from_slice(&sta_mac);
        eth_in[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_in[14..22].copy_from_slice(b"ap-hello");
        let mut data_mpdu = [0u8; 128];
        let data_len =
            crate::frames_80211::eth_to_80211_data(&mut data_mpdu, &eth_in[..22], ap_mac, 3, None)
                .expect("data mpdu");
        data_mpdu[data_len..data_len + 4].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        sim_hw_rx_slot(
            driver,
            3,
            0xC4,
            0,
            (data_len + 4) as u16,
            data_len + 4,
            &data_mpdu[..data_len + 4],
        );

        driver.poll(50).expect("ap poll rx");
        assert_eq!(driver.ap_associated_clients(), 1);
        assert_eq!(driver.ap_last_activity_ms(), 50);
        assert_eq!(driver.rx_queue_len(), 1);
        for idx in 0..4 {
            assert!(driver.rx_ring.desc(idx).expect("desc").is_owner_hw());
        }

        // Verify smoltcp::phy::Device::receive returns decapsulated Ethernet frame.
        let (rx_tok, tx_tok) = driver
            .receive(Instant::from_millis(50))
            .expect("smoltcp rx token");
        let mut seen = [0u8; 32];
        let seen_len = smoltcp::phy::RxToken::consume(rx_tok, |buf| {
            seen[..buf.len()].copy_from_slice(buf);
            buf.len()
        });
        assert_eq!(seen_len, 22);
        assert_eq!(&seen[14..22], b"ap-hello");

        // Verify smoltcp::phy::Device::transmit sends FromDS=1 Data to STA.
        tx_tok.consume(20, |buf| {
            buf[0..6].copy_from_slice(&sta_mac);
            buf[6..12].copy_from_slice(&ap_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..20].copy_from_slice(b"reply!");
        });
        assert_eq!(driver.pending_eth_tx_failures(), 0);
        assert_eq!(driver.tx_slot().buffer_slice()[1], 0x02); // FromDS=1

        driver.exit_ap_mode();
        assert!(!driver.is_ap_mode());
        assert_eq!(driver.ap_associated_clients(), 0);
        assert_eq!(driver.ap_last_activity_ms(), 0);
    }

    #[test]
    fn test_ap_mode_drop_shuts_down_and_halts_dma() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let ap_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let mut raw_bus = MockWifiMmioBus::new();
        raw_bus.auto_init_3d24 = true;
        raw_bus.auto_tx_done = true;
        let shared_bus = core::cell::RefCell::new(raw_bus);

        {
            let mut driver = alloc_test_driver(SharedMockBus(&shared_bus));
            driver
                .as_mut()
                .init_pinned(Some(ap_mac))
                .expect("init_pinned");
            // JUSTIFICATION: Entering AP mode mutates fields in place without
            // relocating the pinned DMA driver.
            // SAFETY: `driver` remains pinned for its entire lifetime.
            let drv = unsafe { driver.as_mut().get_unchecked_mut() };
            drv.enter_ap_mode(ApConfig::for_setup_mac(ap_mac, 1))
                .expect("enter_ap_mode");
            drv.poll(0).expect("ap poll");
            assert!(drv.is_ap_mode());
        }

        let snap_after = crate::phy_bridge::host_mock_snapshot();
        assert!(!snap_after.rx_enabled);
        assert!(!snap_after.bb_wdt_enabled);
        assert_eq!(
            shared_bus.borrow().reg(crate::regs::RX_CTRL_REG) & crate::regs::RX_CTRL_BIT_ENABLE,
            0
        );
        assert_eq!(shared_bus.borrow().reg(crate::regs::INT_ENABLE_REG), 0);
    }

    #[test]
    fn test_ap_tx_drain_failure_keeps_tx_slot_in_flight() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = false;
        bus.auto_tx_err = 1;
        let mut driver_pin = alloc_test_driver(bus);
        driver_pin
            .as_mut()
            .init_pinned(Some([0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC]))
            .expect("init");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };
        driver.lmac_mut().bus_mut().set_reg(
            crate::regs::MAC_CLK_RST_REG,
            crate::regs::MAC_CLK_RST_BIT_TX_ACTIVE,
        );

        let mut sink = ApDriverTxSink {
            lmac: &mut driver.tx.lmac,
            tx_slot: &mut driver.tx.tx_slot,
        };
        let frame1 = [0xAAu8; 24];
        let err1 = sink.send_mpdu(&frame1, WifiPhyRate::Rate1mL, false);
        assert_eq!(err1, Err(ApError::Hardware(LmacError::TxDrainFailed)));
        assert!(driver.tx_slot().is_in_flight());
        assert_eq!(&driver.tx_slot().buffer_slice()[..24], &frame1);

        driver.lmac_mut().bus_mut().auto_tx_err = 0;
        driver.lmac_mut().bus_mut().auto_tx_done = true;
        driver
            .lmac_mut()
            .bus_mut()
            .set_reg(crate::regs::MAC_CLK_RST_REG, 0);
        let frame2 = [0x33u8; 24];
        let mut sink2 = ApDriverTxSink {
            lmac: &mut driver.tx.lmac,
            tx_slot: &mut driver.tx.tx_slot,
        };
        assert_eq!(
            sink2.send_mpdu(&frame2, WifiPhyRate::Rate1mL, false),
            Ok(())
        );
        assert!(!driver.tx_slot().is_in_flight());
        assert_eq!(&driver.tx_slot().buffer_slice()[..24], &frame2);
    }

    #[test]
    fn test_driver_ap_stats_sta_none_and_ap_some() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        driver_pin
            .as_mut()
            .init_pinned(Some([0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC]))
            .expect("init");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };
        assert_eq!(driver.ap_stats(), None);

        driver
            .enter_ap_mode(ApConfig::for_setup_mac(
                [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC],
                1,
            ))
            .expect("enter ap");
        driver.poll(0).expect("poll");
        let stats = driver.ap_stats().expect("ap stats");
        assert_eq!(stats.beacons_ok, 1);
        assert_eq!(stats.beacons_err, 0);
    }

    #[test]
    fn test_init_enables_phy_rx_after_mac_init() {
        struct InitOrderBus {
            inner: MockWifiMmioBus,
            saw_rx_enabled_during_mmio: bool,
        }

        impl WifiMmioBus for InitOrderBus {
            fn read_reg(&self, addr: u32) -> u32 {
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                if crate::phy_bridge::host_mock_snapshot().rx_enabled {
                    self.saw_rx_enabled_during_mmio = true;
                }
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut inner = MockWifiMmioBus::new();
        inner.auto_init_3d24 = true;
        let bus = InitOrderBus {
            inner,
            saw_rx_enabled_during_mmio: false,
        };
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .expect("init_pinned");

        assert!(crate::phy_bridge::host_mock_snapshot().rx_enabled);
        // `enable_low_rate()` writes MMIO after `phy_enable_rx()`, while
        // `init_mac()` runs before `phy_enable_rx()`. Verify `rx_enabled`
        // was false during `init_mac()` by asserting only post-enable MMIO saw it.
        assert!(driver.lmac().bus().saw_rx_enabled_during_mmio);

        // Verify directly via MAC reset reg check: run a failing `init_mac` and
        // ensure `rx_enabled` was never turned on during MMIO writes.
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let fail_bus = InitOrderBus {
            inner: MockWifiMmioBus::new(),
            saw_rx_enabled_during_mmio: false,
        };
        let mut fail_driver = alloc_test_driver(fail_bus);
        let err = fail_driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]));
        assert_eq!(err, Err(DriverError::Lmac(LmacError::MacResetTimeout)));
        assert!(!fail_driver.lmac().bus().saw_rx_enabled_during_mmio);
        assert!(!crate::phy_bridge::host_mock_snapshot().rx_enabled);
    }

    #[test]
    fn test_ap_rx_accepts_silicon_stripped_padded_and_mock_fcs_frames() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let ap_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let cfg = ApConfig::for_setup_mac(ap_mac, 6);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(ap_mac))
            .expect("init_pinned");

        // JUSTIFICATION: Entering AP mode mutates fields in place without
        // relocating the pinned DMA driver.
        // SAFETY: `driver` remains pinned for its entire lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        drv.enter_ap_mode(cfg).expect("enter_ap_mode");
        drv.poll(10).expect("ap poll beacon");

        // Associate `sta_mac` first so `ApMacCore` accepts ToDS=1 Data MPDUs.
        let mut auth = [0u8; 64];
        let auth_len =
            crate::frames_80211::build_open_auth_req(&mut auth, ap_mac, sta_mac, 1).expect("auth");
        auth[auth_len..auth_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            0,
            0xC4,
            0,
            (auth_len + 4) as u16,
            auth_len + 4,
            &auth[..auth_len + 4],
        );

        let mut assoc = [0u8; 128];
        let assoc_len = crate::frames_80211::build_assoc_req(
            &mut assoc,
            ap_mac,
            sta_mac,
            b"KlipperCam-Setup-D4EC",
            &[],
            2,
            10,
        )
        .expect("assoc");
        assoc[assoc_len..assoc_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            1,
            0xC4,
            0,
            (assoc_len + 4) as u16,
            assoc_len + 4,
            &assoc[..assoc_len + 4],
        );
        drv.poll(20).expect("ap poll assoc");
        assert_eq!(drv.ap_associated_clients(), 1);

        // Slot 2: Silicon-stripped 4-byte-padded RX frame.
        // 35-byte Ethernet -> 53-byte 802.11 Data MPDU; silicon strips 4-byte
        // FCS and 4-byte-pads DMA payload to 56 bytes (`desc_len = 28 + 56`),
        // while `ctrl.sig_len` stays 57 (53 + 4).
        let mut eth_silicon = [0u8; 35];
        eth_silicon[0..6].copy_from_slice(&ap_mac);
        eth_silicon[6..12].copy_from_slice(&sta_mac);
        eth_silicon[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_silicon[14..35].copy_from_slice(b"0123456789abcdefghijk");
        let mut mpdu_silicon = [0u8; 64];
        let mpdu_silicon_len = crate::frames_80211::eth_to_80211_data(
            &mut mpdu_silicon,
            &eth_silicon,
            ap_mac,
            3,
            None,
        )
        .expect("silicon data mpdu");
        assert_eq!(mpdu_silicon_len, 53);
        mpdu_silicon[53..56].copy_from_slice(&[0xEE, 0xEE, 0xEE]);
        sim_hw_rx_slot(drv, 2, 0xC4, 0, 57, 56, &mpdu_silicon[..56]);

        // Slot 3: Mock FCS-included RX frame (`sig_len = 60`, `desc_len = 28 + 60`).
        // 38-byte Ethernet -> 56-byte 802.11 Data MPDU + 4-byte FCS = 60 bytes.
        let mut eth_mock = [0u8; 38];
        eth_mock[0..6].copy_from_slice(&ap_mac);
        eth_mock[6..12].copy_from_slice(&sta_mac);
        eth_mock[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_mock[14..38].copy_from_slice(b"mock-fcs-included-24byte");
        let mut mpdu_mock = [0u8; 64];
        let mpdu_mock_len =
            crate::frames_80211::eth_to_80211_data(&mut mpdu_mock, &eth_mock, ap_mac, 4, None)
                .expect("mock data mpdu");
        assert_eq!(mpdu_mock_len, 56);
        mpdu_mock[56..60].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        sim_hw_rx_slot(drv, 3, 0xC4, 0, 60, 60, &mpdu_mock[..60]);

        drv.poll(30).expect("ap poll data");
        assert_eq!(drv.rx_queue_len(), 2);

        let (rx_tok1, _) = drv
            .receive(Instant::from_millis(30))
            .expect("silicon rx token");
        let mut seen1 = [0u8; 64];
        let seen_len1 = smoltcp::phy::RxToken::consume(rx_tok1, |buf| {
            seen1[..buf.len()].copy_from_slice(buf);
            buf.len()
        });
        assert_eq!(seen_len1, 35);
        assert_eq!(&seen1[..35], &eth_silicon[..]);

        let (rx_tok2, _) = drv
            .receive(Instant::from_millis(30))
            .expect("mock rx token");
        let mut seen2 = [0u8; 64];
        let seen_len2 = smoltcp::phy::RxToken::consume(rx_tok2, |buf| {
            seen2[..buf.len()].copy_from_slice(buf);
            buf.len()
        });
        assert_eq!(seen_len2, 38);
        assert_eq!(&seen2[..38], &eth_mock[..]);
    }

    #[test]
    fn test_take_last_sta_error_captures_and_clears() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]))
            .expect("init_pinned");

        // JUSTIFICATION: Driving `poll()` / `connect()` on the stack-pinned
        // driver without relocating it.
        // SAFETY: `driver` remains pinned for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        assert_eq!(drv.take_last_sta_error(), None);

        #[cfg(miri)]
        let pass: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        #[cfg(not(miri))]
        let pass: &[u8] = b"password123";
        let cfg = StaConnectConfig::from_slices(b"MissingAp", pass, None, -90).expect("cfg");
        let mut now_ms = 1_000u64;
        drv.connect(cfg, now_ms).expect("connect");

        for _ in 1..13 {
            now_ms += 95;
            drv.poll(now_ms).expect("scan dwell poll");
        }
        now_ms += 95;
        let res = drv.poll(now_ms);
        assert_eq!(res, Err(DriverError::Sta(StaError::NoSuitableAp)));
        assert_eq!(drv.take_last_sta_error(), Some(StaError::NoSuitableAp));
        assert_eq!(drv.take_last_sta_error(), None);

        // Re-trigger via scan sweep and verify `connect()` clears `last_sta_error`.
        now_ms += 2_000;
        drv.connect(cfg, now_ms).expect("reconnect");
        for _ in 1..13 {
            now_ms += 95;
            drv.poll(now_ms).expect("scan dwell poll 2");
        }
        now_ms += 95;
        assert_eq!(
            drv.poll(now_ms),
            Err(DriverError::Sta(StaError::NoSuitableAp))
        );
        now_ms += 2_000;
        drv.connect(cfg, now_ms).expect("connect clears last error");
        assert_eq!(drv.take_last_sta_error(), None);
    }

    #[test]
    fn test_poll_rx_state_sw_crypto_passthrough_requires_protected_bit() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let bssid = [0x02, 0xCC, 0x00, 0x00, 0x00, 0x01];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        // JUSTIFICATION: Driving `connect()` and `poll()` on the heap-pinned
        // driver without relocating it.
        // SAFETY: `driver` remains pinned for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        #[cfg(miri)]
        let pass: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        #[cfg(not(miri))]
        let pass: &[u8] = b"password123";
        let cfg = StaConnectConfig::from_slices(b"Passthrough", pass, None, -90).expect("cfg");
        let mut now_ms = 1_000u64;
        drv.connect(cfg, now_ms).expect("connect");
        assert_eq!(drv.state(), StaState::Scanning);

        let (mut beacon, beacon_len) = build_valid_rsn_beacon(bssid, b"Passthrough", 1);
        beacon[beacon_len..beacon_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            0,
            0xC4,
            0x00,
            (beacon_len + 4) as u16,
            beacon_len + 4,
            &beacon[..beacon_len + 4],
        );
        now_ms += 10;
        drv.poll(now_ms).expect("beacon poll");
        assert_eq!(drv.scan_candidates().len(), 1);

        // Advance through remaining channels (2..=13) to enter AuthWait.
        for _ in 1..=13 {
            now_ms += 95;
            drv.poll(now_ms).expect("scan dwell");
        }
        assert_eq!(drv.state(), StaState::AuthWait);

        // Slot 1: Open Auth Response (seq=2, status=0) -> AssocWait.
        let mut auth_resp = [0u8; 34];
        auth_resp[0] = 0xB0;
        auth_resp[4..10].copy_from_slice(&sta_mac);
        auth_resp[10..16].copy_from_slice(&bssid);
        auth_resp[16..22].copy_from_slice(&bssid);
        auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());
        sim_hw_rx_slot(drv, 1, 0xC4, 0x00, 34, 34, &auth_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("auth resp poll");
        assert_eq!(drv.state(), StaState::AssocWait);

        // Slot 2: Assoc Response (status=0, aid=0xC001) -> FourWayWait.
        let mut assoc_resp = [0u8; 34];
        assoc_resp[0] = 0x10;
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0011u16.to_le_bytes());
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes());
        sim_hw_rx_slot(drv, 2, 0xC4, 0x00, 34, 34, &assoc_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("assoc resp poll");
        assert_eq!(drv.state(), StaState::FourWayWait);
        assert_eq!(drv.take_last_sta_error(), None);

        // Construct a Data MPDU addressed to `sta_mac` from `bssid`.
        let mut data_mpdu = [0u8; 52];
        data_mpdu[0] = 0x08;
        data_mpdu[4..10].copy_from_slice(&sta_mac);
        data_mpdu[10..16].copy_from_slice(&bssid);
        data_mpdu[16..22].copy_from_slice(&bssid);

        // 1. rx_state == 0xF5 with Protected=1 -> MUST pass `valid_frame` and reach STA FSM.
        data_mpdu[1] = 0x42; // FromDS=1 | Protected=1
        sim_hw_rx_slot(
            drv,
            3,
            0xC4,
            RX_STATE_SW_CRYPTO_PASSTHROUGH,
            52,
            52,
            &data_mpdu,
        );
        now_ms += 10;
        drv.poll(now_ms).expect("passthrough protected=1 poll");
        assert!(drv.take_last_sta_error().is_some());

        // 2. rx_state == 0xF5 with Protected=0 -> MUST be dropped before STA FSM.
        data_mpdu[1] = 0x02; // FromDS=1 | Protected=0
        sim_hw_rx_slot(
            drv,
            4,
            0xC4,
            RX_STATE_SW_CRYPTO_PASSTHROUGH,
            52,
            52,
            &data_mpdu,
        );
        now_ms += 10;
        drv.poll(now_ms).expect("passthrough protected=0 poll");
        assert_eq!(drv.take_last_sta_error(), None);

        // 3. rx_state == 0x01 with Protected=1 -> MUST be dropped before STA FSM.
        data_mpdu[1] = 0x42; // FromDS=1 | Protected=1
        sim_hw_rx_slot(drv, 5, 0xC4, 0x01, 52, 52, &data_mpdu);
        now_ms += 10;
        drv.poll(now_ms).expect("rx_state 0x01 poll");
        assert_eq!(drv.take_last_sta_error(), None);
    }

    #[test]
    fn test_poll_accepts_hw_ccmp_decrypted_protected_data_mpdu() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let bssid = [0x02, 0xCC, 0x00, 0x00, 0x00, 0x01];
        let sa = [0x02, 0xDD, 0xEE, 0xFF, 0x00, 0x02];
        let hex_psk = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pmk = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        // JUSTIFICATION: Driving `connect()` and `poll()` on the heap-pinned
        // driver without relocating it.
        // SAFETY: `driver` remains pinned for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        assert!(!drv.lmac().is_sta_hw_crypto_enabled());

        let cfg = StaConnectConfig::from_slices(b"HwCrypto", hex_psk, None, -90).expect("cfg");
        let mut now_ms = 1_000u64;
        drv.connect(cfg, now_ms).expect("connect");

        let (mut beacon, beacon_len) = build_valid_rsn_beacon(bssid, b"HwCrypto", 1);
        beacon[beacon_len..beacon_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            0,
            0xC4,
            0x00,
            (beacon_len + 4) as u16,
            beacon_len + 4,
            &beacon[..beacon_len + 4],
        );
        now_ms += 10;
        drv.poll(now_ms).expect("beacon poll");

        for _ in 1..=13 {
            now_ms += 95;
            drv.poll(now_ms).expect("scan dwell");
        }
        assert_eq!(drv.state(), StaState::AuthWait);

        let mut auth_resp = [0u8; 34];
        auth_resp[0] = 0xB0;
        auth_resp[4..10].copy_from_slice(&sta_mac);
        auth_resp[10..16].copy_from_slice(&bssid);
        auth_resp[16..22].copy_from_slice(&bssid);
        auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());
        sim_hw_rx_slot(drv, 1, 0xC4, 0x00, 34, 34, &auth_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("auth resp poll");
        assert_eq!(drv.state(), StaState::AssocWait);

        let mut assoc_resp = [0u8; 34];
        assoc_resp[0] = 0x10;
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0011u16.to_le_bytes());
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes());
        sim_hw_rx_slot(drv, 2, 0xC4, 0x00, 34, 34, &assoc_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("assoc resp poll");
        assert_eq!(drv.state(), StaState::FourWayWait);

        // Slot 3: EAPOL M1 (FromDS=1, unencrypted).
        let anonce = [0x11u8; 32];
        let mut m1 = [0u8; 32 + 99 + 4];
        m1[0] = 0x08;
        m1[1] = 0x02;
        m1[4..10].copy_from_slice(&sta_mac);
        m1[10..16].copy_from_slice(&bssid);
        m1[16..22].copy_from_slice(&bssid);
        m1[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m1[32..32 + 99];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 1;
            eapol[17..49].copy_from_slice(&anonce);
        }
        sim_hw_rx_slot(drv, 3, 0xC4, 0x00, m1.len() as u16, m1.len(), &m1);
        now_ms += 10;
        drv.poll(now_ms).expect("M1 poll");

        let mut snonce = [0u8; 32];
        snonce.copy_from_slice(&drv.tx_slot().buffer_slice()[32 + 17..32 + 49]);
        let ptk = esp32_cam_wpa2::kdf::wpa_pmk_to_ptk(
            &pmk,
            b"Pairwise key expansion",
            &bssid,
            &sta_mac,
            &anonce,
            &snonce,
            false,
        );

        // Slot 4: EAPOL M3 with wrapped RSN IE + GTK KDE (key_id=1).
        let mut ap_rsn = [0u8; 32];
        let ap_rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut ap_rsn,
        )
        .expect("ap rsn");
        assert_eq!(ap_rsn_len, 22);
        let gtk = [0x99u8; 16];
        let mut plain_kd = [0u8; 48];
        plain_kd[..22].copy_from_slice(&ap_rsn[..22]);
        plain_kd[22] = 0xDD;
        plain_kd[23] = 22;
        plain_kd[24..27].copy_from_slice(&[0x00, 0x0F, 0xAC]);
        plain_kd[27] = 0x01;
        plain_kd[28] = 1; // GTK key_id = 1
        plain_kd[30..46].copy_from_slice(&gtk);
        plain_kd[46] = 0xDD;
        let mut wrapped_kd = [0u8; 56];
        esp32_cam_wpa2::crypto::aes_wrap(&ptk.kek, &plain_kd, &mut wrapped_kd).expect("aes_wrap");

        let mut m3 = [0u8; 32 + 99 + 56 + 4];
        m3[0] = 0x08;
        m3[1] = 0x02;
        m3[4..10].copy_from_slice(&sta_mac);
        m3[10..16].copy_from_slice(&bssid);
        m3[16..22].copy_from_slice(&bssid);
        m3[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m3[32..32 + 99 + 56];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&((95 + 56) as u16).to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x13CAu16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 2;
            eapol[17..49].copy_from_slice(&anonce);
            eapol[97..99].copy_from_slice(&(56u16).to_be_bytes());
            eapol[99..99 + 56].copy_from_slice(&wrapped_kd);
            let mic = esp32_cam_wpa2::crypto::hmac_sha1_vector(&ptk.kck, &[&eapol[..]]);
            eapol[81..97].copy_from_slice(&mic[..16]);
        }
        sim_hw_rx_slot(drv, 4, 0xC4, 0x00, m3.len() as u16, m3.len(), &m3);
        now_ms += 10;
        drv.poll(now_ms).expect("M3 poll");

        assert_eq!(drv.state(), StaState::Connected);
        assert!(drv.lmac().is_sta_hw_crypto_enabled());
        assert_eq!(drv.take_last_sta_error(), None);

        // Slot 5: Forged unencrypted Protected=1 FromDS=1 Data MPDU (`rx_state == 0`)
        // with LLC/SNAP prefix and zero MIC MUST be rejected (LOGIC-002).
        // 24B HDR + 8B CCMP IV (PN=1, ExtIV=1, KeyID=0) + 8B LLC/SNAP + 6B payload + 8B MIC = 54B.
        // Slot 5: Hardware-decrypted Protected=1 FromDS=1 Data MPDU (`rx_state == 0`)
        // with invalid ExtIV=0 MUST still be rejected with CryptoError.
        let mut bad_hw_mpdu = [0u8; 48];
        bad_hw_mpdu[0] = 0x08;
        bad_hw_mpdu[1] = 0x42; // FromDS=1 | Protected=1
        bad_hw_mpdu[4..10].copy_from_slice(&sta_mac);
        bad_hw_mpdu[10..16].copy_from_slice(&bssid);
        bad_hw_mpdu[16..22].copy_from_slice(&sa);
        bad_hw_mpdu[24] = 1; // PN0 = 1
        bad_hw_mpdu[27] = 0x00; // ExtIV=0 (invalid)
        bad_hw_mpdu[32..40].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        bad_hw_mpdu[40..46].copy_from_slice(b"HWCCMP");
        // On ESP32 silicon, 46B HW-decrypted MPDU + 8B MIC + 4B FCS => sig_len=58, dma_len=48.
        sim_hw_rx_slot(drv, 5, 0xC4, 0x00, 58, 48, &bad_hw_mpdu);
        now_ms += 10;
        drv.poll(now_ms).expect("bad extiv data poll");
        assert_eq!(
            drv.take_last_sta_error(),
            Some(crate::sta_fsm::StaError::Frame(
                crate::frames_80211::FrameError::CryptoError
            ))
        );
        assert_eq!(drv.rx_queue_len(), 0);

        // Slot 6: Silicon-accurate hardware-decrypted Protected=1 FromDS=1 Data MPDU
        // (`rx_state == 0`, 8B CCMP IV retained, 8B MIC + 4B FCS stripped, 4-byte padded).
        let mut hw_mpdu = bad_hw_mpdu;
        hw_mpdu[27] = 0x20; // ExtIV=1, KeyID=0
        sim_hw_rx_slot(drv, 6, 0xC4, 0x00, 58, 48, &hw_mpdu);
        now_ms += 10;
        drv.poll(now_ms).expect("hw-decrypted data poll");
        assert_eq!(drv.take_last_sta_error(), None);
        assert_eq!(drv.rx_queue_len(), 1);

        let (rx_tok, _) = drv
            .receive(Instant::from_millis(now_ms as i64))
            .expect("smoltcp rx token");
        let mut seen = [0u8; 32];
        let seen_len = smoltcp::phy::RxToken::consume(rx_tok, |buf| {
            seen[..buf.len()].copy_from_slice(buf);
            buf.len()
        });
        assert_eq!(seen_len, 20);
        assert_eq!(&seen[0..6], &sta_mac);
        assert_eq!(&seen[6..12], &sa);
        assert_eq!(&seen[12..14], &[0x08, 0x00]);
        assert_eq!(&seen[14..20], b"HWCCMP");

        drv.disconnect(3, now_ms + 10).expect("disconnect");
        assert!(!drv.lmac().is_sta_hw_crypto_enabled());
    }

    #[test]
    fn scan_nearby_networks_dedups_excludes_sorts_and_restores_ap_channel() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let ap_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let cfg = ApConfig::for_setup_mac(ap_mac, 6);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };

        let mut out = [DiscoveredNetwork::empty(); MAX_DISCOVERED_NETWORKS];
        assert_eq!(
            driver.scan_nearby_networks(0, || 0, || {}, b"KlipperCam-Setup-D4EC", &mut out),
            Err(DriverError::NotInitialized)
        );

        driver_pin
            .as_mut()
            .init_pinned(Some(ap_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let driver = unsafe { driver_pin.as_mut().get_unchecked_mut() };
        driver.enter_ap_mode(cfg).expect("enter_ap_mode");
        assert_eq!(driver.channel(), 6);
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 6);

        // Slot 0: Self-AP beacon (must be excluded by `exclude_ssid`).
        let mut b_self = [0u8; 128];
        let len_self = crate::frames_80211::build_beacon(
            &ap_mac,
            b"KlipperCam-Setup-D4EC",
            6,
            100,
            10_000,
            0,
            &mut b_self,
        )
        .expect("self beacon");
        sim_hw_rx_slot(
            driver,
            0,
            (-30i8) as u8,
            0x00,
            (len_self + 4) as u16,
            len_self,
            &b_self[..len_self],
        );

        // Slot 1: Encrypted network "HomeNet" at -70 dBm on ch 1.
        let (b_home_weak, len_home_weak) =
            build_valid_rsn_beacon([0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01], b"HomeNet", 1);
        sim_hw_rx_slot(
            driver,
            1,
            (-70i8) as u8,
            0x00,
            (len_home_weak + 4) as u16,
            len_home_weak,
            &b_home_weak[..len_home_weak],
        );

        // Slot 2: Duplicate "HomeNet" at stronger -45 dBm on ch 1.
        let (b_home_strong, len_home_strong) =
            build_valid_rsn_beacon([0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x02], b"HomeNet", 1);
        sim_hw_rx_slot(
            driver,
            2,
            (-45i8) as u8,
            0x00,
            (len_home_strong + 4) as u16,
            len_home_strong,
            &b_home_strong[..len_home_strong],
        );

        // Slot 3: Open network "GuestNet" at -55 dBm on ch 11.
        let mut b_guest = [0u8; 128];
        let len_guest = crate::frames_80211::build_beacon(
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
            b"GuestNet",
            11,
            100,
            10_000,
            0,
            &mut b_guest,
        )
        .expect("guest beacon");
        sim_hw_rx_slot(
            driver,
            3,
            (-55i8) as u8,
            0x00,
            (len_guest + 4) as u16,
            len_guest,
            &b_guest[..len_guest],
        );

        let mut now_ms = 0u64;
        let mut wdt_feeds = 0usize;
        let found = driver
            .scan_nearby_networks(
                5,
                || {
                    now_ms += 5;
                    now_ms
                },
                || {
                    wdt_feeds += 1;
                },
                b"KlipperCam-Setup-D4EC",
                &mut out,
            )
            .expect("scan_nearby_networks");

        assert_eq!(found, 2);
        assert!(wdt_feeds >= 11);
        assert_eq!(out[0].ssid_str(), Some("HomeNet"));
        assert_eq!(out[0].rssi, -45);
        assert_eq!(out[0].channel, 1);
        assert!(out[0].encrypted);

        assert_eq!(out[1].ssid_str(), Some("GuestNet"));
        assert_eq!(out[1].rssi, -55);
        assert_eq!(out[1].channel, 11);
        assert!(!out[1].encrypted);

        // Channel must be restored to AP channel 6.
        assert_eq!(driver.channel(), 6);
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 6);
    }

    #[test]
    fn test_rx_dma_reload_batched_and_burst_capacity_aligned() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        assert_eq!(
            core::mem::size_of::<StaRxToken<'_>>(),
            core::mem::size_of::<&[u8]>()
        );

        let ap_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let cfg = ApConfig::for_setup_mac(ap_mac, 6);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(ap_mac))
            .expect("init_pinned");

        // JUSTIFICATION: Driving AP mode and RX burst assertions on a pinned local driver.
        // SAFETY: `driver` remains pinned for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        assert_eq!(drv.capabilities().max_burst_size, Some(MAX_RX_PER_POLL));
        assert_eq!(MAX_RX_PER_POLL, RX_ETH_QUEUE_CAP);

        drv.enter_ap_mode(cfg).expect("enter_ap_mode");
        drv.poll(10).expect("ap beacon poll");

        // Associate `sta_mac`.
        let mut auth = [0u8; 64];
        let auth_len =
            crate::frames_80211::build_open_auth_req(&mut auth, ap_mac, sta_mac, 1).expect("auth");
        sim_hw_rx_slot(
            drv,
            0,
            0xC4,
            0,
            (auth_len + 4) as u16,
            auth_len,
            &auth[..auth_len],
        );

        let mut assoc = [0u8; 128];
        let assoc_len = crate::frames_80211::build_assoc_req(
            &mut assoc,
            ap_mac,
            sta_mac,
            b"KlipperCam-Setup-D4EC",
            &[],
            2,
            10,
        )
        .expect("assoc");
        sim_hw_rx_slot(
            drv,
            1,
            0xC4,
            0,
            (assoc_len + 4) as u16,
            assoc_len,
            &assoc[..assoc_len],
        );

        let reloads_before_assoc = drv.lmac().bus().rx_ctrl_reload_count;
        drv.poll(20).expect("poll 2 frames");
        // 2 frames recycled -> 1 post-loop reload.
        assert_eq!(
            drv.lmac().bus().rx_ctrl_reload_count,
            reloads_before_assoc + 1
        );
        assert_eq!(drv.ap_associated_clients(), 1);

        // Fill all 8 RX ring descriptors starting at `head_index() == 2` with
        // valid Data frames (wrapping around ring) -> 8 frames recycled in one
        // poll should trigger exactly 2 reloads (every 4 frames, zero post-loop
        // duplicate), enqueue all 8 Ethernet frames without overflow, and allow
        // consuming `StaRxToken` alongside `StaTxToken`.
        let head = drv.rx_ring.head_index();
        for offset in 0..8usize {
            let slot = (head + offset) % 8;
            let mut eth = [0u8; 24];
            eth[0..6].copy_from_slice(&ap_mac);
            eth[6..12].copy_from_slice(&sta_mac);
            eth[12..14].copy_from_slice(&[0x08, 0x00]);
            eth[14..24].copy_from_slice(b"burst-0000");
            eth[23] = b'0' + (offset as u8);
            let mut mpdu = [0u8; 64];
            let mlen = crate::frames_80211::eth_to_80211_data(
                &mut mpdu,
                &eth,
                ap_mac,
                (10 + offset) as u16,
                None,
            )
            .expect("data mpdu");
            sim_hw_rx_slot(drv, slot, 0xC4, 0, (mlen + 4) as u16, mlen, &mpdu[..mlen]);
        }

        let reloads_before_burst = drv.lmac().bus().rx_ctrl_reload_count;
        drv.poll(30).expect("poll 8-frame burst");
        assert_eq!(
            drv.lmac().bus().rx_ctrl_reload_count,
            reloads_before_burst + 2
        );
        assert_eq!(drv.rx_queue_len(), 8);
        assert_eq!(drv.rx_dropped_overflow(), 0);

        for offset in 0..8usize {
            let (rx_tok, tx_tok) = drv
                .receive(Instant::from_millis(30))
                .expect("burst rx token");
            let mut seen_tag = 0u8;
            smoltcp::phy::RxToken::consume(rx_tok, |buf| {
                assert_eq!(buf.len(), 24);
                seen_tag = buf[23];
            });
            assert_eq!(seen_tag, b'0' + (offset as u8));
            // Verify TxToken works simultaneously while RxToken borrowed RX queue.
            tx_tok.consume(20, |buf| {
                buf[0..6].copy_from_slice(&sta_mac);
                buf[6..12].copy_from_slice(&ap_mac);
                buf[12..14].copy_from_slice(&[0x08, 0x00]);
                buf[14..20].copy_from_slice(b"ack-rx");
            });
            assert_eq!(drv.pending_eth_tx_failures(), 0);
        }
        assert_eq!(drv.rx_queue_len(), 0);

        // 5-frame batch -> 1 reload at frame 4 + 1 post-loop reload = 2 reloads.
        let head2 = drv.rx_ring.head_index();
        for offset in 0..5usize {
            let slot = (head2 + offset) % 8;
            let mut eth = [0u8; 20];
            eth[0..6].copy_from_slice(&ap_mac);
            eth[6..12].copy_from_slice(&sta_mac);
            eth[12..14].copy_from_slice(&[0x08, 0x00]);
            eth[14..20].copy_from_slice(b"five00");
            let mut mpdu = [0u8; 64];
            let mlen = crate::frames_80211::eth_to_80211_data(
                &mut mpdu,
                &eth,
                ap_mac,
                (30 + offset) as u16,
                None,
            )
            .expect("five mpdu");
            sim_hw_rx_slot(drv, slot, 0xC4, 0, (mlen + 4) as u16, mlen, &mpdu[..mlen]);
        }
        let reloads_before_five = drv.lmac().bus().rx_ctrl_reload_count;
        drv.poll(40).expect("poll 5 frames");
        assert_eq!(
            drv.lmac().bus().rx_ctrl_reload_count,
            reloads_before_five + 2
        );
        assert_eq!(drv.rx_queue_len(), 5);
    }

    #[test]
    fn test_group_key_rekey_eapol_and_replay_pn_succeed_when_rx_queue_full() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let bssid = [0x02, 0xCC, 0x00, 0x00, 0x00, 0x01];
        let sa = [0x02, 0xDD, 0xEE, 0xFF, 0x00, 0x02];
        let hex_psk = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pmk = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        // JUSTIFICATION: Driving full RX queue + Group Key M1 on a heap-pinned local driver.
        // SAFETY: `driver` remains pinned on the heap for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        let cfg = StaConnectConfig::from_slices(b"RekeyFullQ", hex_psk, None, -90).expect("cfg");
        let mut now_ms = 1_000u64;
        drv.connect(cfg, now_ms).expect("connect");

        let (mut beacon, beacon_len) = build_valid_rsn_beacon(bssid, b"RekeyFullQ", 1);
        beacon[beacon_len..beacon_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            0,
            0xC4,
            0x00,
            (beacon_len + 4) as u16,
            beacon_len + 4,
            &beacon[..beacon_len + 4],
        );
        now_ms += 10;
        drv.poll(now_ms).expect("beacon poll");
        for _ in 1..=13 {
            now_ms += 95;
            drv.poll(now_ms).expect("scan dwell");
        }
        assert_eq!(drv.state(), StaState::AuthWait);

        let mut auth_resp = [0u8; 34];
        auth_resp[0] = 0xB0;
        auth_resp[4..10].copy_from_slice(&sta_mac);
        auth_resp[10..16].copy_from_slice(&bssid);
        auth_resp[16..22].copy_from_slice(&bssid);
        auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());
        sim_hw_rx_slot(drv, 1, 0xC4, 0x00, 34, 34, &auth_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("auth poll");

        let mut assoc_resp = [0u8; 34];
        assoc_resp[0] = 0x10;
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0011u16.to_le_bytes());
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes());
        sim_hw_rx_slot(drv, 2, 0xC4, 0x00, 34, 34, &assoc_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("assoc poll");

        let anonce = [0x22u8; 32];
        let mut m1 = [0u8; 32 + 99 + 4];
        m1[0] = 0x08;
        m1[1] = 0x02;
        m1[4..10].copy_from_slice(&sta_mac);
        m1[10..16].copy_from_slice(&bssid);
        m1[16..22].copy_from_slice(&bssid);
        m1[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m1[32..32 + 99];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 1;
            eapol[17..49].copy_from_slice(&anonce);
        }
        sim_hw_rx_slot(drv, 3, 0xC4, 0x00, m1.len() as u16, m1.len(), &m1);
        now_ms += 10;
        drv.poll(now_ms).expect("M1 poll");

        let mut snonce = [0u8; 32];
        snonce.copy_from_slice(&drv.tx_slot().buffer_slice()[32 + 17..32 + 49]);
        let ptk = esp32_cam_wpa2::kdf::wpa_pmk_to_ptk(
            &pmk,
            b"Pairwise key expansion",
            &bssid,
            &sta_mac,
            &anonce,
            &snonce,
            false,
        );

        let mut ap_rsn = [0u8; 32];
        let ap_rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut ap_rsn,
        )
        .expect("ap rsn");
        let gtk1 = [0x99u8; 16];
        let mut plain_kd = [0u8; 48];
        plain_kd[..ap_rsn_len].copy_from_slice(&ap_rsn[..ap_rsn_len]);
        plain_kd[22] = 0xDD;
        plain_kd[23] = 22;
        plain_kd[24..27].copy_from_slice(&[0x00, 0x0F, 0xAC]);
        plain_kd[27] = 0x01;
        plain_kd[28] = 1;
        plain_kd[30..46].copy_from_slice(&gtk1);
        plain_kd[46] = 0xDD;
        let mut wrapped_kd = [0u8; 56];
        esp32_cam_wpa2::crypto::aes_wrap(&ptk.kek, &plain_kd, &mut wrapped_kd).expect("aes_wrap");

        let mut m3 = [0u8; 32 + 99 + 56 + 4];
        m3[0] = 0x08;
        m3[1] = 0x02;
        m3[4..10].copy_from_slice(&sta_mac);
        m3[10..16].copy_from_slice(&bssid);
        m3[16..22].copy_from_slice(&bssid);
        m3[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m3[32..32 + 99 + 56];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&((95 + 56) as u16).to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x13CAu16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 2;
            eapol[17..49].copy_from_slice(&anonce);
            eapol[97..99].copy_from_slice(&(56u16).to_be_bytes());
            eapol[99..99 + 56].copy_from_slice(&wrapped_kd);
            let mic = esp32_cam_wpa2::crypto::hmac_sha1_vector(&ptk.kck, &[&eapol[..]]);
            eapol[81..97].copy_from_slice(&mic[..16]);
        }
        sim_hw_rx_slot(drv, 4, 0xC4, 0x00, m3.len() as u16, m3.len(), &m3);
        now_ms += 10;
        drv.poll(now_ms).expect("M3 poll");
        assert_eq!(drv.state(), StaState::Connected);

        // Fill rx_queue to 8/8 using CCMP-protected FromDS Data frames (PN 1..=8).
        for pn in 1u64..=8 {
            let mut hdr = [0u8; 24];
            hdr[0] = 0x08;
            hdr[1] = 0x42; // FromDS=1 | Protected=1
            hdr[4..10].copy_from_slice(&sta_mac);
            hdr[10..16].copy_from_slice(&bssid);
            hdr[16..22].copy_from_slice(&sa);
            hdr[22..24].copy_from_slice(&((pn as u16) << 4).to_le_bytes());
            let pt = [
                0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, b'D', pn as u8,
            ];
            let mut enc = [0u8; 64];
            let enc_len =
                esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(&ptk.tk, 0, pn, &hdr, &pt, &mut enc)
                    .expect("ccmp data");
            drv.push_mock_rx_mpdu(&enc[..enc_len], -45)
                .expect("fill rx_queue");
        }
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP);
        assert_eq!(drv.rx_dropped_overflow(), 0);

        // With rx_queue FULL (8/8), inject a valid CCMP-encrypted Group Key
        // Handshake M1 (PN=9, GTK key_id=2) via RX DMA ring + poll().
        let gtk2 = [0x5Au8; 16];
        let mut gm1_plain_kd = [0u8; 24];
        gm1_plain_kd[0] = 0xDD;
        gm1_plain_kd[1] = 22;
        gm1_plain_kd[2..5].copy_from_slice(&[0x00, 0x0F, 0xAC]);
        gm1_plain_kd[5] = 0x01;
        gm1_plain_kd[6] = 2; // GTK key_id = 2
        gm1_plain_kd[8..24].copy_from_slice(&gtk2);
        let mut gm1_wrapped_kd = [0u8; 32];
        esp32_cam_wpa2::crypto::aes_wrap(&ptk.kek, &gm1_plain_kd, &mut gm1_wrapped_kd)
            .expect("wrap gtk2");

        let mut gm1_eapol = [0u8; 8 + 99 + 32];
        gm1_eapol[0..8].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut gm1_eapol[8..];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&((95 + 32) as u16).to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x1382u16.to_be_bytes()); // !Pair | Ack | MIC | Sec | Enc | kver=2
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 3; // replay_counter = 3
            eapol[97..99].copy_from_slice(&(32u16).to_be_bytes());
            eapol[99..99 + 32].copy_from_slice(&gm1_wrapped_kd);
            let mic = esp32_cam_wpa2::crypto::hmac_sha1_vector(&ptk.kck, &[&eapol[..]]);
            eapol[81..97].copy_from_slice(&mic[..16]);
        }

        let mut gm1_hdr = [0u8; 24];
        gm1_hdr[0] = 0x08;
        gm1_hdr[1] = 0x42; // FromDS=1 | Protected=1
        gm1_hdr[4..10].copy_from_slice(&sta_mac);
        gm1_hdr[10..16].copy_from_slice(&bssid);
        gm1_hdr[16..22].copy_from_slice(&bssid);
        gm1_hdr[22..24].copy_from_slice(&(9u16 << 4).to_le_bytes());

        let mut gm1_enc = [0u8; 256];
        let gm1_len = esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(
            &ptk.tk,
            0,
            9,
            &gm1_hdr,
            &gm1_eapol,
            &mut gm1_enc,
        )
        .expect("encrypt gm1");
        let gm1_slot = drv.rx_ring.head_index();
        // Software-crypto passthrough (0xF5) with FCS included so STA decrypts via CCMP.
        gm1_enc[gm1_len..gm1_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            gm1_slot,
            0xC4,
            RX_STATE_SW_CRYPTO_PASSTHROUGH,
            (gm1_len + 4) as u16,
            gm1_len + 4,
            &gm1_enc[..gm1_len + 4],
        );

        let tx_writes_before = drv.lmac().bus().write_count;
        now_ms += 10;
        drv.poll(now_ms)
            .expect("poll Group Key M1 while rx_queue full");
        // Group Key M1 must NOT be dropped as overflow and MUST transmit Group Key M2.
        assert_eq!(drv.rx_dropped_overflow(), 0);
        assert_eq!(drv.take_last_sta_error(), None);
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP);
        assert!(drv.lmac().bus().write_count > tx_writes_before);

        // Verify TX slot holds the encrypted Group Key M2 EAPOL response (Key Info = 0x0302).
        let tx_frame_len = drv.tx_slot().desc().payload_len() as usize;
        assert!(tx_frame_len > 4);
        let tx_mpdu = &drv.tx_slot().buffer_slice()[..tx_frame_len - 4];
        let mut gm2_plain = [0u8; 256];
        let (gm2_pt_len, _, _) =
            esp32_cam_wpa2::crypto::ccm::ccmp_decrypt_mpdu(&ptk.tk, tx_mpdu, &mut gm2_plain)
                .expect("decrypt Group Key M2 in tx_slot");
        assert!(gm2_pt_len >= 8 + 99);
        assert_eq!(&gm2_plain[6..8], &[0x88, 0x8E]);
        assert_eq!(&gm2_plain[8 + 5..8 + 7], &0x0302u16.to_be_bytes());
        assert_eq!(gm2_plain[8 + 16], 3);

        // Pop 1 Ethernet frame (`rx_queue_len() == 7`), then replay PN=9 -> MUST
        // fail with `ReplayDetected`, proving PN tracking ran even on full queue.
        let (rx_tok, _) = drv
            .receive(Instant::from_millis(now_ms as i64))
            .expect("pop 1");
        smoltcp::phy::RxToken::consume(rx_tok, |_| {});
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP - 1);
        assert_eq!(
            drv.push_mock_rx_mpdu(&gm1_enc[..gm1_len], -45),
            Err(DriverError::Sta(StaError::ReplayDetected))
        );

        // Verify newly rekeyed GTK (key_id=2) works for broadcast data RX.
        let mut bcast_hdr = [0u8; 24];
        bcast_hdr[0] = 0x08;
        bcast_hdr[1] = 0x42;
        bcast_hdr[4..10].fill(0xFF);
        bcast_hdr[10..16].copy_from_slice(&bssid);
        bcast_hdr[16..22].copy_from_slice(&sa);
        bcast_hdr[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());
        let bcast_pt = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, b'G', b'2'];
        let mut bcast_enc = [0u8; 64];
        let bcast_len = esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(
            &gtk2,
            2,
            1,
            &bcast_hdr,
            &bcast_pt,
            &mut bcast_enc,
        )
        .expect("encrypt gtk2 bcast");
        drv.push_mock_rx_mpdu(&bcast_enc[..bcast_len], -45)
            .expect("gtk2 multicast accepted");
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP);
        let (gtk_tok, _) = drv
            .receive(Instant::from_millis(now_ms as i64))
            .expect("pop 2");
        smoltcp::phy::RxToken::consume(gtk_tok, |_| {});
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP - 1);

        // Refill queue to 8/8 with PN=10, then inject PN=11 (overflow Ethernet data)
        // and verify PN=11 is dropped as overflow yet STILL blocks PN=11 replay!
        let make_data = |pn: u64| -> ([u8; 64], usize) {
            let mut hdr = [0u8; 24];
            hdr[0] = 0x08;
            hdr[1] = 0x42;
            hdr[4..10].copy_from_slice(&sta_mac);
            hdr[10..16].copy_from_slice(&bssid);
            hdr[16..22].copy_from_slice(&sa);
            hdr[22..24].copy_from_slice(&((pn as u16) << 4).to_le_bytes());
            let pt = [
                0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, b'D', pn as u8,
            ];
            let mut enc = [0u8; 64];
            let enc_len =
                esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(&ptk.tk, 0, pn, &hdr, &pt, &mut enc)
                    .expect("ccmp data");
            (enc, enc_len)
        };
        let (d10, d10_len) = make_data(10);
        drv.push_mock_rx_mpdu(&d10[..d10_len], -45)
            .expect("fill back to 8/8");
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP);

        let (d11, d11_len) = make_data(11);
        drv.push_mock_rx_mpdu(&d11[..d11_len], -45)
            .expect("overflow drop increments counter");
        assert_eq!(drv.rx_dropped_overflow(), 1);
        assert_eq!(
            drv.push_mock_rx_mpdu(&d11[..d11_len], -45),
            Err(DriverError::Sta(StaError::ReplayDetected))
        );
    }

    #[test]
    fn test_device_transmit_and_receive_gate_on_tx_slot_in_flight_and_mtu_tx() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let sa = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
        let hex_psk = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pmk = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned local driver never moved after init.
        // SAFETY: `driver` stays pinned on the heap for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        let cfg = StaConnectConfig::from_slices(b"MtuBackpress", hex_psk, None, -90).expect("cfg");
        let mut now_ms = 1_000u64;
        drv.connect(cfg, now_ms).expect("connect");

        let (mut beacon, beacon_len) = build_valid_rsn_beacon(bssid, b"MtuBackpress", 1);
        beacon[beacon_len..beacon_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            0,
            0xC4,
            0x00,
            (beacon_len + 4) as u16,
            beacon_len + 4,
            &beacon[..beacon_len + 4],
        );
        now_ms += 10;
        drv.poll(now_ms).expect("beacon poll");
        for _ in 1..=13 {
            now_ms += 95;
            drv.poll(now_ms).expect("scan dwell");
        }
        assert_eq!(drv.state(), StaState::AuthWait);

        let mut auth_resp = [0u8; 34];
        auth_resp[0] = 0xB0;
        auth_resp[4..10].copy_from_slice(&sta_mac);
        auth_resp[10..16].copy_from_slice(&bssid);
        auth_resp[16..22].copy_from_slice(&bssid);
        auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());
        sim_hw_rx_slot(drv, 1, 0xC4, 0x00, 34, 34, &auth_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("auth poll");

        let mut assoc_resp = [0u8; 34];
        assoc_resp[0] = 0x10;
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0011u16.to_le_bytes());
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes());
        sim_hw_rx_slot(drv, 2, 0xC4, 0x00, 34, 34, &assoc_resp);
        now_ms += 10;
        drv.poll(now_ms).expect("assoc poll");

        let anonce = [0x22u8; 32];
        let mut m1 = [0u8; 32 + 99 + 4];
        m1[0] = 0x08;
        m1[1] = 0x02;
        m1[4..10].copy_from_slice(&sta_mac);
        m1[10..16].copy_from_slice(&bssid);
        m1[16..22].copy_from_slice(&bssid);
        m1[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m1[32..32 + 99];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 1;
            eapol[17..49].copy_from_slice(&anonce);
        }
        sim_hw_rx_slot(drv, 3, 0xC4, 0x00, m1.len() as u16, m1.len(), &m1);
        now_ms += 10;
        drv.poll(now_ms).expect("M1 poll");

        let mut snonce = [0u8; 32];
        snonce.copy_from_slice(&drv.tx_slot().buffer_slice()[32 + 17..32 + 49]);
        let ptk = esp32_cam_wpa2::kdf::wpa_pmk_to_ptk(
            &pmk,
            b"Pairwise key expansion",
            &bssid,
            &sta_mac,
            &anonce,
            &snonce,
            false,
        );

        let mut ap_rsn = [0u8; 32];
        let ap_rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut ap_rsn,
        )
        .expect("ap rsn");
        let gtk1 = [0x99u8; 16];
        let mut plain_kd = [0u8; 48];
        plain_kd[..ap_rsn_len].copy_from_slice(&ap_rsn[..ap_rsn_len]);
        plain_kd[22] = 0xDD;
        plain_kd[23] = 22;
        plain_kd[24..27].copy_from_slice(&[0x00, 0x0F, 0xAC]);
        plain_kd[27] = 0x01;
        plain_kd[28] = 1;
        plain_kd[30..46].copy_from_slice(&gtk1);
        plain_kd[46] = 0xDD;
        let mut wrapped_kd = [0u8; 56];
        esp32_cam_wpa2::crypto::aes_wrap(&ptk.kek, &plain_kd, &mut wrapped_kd).expect("aes_wrap");

        let mut m3 = [0u8; 32 + 99 + 56 + 4];
        m3[0] = 0x08;
        m3[1] = 0x02;
        m3[4..10].copy_from_slice(&sta_mac);
        m3[10..16].copy_from_slice(&bssid);
        m3[16..22].copy_from_slice(&bssid);
        m3[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m3[32..32 + 99 + 56];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&((95 + 56) as u16).to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x13CAu16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 2;
            eapol[17..49].copy_from_slice(&anonce);
            eapol[97..99].copy_from_slice(&(56u16).to_be_bytes());
            eapol[99..99 + 56].copy_from_slice(&wrapped_kd);
            let mic = esp32_cam_wpa2::crypto::hmac_sha1_vector(&ptk.kck, &[&eapol[..]]);
            eapol[81..97].copy_from_slice(&mic[..16]);
        }
        sim_hw_rx_slot(drv, 4, 0xC4, 0x00, m3.len() as u16, m3.len(), &m3);
        now_ms += 10;
        drv.poll(now_ms).expect("M3 poll");
        assert_eq!(drv.state(), StaState::Connected);

        // 1. Full 1514-byte MTU encrypted STA TX via Device::transmit stages and
        // builds MPDU directly into tx_slot without smol_tx_buf.
        let tx_tok = drv.transmit(Instant::from_millis(10)).expect("tx token");
        tx_tok.consume(1514, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            for (idx, b) in buf[14..].iter_mut().enumerate() {
                *b = (idx & 0xFF) as u8;
            }
        });
        assert_eq!(drv.pending_eth_tx_failures(), 0);
        assert!(!drv.tx_slot().is_in_flight());
        let tx_frame_len = usize::from(drv.tx_slot().desc().payload_len());
        assert_eq!(tx_frame_len, 26 + 8 + 8 + 1500 + 8 + 4);
        let tx_mpdu = &drv.tx_slot().buffer_slice()[..tx_frame_len - 4];
        let mut plain = [0u8; 1600];
        let (pt_len, _, _) =
            esp32_cam_wpa2::crypto::ccm::ccmp_decrypt_mpdu(&ptk.tk, tx_mpdu, &mut plain)
                .expect("decrypt mtu tx_slot mpdu");
        assert_eq!(pt_len, 1508);
        assert_eq!(
            &plain[..8],
            &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]
        );

        // 2. Push one valid RX frame into rx_queue, then force TxDrainFailed so
        // tx_slot stays in_flight.
        let mut rx_hdr = [0u8; 24];
        rx_hdr[0] = 0x08;
        rx_hdr[1] = 0x42;
        rx_hdr[4..10].copy_from_slice(&sta_mac);
        rx_hdr[10..16].copy_from_slice(&bssid);
        rx_hdr[16..22].copy_from_slice(&sa);
        let rx_pt = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, b'H', b'I'];
        let mut rx_enc = [0u8; 64];
        let rx_enc_len = esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(
            &ptk.tk,
            0,
            1,
            &rx_hdr,
            &rx_pt,
            &mut rx_enc,
        )
        .expect("encrypt rx");
        drv.push_mock_rx_mpdu(&rx_enc[..rx_enc_len], -40)
            .expect("queue rx");
        assert_eq!(drv.rx_queue_len(), 1);

        drv.lmac_mut().bus_mut().auto_tx_done = false;
        drv.lmac_mut().bus_mut().auto_tx_err = 1;
        drv.lmac_mut().bus_mut().set_reg(
            crate::regs::MAC_CLK_RST_REG,
            crate::regs::MAC_CLK_RST_BIT_TX_ACTIVE,
        );
        let tx_fail = drv.transmit(Instant::from_millis(11)).expect("tx token");
        tx_fail.consume(18, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..18].copy_from_slice(b"FAIL");
        });
        assert_eq!(drv.pending_eth_tx_failures(), 1);
        assert!(drv.tx_slot().is_in_flight());

        // While tx_slot is in_flight, Device::transmit AND Device::receive MUST
        // return None without popping/dropping the queued RX frame.
        assert!(drv.transmit(Instant::from_millis(12)).is_none());
        assert!(drv.receive(Instant::from_millis(12)).is_none());
        assert_eq!(drv.rx_queue_len(), 1);

        // Once hardware drains (TX_ACTIVE == 0), both transmit() and receive()
        // reclaim tx_slot cleanly and deliver the preserved RX frame.
        drv.lmac_mut()
            .bus_mut()
            .set_reg(crate::regs::MAC_CLK_RST_REG, 0);
        drv.lmac_mut().bus_mut().auto_tx_err = 0;
        drv.lmac_mut().bus_mut().auto_tx_done = true;
        let (rx_tok, _tx_tok) = drv
            .receive(Instant::from_millis(13))
            .expect("reclaimed receive");
        smoltcp::phy::RxToken::consume(rx_tok, |eth| {
            assert_eq!(eth.len(), 16);
            assert_eq!(&eth[14..16], b"HI");
        });
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.transmit(Instant::from_millis(14)).is_some());
    }

    fn connect_sta_for_test(
        drv: &mut Esp32StaWifiDriver<MockWifiMmioBus>,
        sta_mac: [u8; 6],
        bssid: [u8; 6],
        ssid: &[u8],
        now_ms: &mut u64,
    ) -> [u8; 16] {
        let hex_psk = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pmk = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        let cfg = StaConnectConfig::from_slices(ssid, hex_psk, None, -90).expect("cfg");
        drv.connect(cfg, *now_ms).expect("connect");

        let (mut beacon, beacon_len) = build_valid_rsn_beacon(bssid, ssid, 1);
        beacon[beacon_len..beacon_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            0,
            0xC4,
            0x00,
            (beacon_len + 4) as u16,
            beacon_len + 4,
            &beacon[..beacon_len + 4],
        );
        *now_ms += 10;
        drv.poll(*now_ms).expect("beacon poll");
        for _ in 1..=13 {
            *now_ms += 95;
            drv.poll(*now_ms).expect("scan dwell");
        }
        assert_eq!(drv.state(), StaState::AuthWait);

        let mut auth_resp = [0u8; 34];
        auth_resp[0] = 0xB0;
        auth_resp[4..10].copy_from_slice(&sta_mac);
        auth_resp[10..16].copy_from_slice(&bssid);
        auth_resp[16..22].copy_from_slice(&bssid);
        auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());
        sim_hw_rx_slot(drv, 1, 0xC4, 0x00, 34, 34, &auth_resp);
        *now_ms += 10;
        drv.poll(*now_ms).expect("auth poll");

        let mut assoc_resp = [0u8; 34];
        assoc_resp[0] = 0x10;
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0011u16.to_le_bytes());
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes());
        sim_hw_rx_slot(drv, 2, 0xC4, 0x00, 34, 34, &assoc_resp);
        *now_ms += 10;
        drv.poll(*now_ms).expect("assoc poll");

        let anonce = [0x33u8; 32];
        let mut m1 = [0u8; 32 + 99 + 4];
        m1[0] = 0x08;
        m1[1] = 0x02;
        m1[4..10].copy_from_slice(&sta_mac);
        m1[10..16].copy_from_slice(&bssid);
        m1[16..22].copy_from_slice(&bssid);
        m1[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m1[32..32 + 99];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 1;
            eapol[17..49].copy_from_slice(&anonce);
        }
        sim_hw_rx_slot(drv, 3, 0xC4, 0x00, m1.len() as u16, m1.len(), &m1);
        *now_ms += 10;
        drv.poll(*now_ms).expect("M1 poll");

        let mut snonce = [0u8; 32];
        snonce.copy_from_slice(&drv.tx_slot().buffer_slice()[32 + 17..32 + 49]);
        let ptk = esp32_cam_wpa2::kdf::wpa_pmk_to_ptk(
            &pmk,
            b"Pairwise key expansion",
            &bssid,
            &sta_mac,
            &anonce,
            &snonce,
            false,
        );

        let mut ap_rsn = [0u8; 32];
        let ap_rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut ap_rsn,
        )
        .expect("ap rsn");
        let gtk = [0x99u8; 16];
        let mut plain_kd = [0u8; 48];
        plain_kd[..ap_rsn_len].copy_from_slice(&ap_rsn[..ap_rsn_len]);
        plain_kd[22] = 0xDD;
        plain_kd[23] = 22;
        plain_kd[24..27].copy_from_slice(&[0x00, 0x0F, 0xAC]);
        plain_kd[27] = 0x01;
        plain_kd[28] = 1;
        plain_kd[30..46].copy_from_slice(&gtk);
        plain_kd[46] = 0xDD;
        let mut wrapped_kd = [0u8; 56];
        esp32_cam_wpa2::crypto::aes_wrap(&ptk.kek, &plain_kd, &mut wrapped_kd).expect("aes_wrap");

        let mut m3 = [0u8; 32 + 99 + 56 + 4];
        m3[0] = 0x08;
        m3[1] = 0x02;
        m3[4..10].copy_from_slice(&sta_mac);
        m3[10..16].copy_from_slice(&bssid);
        m3[16..22].copy_from_slice(&bssid);
        m3[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        {
            let eapol = &mut m3[32..32 + 99 + 56];
            eapol[0] = 0x02;
            eapol[1] = 0x03;
            eapol[2..4].copy_from_slice(&((95 + 56) as u16).to_be_bytes());
            eapol[4] = 0x02;
            eapol[5..7].copy_from_slice(&0x13CAu16.to_be_bytes());
            eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
            eapol[16] = 2;
            eapol[17..49].copy_from_slice(&anonce);
            eapol[97..99].copy_from_slice(&(56u16).to_be_bytes());
            eapol[99..99 + 56].copy_from_slice(&wrapped_kd);
            let mic = esp32_cam_wpa2::crypto::hmac_sha1_vector(&ptk.kck, &[&eapol[..]]);
            eapol[81..97].copy_from_slice(&mic[..16]);
        }
        sim_hw_rx_slot(drv, 4, 0xC4, 0x00, m3.len() as u16, m3.len(), &m3);
        *now_ms += 10;
        drv.poll(*now_ms).expect("M3 poll");
        assert_eq!(drv.state(), StaState::Connected);
        ptk.tk
    }

    #[test]
    fn test_sta_eight_slot_rx_burst_and_queue_full_backpressure() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let sa = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut driver = alloc_test_driver(bus);
        // PERF-035: Device::transmit and Device::receive MUST return None before init.
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver` stays pinned on the heap until drop.
        unsafe {
            let pre_drv = driver.as_mut().get_unchecked_mut();
            assert!(pre_drv.transmit(Instant::from_millis(0)).is_none());
            assert!(pre_drv.receive(Instant::from_millis(0)).is_none());
        }

        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver` stays pinned on the heap until drop.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        let mut now_ms = 1_000u64;
        let tk = connect_sta_for_test(drv, sta_mac, bssid, b"BurstNet", &mut now_ms);

        // Enqueue an 8-slot CCMP RX burst starting at current ring head (wrapping 5..8..4).
        let start_head = drv.rx_ring.head_index();
        for offset in 0..8usize {
            let slot = (start_head + offset) % 8;
            let pn = (offset + 1) as u64;
            let mut hdr = [0u8; 24];
            hdr[0] = 0x08;
            hdr[1] = 0x42; // FromDS=1 | Protected=1
            hdr[4..10].copy_from_slice(&sta_mac);
            hdr[10..16].copy_from_slice(&bssid);
            hdr[16..22].copy_from_slice(&sa);
            hdr[22..24].copy_from_slice(&((pn as u16) << 4).to_le_bytes());
            let pt = [
                0xAA,
                0xAA,
                0x03,
                0x00,
                0x00,
                0x00,
                0x08,
                0x00,
                b'B',
                b'0' + (offset as u8),
            ];
            let mut enc = [0u8; 64];
            let enc_len =
                esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(&tk, 0, pn, &hdr, &pt, &mut enc)
                    .expect("ccmp burst");
            enc[enc_len..enc_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
            sim_hw_rx_slot(
                drv,
                slot,
                0xC4,
                RX_STATE_SW_CRYPTO_PASSTHROUGH,
                (enc_len + 4) as u16,
                enc_len + 4,
                &enc[..enc_len + 4],
            );
        }

        now_ms += 10;
        drv.poll(now_ms).expect("poll 8-slot RX burst");
        assert_eq!(drv.rx_queue_len(), 8);
        assert_eq!(drv.rx_dropped_overflow(), 0);
        assert_eq!(drv.rx_ring.pop_received(), RxPop::Empty);
        for slot in 0..8usize {
            assert!(drv.rx_ring.desc(slot).expect("desc").is_owner_hw());
        }

        // Inject a 9th valid CCMP frame via RX DMA while rx_eth_queue is FULL (8/8).
        let slot9 = drv.rx_ring.head_index();
        let mut hdr9 = [0u8; 24];
        hdr9[0] = 0x08;
        hdr9[1] = 0x42;
        hdr9[4..10].copy_from_slice(&sta_mac);
        hdr9[10..16].copy_from_slice(&bssid);
        hdr9[16..22].copy_from_slice(&sa);
        hdr9[22..24].copy_from_slice(&(9u16 << 4).to_le_bytes());
        let pt9 = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, b'B', b'9'];
        let mut enc9 = [0u8; 64];
        let enc9_len =
            esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(&tk, 0, 9, &hdr9, &pt9, &mut enc9)
                .expect("ccmp 9");
        enc9[enc9_len..enc9_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            slot9,
            0xC4,
            RX_STATE_SW_CRYPTO_PASSTHROUGH,
            (enc9_len + 4) as u16,
            enc9_len + 4,
            &enc9[..enc9_len + 4],
        );

        now_ms += 10;
        drv.poll(now_ms).expect("poll overflow frame");
        assert_eq!(drv.rx_queue_len(), 8);
        assert_eq!(drv.rx_dropped_overflow(), 1);
        assert!(drv.rx_ring.desc(slot9).expect("slot9").is_owner_hw());

        // Consume all 8 queued frames in exact FIFO order.
        for offset in 0..8usize {
            let (rx_tok, _tx_tok) = drv
                .receive(Instant::from_millis(now_ms as i64))
                .expect("burst rx token");
            smoltcp::phy::RxToken::consume(rx_tok, |eth| {
                assert_eq!(eth.len(), 16);
                assert_eq!(&eth[14..16], &[b'B', b'0' + (offset as u8)]);
            });
        }
        assert_eq!(drv.rx_queue_len(), 0);
        assert!(drv.receive(Instant::from_millis(now_ms as i64)).is_none());

        // Dropped frame PN=9 still advanced replay window.
        assert_eq!(
            drv.push_mock_rx_mpdu(&enc9[..enc9_len], -45),
            Err(DriverError::Sta(StaError::ReplayDetected))
        );

        // PERF-035: shutdown disables Device::transmit and Device::receive.
        drv.shutdown();
        assert!(drv.transmit(Instant::from_millis(now_ms as i64)).is_none());
        assert!(drv.receive(Instant::from_millis(now_ms as i64)).is_none());
    }

    #[test]
    fn test_async_tx_pending_timeout_rate6m_retry_and_lifecycle_reclaim() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let sa = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver` stays pinned on the heap until drop.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        let mut now_ms = 1_000u64;
        let tk = connect_sta_for_test(drv, sta_mac, bssid, b"AsyncTxNet", &mut now_ms);

        // Switch hardware mock to non-immediate completion (`Pending`).
        drv.lmac_mut().bus_mut().auto_tx_done = false;
        drv.lmac_mut().bus_mut().auto_tx_err = 0;
        let delays_before = drv.lmac().bus().delay_us_total;

        now_ms += 10;
        drv.poll(now_ms).expect("sync now_ms before tx");
        let tx_tok = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("tx token");
        tx_tok.consume(24, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..24].copy_from_slice(b"ASYNC_DATA");
        });

        // Zero blocking inside transmit(); TX stays Pending at Rate11mL.
        assert_eq!(drv.lmac().bus().delay_us_total, delays_before);
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.tx.tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 0);
        assert_eq!(drv.extra_diag_counts().0, 0);
        assert_eq!(
            (drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) >> 12) & 0x1F,
            u32::from(WifiPhyRate::Rate11mL.hw_code())
        );

        // PERF-035: Device::transmit MUST return None while async TX owns tx_slot.
        assert!(drv
            .transmit(Instant::from_millis((now_ms + 1) as i64))
            .is_none());

        // Inject an RX frame while TX is Pending and poll before timeout: RX MUST
        // be processed immediately without waiting on TX ACK!
        let mut rx_hdr = [0u8; 24];
        rx_hdr[0] = 0x08;
        rx_hdr[1] = 0x42;
        rx_hdr[4..10].copy_from_slice(&sta_mac);
        rx_hdr[10..16].copy_from_slice(&bssid);
        rx_hdr[16..22].copy_from_slice(&sa);
        let rx_pt = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, b'R', b'X'];
        let mut rx_enc = [0u8; 64];
        let rx_enc_len =
            esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(&tk, 0, 1, &rx_hdr, &rx_pt, &mut rx_enc)
                .expect("rx ccmp");
        let rx_slot = drv.rx_ring.head_index();
        rx_enc[rx_enc_len..rx_enc_len + 4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        sim_hw_rx_slot(
            drv,
            rx_slot,
            0xC4,
            RX_STATE_SW_CRYPTO_PASSTHROUGH,
            (rx_enc_len + 4) as u16,
            rx_enc_len + 4,
            &rx_enc[..rx_enc_len + 4],
        );

        now_ms += 10;
        drv.poll(now_ms).expect("poll while TX pending");
        assert_eq!(drv.rx_queue_len(), 1);
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.tx.tx_pending_idle());
        assert!(drv.receive(Instant::from_millis(now_ms as i64)).is_none());

        // Advance past ASYNC_TX_ATTEMPT_TIMEOUT_MS (50 ms) -> Timeout aborts Rate11mL
        // and retries in-place at Rate11mS with FC1 Retry bit (0x08), then Rate6m.
        now_ms += 45;
        drv.poll(now_ms).expect("poll timeout -> Rate11mS retry");
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.tx.tx_pending_idle());
        assert_eq!(drv.tx_slot().buffer_slice()[1] & 0x08, 0x08);
        assert_eq!(
            (drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) >> 12) & 0x1F,
            u32::from(WifiPhyRate::Rate11mS.hw_code())
        );

        now_ms += 55;
        drv.poll(now_ms).expect("poll timeout -> Rate6m retry");
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.tx.tx_pending_idle());
        assert_eq!(drv.tx_slot().buffer_slice()[1] & 0x08, 0x08);
        assert_eq!(
            (drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) >> 12) & 0x1F,
            u32::from(WifiPhyRate::Rate6m.hw_code())
        );
        assert_eq!(
            drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) & crate::regs::TX_PLCP1_BANDWIDTH_BIT,
            0
        );

        // Complete Rate6m on next poll.
        drv.lmac_mut().bus_mut().auto_tx_done = true;
        now_ms += 10;
        drv.poll(now_ms).expect("poll Rate6m completed");
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.tx.tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 0);
        assert_eq!(drv.extra_diag_counts().1, 1);

        // Verify retried MPDU in tx_slot retains valid CCMP MIC.
        let tx_frame_len = usize::from(drv.tx_slot().desc().payload_len());
        let tx_mpdu = &drv.tx_slot().buffer_slice()[..tx_frame_len - 4];
        let mut plain = [0u8; 128];
        let (pt_len, _, _) =
            esp32_cam_wpa2::crypto::ccm::ccmp_decrypt_mpdu(&tk, tx_mpdu, &mut plain)
                .expect("Rate6m retry MPDU keeps valid CCMP MIC");
        assert_eq!(&plain[8..pt_len], b"ASYNC_DATA");

        // Queued RX frame and new TX tokens are now unlocked.
        let (rx_tok, _) = drv
            .receive(Instant::from_millis(now_ms as i64))
            .expect("unlocked rx");
        smoltcp::phy::RxToken::consume(rx_tok, |eth| {
            assert_eq!(&eth[14..16], b"RX");
        });

        // Verify enter_ap_mode() while Pending cleanly aborts and reclaims tx_slot.
        drv.lmac_mut().bus_mut().auto_tx_done = false;
        drv.lmac_mut().bus_mut().set_reg(
            crate::regs::MAC_CLK_RST_REG,
            crate::regs::MAC_CLK_RST_BIT_TX_ACTIVE,
        );
        drv.lmac_mut().bus_mut().auto_clear_tx_active_on_abort_reset = true;
        now_ms += 10;
        let tx_tok2 = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("tx2");
        tx_tok2.consume(20, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..20].copy_from_slice(b"ABRT!!");
        });
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.tx.tx_pending_idle());
        drv.enter_ap_mode(ApConfig::for_setup_mac(sta_mac, 6))
            .expect("enter_ap_mode aborts pending TX cleanly");
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.tx.tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 1);
        drv.exit_ap_mode();

        // Start another Pending TX, then verify shutdown() cleanly drains & reclaims tx_slot.
        now_ms += 10;
        let tx_tok3 = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("tx3");
        tx_tok3.consume(20, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..20].copy_from_slice(b"DEINIT");
        });
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.tx.tx_pending_idle());
        drv.shutdown();
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.tx.tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 2);
    }

    #[test]
    fn test_async_tx_exhausts_at_rate6m_without_falling_back_to_rate1ml() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let sa = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver` stays pinned on the heap until drop.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        let mut now_ms = 1_000u64;
        let _tk = connect_sta_for_test(drv, sta_mac, bssid, b"FloorNet", &mut now_ms);

        // Reject all TX attempts synchronously with ACK failure (status 5).
        drv.lmac_mut().bus_mut().auto_tx_done = true;
        drv.lmac_mut().bus_mut().auto_tx_status = 5;

        now_ms += 10;
        drv.poll(now_ms).expect("poll sync");
        let tx_tok = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("tx token");
        tx_tok.consume(24, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..24].copy_from_slice(b"NO_1M_FALL");
        });

        // After Rate11mL -> Rate11mS -> Rate6m all fail, TX finishes in error at Rate6m
        // and never drops to Rate1mL.
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.tx.tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 1);
        assert_eq!(
            (drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) >> 12) & 0x1F,
            u32::from(WifiPhyRate::Rate6m.hw_code())
        );
        assert_eq!(drv.tx_slot().buffer_slice()[1] & 0x08, 0x08);
    }

    #[test]
    fn test_hw_ccmp_tx_mode_toggle_plcp1_and_dma_layout() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let dst_mac = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver` stays pinned on the heap until drop.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        // Default remains SoftwareBypass (`hw_ccmp_tx() == false`).
        assert!(!drv.hw_ccmp_tx());

        let mut now_ms = 1_000u64;
        let _tk = connect_sta_for_test(drv, sta_mac, bssid, b"HwCcmpNet", &mut now_ms);

        // 1. Default TX writes SoftwareBypass (0xC0 << 17 = 0x0180_0000).
        now_ms += 10;
        drv.poll(now_ms).expect("poll sync");
        let tx_tok_sw = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("sw tx token");
        tx_tok_sw.consume(24, |buf| {
            buf[0..6].copy_from_slice(&dst_mac);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..24].copy_from_slice(b"SW_DEFAULT");
        });
        assert_eq!(
            drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) & 0x01FE_0000,
            crate::regs::TX_PLCP1_SW_CRYPTO_BYPASS_BITS
        );

        // 2. Enable HW-CCMP TX mode: verify 802.11 QoS + 8B CCMP IV + plaintext SNAP/payload + 8 zero MIC bytes,
        //    PLCP1 hardware key slot 4 + HW_CRYPTO_BIT, and in-place Retry preservation.
        drv.set_hw_ccmp_tx(true);
        assert!(drv.hw_ccmp_tx());
        drv.lmac_mut().bus_mut().auto_tx_done = false;
        drv.lmac_mut().bus_mut().auto_tx_err = 0;

        now_ms += 10;
        drv.poll(now_ms).expect("poll sync hw");
        let tx_tok_hw = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("hw tx token");
        tx_tok_hw.consume(24, |buf| {
            buf[0..6].copy_from_slice(&dst_mac);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..24].copy_from_slice(b"HW_CCMP_TX");
        });

        let expected_hw_bits =
            (4 << crate::regs::TX_PLCP1_KEY_SLOT_SHIFT) | crate::regs::TX_PLCP1_HW_CRYPTO_BIT;
        assert_eq!(
            drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) & 0x01FE_0000,
            expected_hw_bits
        );
        let expected_mpdu_len = 26 + 8 + 8 + 10 + 8;
        assert_eq!(
            usize::from(drv.tx_slot().desc().payload_len()),
            expected_mpdu_len + 4
        );
        let dma_buf = &drv.tx_slot().buffer_slice()[..expected_mpdu_len];
        assert_eq!(&dma_buf[0..2], &[0x88, 0x41]);
        assert_eq!(
            &dma_buf[26..34],
            &[0x02, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            &dma_buf[34..42],
            &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]
        );
        assert_eq!(&dma_buf[42..52], b"HW_CCMP_TX");
        assert_eq!(&dma_buf[52..60], &[0u8; 8]);

        // Async timeout triggers Rate11mS retry preserving FC1 Retry bit (0x08), PN=2, seq, and HW slot 4 PLCP1 bits.
        let seq_before = [dma_buf[22], dma_buf[23]];
        now_ms += 60;
        drv.poll(now_ms).expect("poll timeout -> Rate11mS HW retry");
        assert_eq!(
            drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) & 0x01FE_0000,
            expected_hw_bits
        );
        let retry_buf = &drv.tx_slot().buffer_slice()[..expected_mpdu_len];
        assert_eq!(&retry_buf[0..2], &[0x88, 0x49]);
        assert_eq!(&retry_buf[22..24], &seq_before);
        assert_eq!(
            &retry_buf[26..34],
            &[0x02, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(&retry_buf[52..60], &[0u8; 8]);
    }

    #[test]
    fn test_tx_token_oversize_len_gets_full_length_buffer() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut driver = alloc_test_driver(bus);
        driver
            .as_mut()
            .init_pinned(Some([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned local driver never moved after init.
        // SAFETY: `driver` stays pinned on the heap for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        let tx_tok = drv
            .transmit(Instant::from_millis(0))
            .expect("idle driver yields TxToken");
        let observed_len = tx_tok.consume(2000, |b| {
            b.fill(0xAA);
            b.len()
        });
        assert_eq!(observed_len, 2000);
        assert_eq!(drv.pending_eth_tx_failures(), 1);
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.tx.tx_pending_idle());

        // Verify busy-fallback when `tx_pending` is active also yields an exact `len` buffer.
        drv.tx.tx_pending = Some(PendingStaTx {
            mpdu_len: 64,
            rate: WifiPhyRate::Rate11mL,
            started_ms: 0,
            used_fallback: false,
            tx_crypto: TxCrypto::None,
        });
        let busy_len = drv.tx.consume_tx_token(128, |b| {
            b.fill(0x11);
            b.len()
        });
        assert_eq!(busy_len, 128);
        assert_eq!(drv.pending_eth_tx_failures(), 2);
        assert!(!drv.tx_slot().is_in_flight());
    }
}
