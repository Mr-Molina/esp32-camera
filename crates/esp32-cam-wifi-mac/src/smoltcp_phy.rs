//! smoltcp physical device adapter and high-level 802.11 STA Wi-Fi driver.
//!
//! Provides [`Esp32StaWifiDriver`] bridging hardware LMAC DMA rings and
//! IEEE 802.11 STA state management to [`smoltcp::phy::Device`].

use core::fmt::Display;
use core::fmt::Formatter;
use core::fmt::Result as FmtResult;
use core::mem::MaybeUninit;
use core::pin::Pin;

use crate::ap_fsm::ApError;
use crate::ap_fsm::ApMacCore;
use crate::ap_fsm::ApTxSink;
use crate::dma_ring::DmaBacking;
use crate::dma_ring::DmaRingError;
use crate::dma_ring::DynamicWifiDma;
use crate::dma_ring::ExternalWifiDma;
use crate::dma_ring::TxSlotStorage;
use crate::dma_ring::WifiDmaBuffers;
use crate::dma_ring::WifiDmaStorage;
use crate::dma_ring::WifiRxCtrl;
use crate::dma_ring::WifiTxSlot;
use crate::dma_ring::DEFAULT_RX_SLOTS;
use crate::lmac_mmio::LmacError;
use crate::lmac_mmio::LmacHal;
use crate::lmac_mmio::TxCrypto;
use crate::lmac_mmio::TxPollStatus;
use crate::lmac_mmio::TxSubmitCfg;
use crate::lmac_mmio::WifiMmioBus;
use crate::phy_bridge::PhyBridgeError;
use crate::rate_ctrl::classify_eth_wmm_tid;
use crate::rate_ctrl::estimate_tx_duration_us;
use crate::rate_ctrl::next_sta_data_fallback_rate_clamped;
use crate::rate_ctrl::response_duration_us;
use crate::rate_ctrl::WmmAc;
use crate::regs::WifiPhyRate;
use crate::sta_fsm::StaError;
use crate::sta_fsm::StaMacCore;
use crate::sta_fsm::StaTxSink;
use crate::tx_adapt::BurstOutcome;
use crate::tx_adapt::TxAdapt;

/// Returns the SPI0 quiesce wait budget in microseconds for an HT A-MPDU burst.
///
/// Only HT20 64-QAM bursts (`MCS5..=MCS7`, LGI or SGI) with at least 3
/// subframes need Core 0 to quiesce in IRAM.
#[inline]
#[must_use]
pub(crate) const fn ht_ampdu_quiesce_wait_us(
    rate: WifiPhyRate,
    subframe_cnt: u8,
    airtime_us: u16,
) -> Option<u32> {
    const MIN_QUIESCE_MCS: u8 = 5;
    const MIN_QUIESCE_SUBFRAMES: u8 = 3;
    const MAX_QUIESCE_AIRTIME_US: u32 = 1_900;
    const QUIESCE_MARGIN_US: u32 = 450;

    if !rate.is_ht() || (rate.hw_code() & 0x07) < MIN_QUIESCE_MCS {
        return None;
    }
    if subframe_cnt < MIN_QUIESCE_SUBFRAMES {
        return None;
    }
    let airtime = airtime_us as u32;
    let capped = if airtime < MAX_QUIESCE_AIRTIME_US {
        airtime
    } else {
        MAX_QUIESCE_AIRTIME_US
    };
    Some(capped.saturating_add(QUIESCE_MARGIN_US))
}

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
    /// ESP-NOW protocol or peer table failure.
    #[cfg(feature = "esp-now")]
    EspNow(crate::espnow::EspNowError),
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
            #[cfg(feature = "esp-now")]
            Self::EspNow(e) => write!(f, "ESP-NOW error: {e:?}"),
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
pub struct StaRxToken<'a>(pub(crate) &'a [u8]);

impl smoltcp::phy::RxToken for StaRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

/// External overflow queue receiving decapsulated Ethernet RX frames when
/// the driver's fixed-capacity internal RX queue is full (`GAP-07`).
///
/// Implementations must be lock-free SPSC and `Sync` so producer/consumer
/// access never requires `&mut` aliasing.
pub trait ExternalRxSpillQueue: Sync {
    /// Pushes a decapsulated Ethernet frame into the external queue, returning
    /// `true` if accepted.
    fn push(&self, frame: &[u8]) -> bool;
    /// Pops the next queued Ethernet frame into `out`, returning its byte
    /// length if non-empty.
    fn pop(&self, out: &mut [u8]) -> Option<usize>;
    /// Returns the number of frames currently stored in the external queue.
    fn len(&self) -> usize;
    /// Returns `true` when the external queue contains no frames.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Returns `true` when the head frame in the external queue is a pure
    /// incoming IPv4 TCP ACK that emits no reply frame.
    fn head_is_pure_tcp_ack(&self) -> bool {
        false
    }
}

/// Returns `true` when `frame` is a pure Ethernet-II IPv4 TCP ACK (zero TCP
/// payload, `ACK` set, and `FIN|SYN|RST|PSH|URG` clear).
///
/// Pure TCP ACKs only advance `smoltcp`'s send window (`snd_una`/`snd_wnd`)
/// without emitting a reply TX frame, so `Device::receive()` can pop them even
/// when `WmmTxQueue` has no free `Reply` slots. Checks `ip_total_len` rather
/// than `frame.len()` so 60-byte Ethernet-padded 54-byte ACKs match cleanly.
#[must_use]
pub(crate) fn is_pure_ipv4_tcp_ack(frame: &[u8]) -> bool {
    if frame.len() < 54 || frame[12] != 0x08 || frame[13] != 0x00 {
        return false;
    }
    if (frame[14] >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(frame[14] & 0x0F) * 4;
    if ihl < 20 {
        return false;
    }
    let ip_total_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let frag_flags_off = u16::from_be_bytes([frame[20], frame[21]]) & 0x3FFF;
    if frag_flags_off != 0 || frame[23] != 6 {
        return false;
    }
    if ip_total_len < ihl + 20 || frame.len() < 14 + ip_total_len {
        return false;
    }
    let tcp_off = 14 + ihl;
    let tcp_hdr_len = usize::from(frame[tcp_off + 12] >> 4) * 4;
    if tcp_hdr_len < 20 || ip_total_len != ihl + tcp_hdr_len {
        return false;
    }
    (frame[tcp_off + 13] & 0x3F) == 0x10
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

/// Per-BSSID roam scan entry returned by [`Esp32StaWifiDriver::scan_roam_candidates`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoamScanEntry {
    /// Access point BSSID.
    pub bssid: [u8; 6],
    /// Advertised or observed 20 MHz channel (`1..=14`).
    pub channel: u8,
    /// Peak observed RSSI in dBm.
    pub rssi: i8,
}

impl RoamScanEntry {
    /// Returns an empty placeholder roam scan entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bssid: [0u8; 6],
            channel: 0,
            rssi: -127,
        }
    }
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
/// to prevent remote frame-flood WDT starvation, aligned with the RX DMA ring,
/// Ethernet RX queue capacity, and `smoltcp` burst size.
#[cfg(feature = "compact")]
pub const MAX_RX_PER_POLL: usize = 4;
/// Maximum hardware RX MPDUs processed per [`Esp32StaWifiDriver::poll`] call
/// to prevent remote frame-flood WDT starvation, aligned with the 8-slot RX
/// DMA ring, Ethernet RX queue capacity, and `smoltcp` burst size.
#[cfg(not(feature = "compact"))]
pub const MAX_RX_PER_POLL: usize = 8;

/// Capacity of the driver's decapsulated Ethernet RX ring queue for STA,
/// aligned with [`smoltcp::phy::DeviceCapabilities::max_burst_size`].
///
/// Holds 2 full hardware RX DMA drains (`2 * MAX_RX_PER_POLL`) on standard
/// builds so bursty TCP ACKs and HTTP requests do not stall the RX DMA ring.
#[cfg(feature = "compact")]
pub(crate) const RX_ETH_QUEUE_CAP: usize = MAX_RX_PER_POLL;
/// Capacity of the driver's decapsulated Ethernet RX ring queue for STA,
/// aligned with [`smoltcp::phy::DeviceCapabilities::max_burst_size`].
#[cfg(not(feature = "compact"))]
pub(crate) const RX_ETH_QUEUE_CAP: usize = 16;

/// Capacity of the SoftAP decapsulated Ethernet RX ring queue.
#[cfg(feature = "compact")]
pub(crate) const AP_RX_ETH_QUEUE_CAP: usize = 2;
/// Capacity of the SoftAP decapsulated Ethernet RX ring queue.
#[cfg(not(feature = "compact"))]
pub(crate) const AP_RX_ETH_QUEUE_CAP: usize = MAX_RX_PER_POLL;

/// Immediate per-descriptor RX DMA reload (`BATCH = 1`), matching
/// `libpp.a::wDev_DiscardFrame` / `ppRecycleRxPkt` -> `wDev_AppendRxBlocks`.
pub(crate) const RX_DMA_RELOAD_BATCH: usize = 1;

/// Ethernet-II maximum transmission unit advertised via `smoltcp`
/// [`smoltcp::phy::Device::capabilities`].
pub(crate) const STA_MAX_TRANSMISSION_UNIT: usize = 1514;

/// Maximum outbound Ethernet-II frame length accepted from `smoltcp` staging.
/// Leaves 64 bytes of headroom inside [`WifiTxSlot<1600>`] for 802.11 QoS,
/// CCMP IV/MIC, and 4-byte hardware FCS overhead (`<= 40` bytes).
pub(crate) const TX_ETH_STAGING_MAX: usize = 1536;

/// Capacity of the WMM-prioritized Ethernet TX staging queue.
#[cfg(feature = "compact")]
const WMM_TX_QUEUE_CAP: usize = 2;
/// Capacity of the WMM-prioritized Ethernet TX staging queue.
///
/// 24 slots (`20` `New` + `4` `Reply`) buffers a full 720p JPEG frame while
/// preserving dedicated reply headroom for concurrent HTTP/ICMP/ARP traffic.
#[cfg(not(feature = "compact"))]
const WMM_TX_QUEUE_CAP: usize = 24;

/// Places of the TX staging queue that only replies to received frames can use.
const TX_REPLY_RESERVE: usize = if WMM_TX_QUEUE_CAP > 8 {
    4
} else if WMM_TX_QUEUE_CAP > 4 {
    2
} else {
    0
};

/// Origin of an Ethernet frame that asks for a place in the TX staging queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EthTxOrigin {
    /// The network stack starts new traffic.
    New,
    /// The network stack answers a received frame.
    Reply,
}

#[inline]
const fn wmm_ac_rank(ac: WmmAc) -> u8 {
    match ac {
        WmmAc::Vo => 3,
        WmmAc::Vi => 2,
        WmmAc::Be => 1,
        WmmAc::Bk => 0,
    }
}

const WMM_TX_FULL_MASK: u32 = if WMM_TX_QUEUE_CAP == 32 {
    u32::MAX
} else {
    (1u32 << WMM_TX_QUEUE_CAP) - 1
};
const _: () = assert!(WMM_TX_QUEUE_CAP > 0 && WMM_TX_QUEUE_CAP <= 32);

/// Ethernet TX staging queue ordered by WMM Access Category
/// (`Vo > Vi > Be > Bk`) with FIFO tie-breaking per category.
pub struct WmmTxQueue {
    frames: [[u8; TX_ETH_STAGING_MAX]; WMM_TX_QUEUE_CAP],
    lens: [u16; WMM_TX_QUEUE_CAP],
    tids: [u8; WMM_TX_QUEUE_CAP],
    vifs: [crate::lmac_mmio::VifId; WMM_TX_QUEUE_CAP],
    occupied_mask: u32,
    ac_queues: [[u8; WMM_TX_QUEUE_CAP]; 4],
    ac_head: [u8; 4],
    ac_len: [u8; 4],
}

impl WmmTxQueue {
    fn init_in_place(slot: &mut MaybeUninit<Self>) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        let _ = |s: &Self| {
            let Self {
                frames: _,
                lens: _,
                tids: _,
                vifs: _,
                occupied_mask: _,
                ac_queues: _,
                ac_head: _,
                ac_len: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `WmmTxQueue` directly inside
        // `DriverTxState`'s `MaybeUninit` slot avoids large stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut()`.
        unsafe {
            let frames_ptr = core::ptr::addr_of_mut!((*ptr).frames).cast::<u8>();
            frames_ptr.write_bytes(0, WMM_TX_QUEUE_CAP * TX_ETH_STAGING_MAX);
            core::ptr::addr_of_mut!((*ptr).lens).write([0; WMM_TX_QUEUE_CAP]);
            core::ptr::addr_of_mut!((*ptr).tids).write([0; WMM_TX_QUEUE_CAP]);
            core::ptr::addr_of_mut!((*ptr).vifs)
                .write([crate::lmac_mmio::VifId::Sta; WMM_TX_QUEUE_CAP]);
            core::ptr::addr_of_mut!((*ptr).occupied_mask).write(0);
            core::ptr::addr_of_mut!((*ptr).ac_queues).write([[0; WMM_TX_QUEUE_CAP]; 4]);
            core::ptr::addr_of_mut!((*ptr).ac_head).write([0; 4]);
            core::ptr::addr_of_mut!((*ptr).ac_len).write([0; 4]);
            slot.assume_init_mut()
        }
    }

    const fn new() -> Self {
        Self {
            frames: [[0u8; TX_ETH_STAGING_MAX]; WMM_TX_QUEUE_CAP],
            lens: [0; WMM_TX_QUEUE_CAP],
            tids: [0; WMM_TX_QUEUE_CAP],
            vifs: [crate::lmac_mmio::VifId::Sta; WMM_TX_QUEUE_CAP],
            occupied_mask: 0,
            ac_queues: [[0; WMM_TX_QUEUE_CAP]; 4],
            ac_head: [0; 4],
            ac_len: [0; 4],
        }
    }

    /// Returns `true` when all staging slots are occupied.
    #[inline]
    pub fn is_full(&self) -> bool {
        (self.occupied_mask & WMM_TX_FULL_MASK) == WMM_TX_FULL_MASK
    }

    /// Returns `true` when no staging slots are occupied.
    #[inline]
    pub fn is_empty(&self) -> bool {
        (self.occupied_mask & WMM_TX_FULL_MASK) == 0
    }

    /// Returns the number of currently queued frames.
    #[inline]
    pub fn len(&self) -> usize {
        (self.occupied_mask & WMM_TX_FULL_MASK).count_ones() as usize
    }

    #[inline]
    const fn wmm_wrap_add(base: usize, off: usize) -> usize {
        let sum = base + off;
        if sum >= WMM_TX_QUEUE_CAP {
            sum - WMM_TX_QUEUE_CAP
        } else {
            sum
        }
    }

    fn remove_from_ac_ring(&mut self, rank: usize, idx: usize) {
        let head = usize::from(self.ac_head[rank]);
        let len = usize::from(self.ac_len[rank]);
        if len == 0 {
            return;
        }
        if usize::from(self.ac_queues[rank][head]) == idx {
            self.ac_head[rank] = Self::wmm_wrap_add(head, 1) as u8;
            self.ac_len[rank] = (len - 1) as u8;
            return;
        }
        let mut found = false;
        for step in 0..len {
            let cur = Self::wmm_wrap_add(head, step);
            if !found && usize::from(self.ac_queues[rank][cur]) == idx {
                found = true;
            }
            if found && step + 1 < len {
                let next = Self::wmm_wrap_add(cur, 1);
                self.ac_queues[rank][cur] = self.ac_queues[rank][next];
            }
        }
        if found {
            self.ac_len[rank] = (len - 1) as u8;
        }
    }

    fn record_pushed_slot(
        &mut self,
        idx: usize,
        vif: crate::lmac_mmio::VifId,
        len: usize,
        tid: u8,
    ) {
        if (self.occupied_mask & (1u32 << idx)) != 0 {
            let prev_rank = usize::from(wmm_ac_rank(WmmAc::from_tid(self.tids[idx])));
            self.remove_from_ac_ring(prev_rank, idx);
        }
        self.tids[idx] = tid;
        self.vifs[idx] = vif;
        self.lens[idx] = len as u16;
        self.occupied_mask |= 1u32 << idx;
        let rank = usize::from(wmm_ac_rank(WmmAc::from_tid(tid)));
        let ac_len = usize::from(self.ac_len[rank]);
        if ac_len < WMM_TX_QUEUE_CAP {
            let tail = Self::wmm_wrap_add(usize::from(self.ac_head[rank]), ac_len);
            self.ac_queues[rank][tail] = idx as u8;
            self.ac_len[rank] = (ac_len + 1) as u8;
        }
    }

    fn push_slice_with_vif_tid(
        &mut self,
        idx: usize,
        vif: crate::lmac_mmio::VifId,
        tid: u8,
        frame: &[u8],
    ) {
        let len = frame.len().min(self.frames[idx].len());
        self.frames[idx][..len].copy_from_slice(&frame[..len]);
        self.record_pushed_slot(idx, vif, len, tid);
    }

    #[cfg(test)]
    fn push_slice_with_vif(&mut self, idx: usize, vif: crate::lmac_mmio::VifId, frame: &[u8]) {
        let tid = classify_eth_wmm_tid(frame);
        self.push_slice_with_vif_tid(idx, vif, tid, frame);
    }

    #[cfg(test)]
    fn push_with<R, F: FnOnce(&mut [u8]) -> R>(&mut self, idx: usize, len: usize, f: F) -> R {
        self.push_with_vif(idx, crate::lmac_mmio::VifId::Sta, len, f)
            .0
    }

    fn push_with_vif<R, F: FnOnce(&mut [u8]) -> R>(
        &mut self,
        idx: usize,
        vif: crate::lmac_mmio::VifId,
        len: usize,
        f: F,
    ) -> (R, u8) {
        let result = f(&mut self.frames[idx][..len]);
        let tid = classify_eth_wmm_tid(&self.frames[idx][..len]);
        self.record_pushed_slot(idx, vif, len, tid);
        (result, tid)
    }

    #[inline]
    fn next_free_slot(&self) -> Option<usize> {
        let free = (!self.occupied_mask) & WMM_TX_FULL_MASK;
        if free == 0 {
            None
        } else {
            Some(free.trailing_zeros() as usize)
        }
    }

    #[cfg(test)]
    fn pop_highest(&mut self, out: &mut [u8]) -> Option<usize> {
        self.pop_highest_with_vif(out).map(|(_, len)| len)
    }

    #[inline]
    fn best_highest_idx(&self) -> Option<usize> {
        for rank in (0..4).rev() {
            if self.ac_len[rank] > 0 {
                let head = usize::from(self.ac_head[rank]);
                return Some(usize::from(self.ac_queues[rank][head]));
            }
        }
        None
    }

    #[inline]
    fn peek_highest_meta(&self) -> Option<(usize, crate::lmac_mmio::VifId, WmmAc, usize)> {
        let idx = self.best_highest_idx()?;
        let len = usize::from(self.lens[idx]).min(self.frames[idx].len());
        Some((idx, self.vifs[idx], WmmAc::from_tid(self.tids[idx]), len))
    }

    #[inline]
    fn slot_tid(&self, idx: usize) -> u8 {
        self.tids[idx]
    }

    #[inline]
    fn frame_slice(&self, idx: usize, len: usize) -> &[u8] {
        let bounded = len.min(self.frames[idx].len());
        &self.frames[idx][..bounded]
    }

    #[inline]
    fn mark_slot_free(&mut self, idx: usize) {
        if (self.occupied_mask & (1u32 << idx)) == 0 {
            return;
        }
        let rank = usize::from(wmm_ac_rank(WmmAc::from_tid(self.tids[idx])));
        self.remove_from_ac_ring(rank, idx);
        self.lens[idx] = 0;
        self.occupied_mask &= !(1u32 << idx);
    }

    #[cfg(test)]
    fn pop_highest_with_vif(&mut self, out: &mut [u8]) -> Option<(crate::lmac_mmio::VifId, usize)> {
        let idx = self.best_highest_idx()?;
        let len = usize::from(self.lens[idx]).min(out.len());
        let vif = self.vifs[idx];
        out[..len].copy_from_slice(&self.frames[idx][..len]);
        self.mark_slot_free(idx);
        Some((vif, len))
    }
}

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

/// Timeout per asynchronous STA data TX rate attempt before aborting and
/// stepping down the rate inside `poll()`.
///
/// The hardware ends an attempt by itself after its frame lifetime of 32 TU
/// (32.8 ms) for single MPDUs. This limit must be longer than the lifetime.
/// Measurements on a busy channel show attempts that wait 1 to 17 ms for the
/// channel and then succeed. A shorter limit stops these frames and records a
/// false rate failure.
const ASYNC_TX_ATTEMPT_TIMEOUT_MS: u64 = 40;

/// Hardware `rx_state` (`-0x0b` in `wdev.o`: `wDev_ProcessRxSucData`) emitted
/// when an encrypted MPDU passes through for software crypto decryption.
const RX_STATE_SW_CRYPTO_PASSTHROUGH: u8 = 0xF5;

pub(crate) enum SlotTxError {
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

pub(crate) fn reclaim_tx_slot_if_drained<C: crate::hal::ChipLmacHal, B: WifiMmioBus>(
    lmac: &mut LmacHal<C, B>,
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
pub(crate) unsafe fn send_mpdu_on_slot_with_crypto<C: crate::hal::ChipLmacHal, B: WifiMmioBus>(
    lmac: &mut LmacHal<C, B>,
    tx_slot: &mut WifiTxSlot<1600>,
    mpdu: &[u8],
    rate: WifiPhyRate,
    wait_ack: bool,
    tx_crypto: TxCrypto,
) -> Result<(), SlotTxError> {
    // JUSTIFICATION: Forward pinned-slot invariant to `send_mpdu_on_slot_for_vif`.
    // SAFETY: Caller upholds the pinned `tx_slot` invariant.
    unsafe {
        send_mpdu_on_slot_for_vif(
            lmac,
            tx_slot,
            mpdu,
            rate,
            wait_ack,
            tx_crypto,
            crate::lmac_mmio::VifId::Sta,
        )
    }
}

/// # Safety
///
/// Caller guarantees `tx_slot` remains pinned at a fixed address while TX DMA
/// is in flight.
pub(crate) unsafe fn send_mpdu_on_slot_for_vif<C: crate::hal::ChipLmacHal, B: WifiMmioBus>(
    lmac: &mut LmacHal<C, B>,
    tx_slot: &mut WifiTxSlot<1600>,
    mpdu: &[u8],
    rate: WifiPhyRate,
    wait_ack: bool,
    tx_crypto: TxCrypto,
    vif: crate::lmac_mmio::VifId,
) -> Result<(), SlotTxError> {
    reclaim_tx_slot_if_drained(lmac, tx_slot);
    // JUSTIFICATION: Caller guarantees `tx_slot` stays pinned until TX DMA
    // completes or drains.
    // SAFETY: Forwarded from `send_mpdu_on_slot_for_vif`'s pinned-slot contract.
    let desc_addr = unsafe { tx_slot.tx_prepare(mpdu) }.map_err(SlotTxError::Ring)?;
    let dur = nav_duration_us(rate, wait_ack);
    let res = lmac.submit_and_poll_tx_for_vif(
        desc_addr,
        mpdu,
        TxSubmitCfg {
            rate,
            dur_us: dur,
            wait_ack,
            tx_crypto,
        },
        50_000,
        vif,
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
pub(crate) unsafe fn send_mpdu_on_slot<C: crate::hal::ChipLmacHal, B: WifiMmioBus>(
    lmac: &mut LmacHal<C, B>,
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
unsafe fn send_in_place_on_slot_with_crypto_for_vif<C: crate::hal::ChipLmacHal, B: WifiMmioBus>(
    lmac: &mut LmacHal<C, B>,
    tx_slot: &mut WifiTxSlot<1600>,
    mpdu_len: usize,
    rate: WifiPhyRate,
    wait_ack: bool,
    tx_crypto: TxCrypto,
    vif: crate::lmac_mmio::VifId,
) -> Result<(), SlotTxError> {
    reclaim_tx_slot_if_drained(lmac, tx_slot);
    // JUSTIFICATION: Caller guarantees `tx_slot` stays pinned until TX DMA
    // completes or drains.
    // SAFETY: Forwarded from `send_in_place_on_slot_with_crypto_for_vif`'s pinned-slot contract.
    let desc_addr = unsafe { tx_slot.tx_prepare_in_place(mpdu_len) }.map_err(SlotTxError::Ring)?;
    let res = {
        // JUSTIFICATION: `tx_prepare_in_place` marked the slot in-flight, but
        // `submit_and_poll_tx_for_vif` has not triggered TX DMA yet.
        // SAFETY: Hardware TX DMA is quiescent and cannot concurrently write `tx_slot`.
        let mpdu = &unsafe { tx_slot.buffer_slice() }[..mpdu_len];
        let dur = nav_duration_us(rate, wait_ack);
        lmac.submit_and_poll_tx_for_vif(
            desc_addr,
            mpdu,
            TxSubmitCfg {
                rate,
                dur_us: dur,
                wait_ack,
                tx_crypto,
            },
            50_000,
            vif,
        )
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
pub(crate) fn is_valid_rx_mpdu(ctrl: &WifiRxCtrl, mpdu: &[u8], payload_no_fcs_len: usize) -> bool {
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
pub struct StaTxToken<
    'a,
    C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip,
    B: WifiMmioBus = crate::lmac_mmio::HardwareWifiMmioBus<C>,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    pub(crate) tx: &'a TxCell<C, B, D>,
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> smoltcp::phy::TxToken
    for StaTxToken<'a, C, B, D>
{
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.tx.consume_tx_token(len, f)
    }
}

/// Mutable references to `DriverTxState`'s A-MPDU runtime state so
/// [`DriverTxSink::quiesce_pending_tx_for_key_change`] clears live driver state
/// instead of a local copy (`LOGIC-034`).
pub(crate) struct DriverAmpduSink<'a> {
    pub(crate) in_flight: &'a mut Option<(u8, u64)>,
    pub(crate) ampdu_slot: Option<&'a mut crate::ampdu_tx::AmpduTxSlot>,
    pub(crate) ampdu_chain: Option<&'a mut crate::dma_ring::AmpduChainPool<8>>,
    pub(crate) retry_next: &'a mut Option<u16>,
    pub(crate) burst_retries: &'a mut u8,
    pub(crate) retry_from_failure: &'a mut bool,
    pub(crate) retry_started_ms: &'a mut u64,
}

/// Bridge adapter fulfilling [`StaTxSink`] via the driver's LMAC and TX slot.
pub(crate) struct DriverTxSink<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> {
    pub(crate) lmac: &'a mut LmacHal<C, B>,
    pub(crate) tx_slot: &'a mut WifiTxSlot<1600>,
    pub(crate) tx_pending: Option<&'a mut Option<PendingStaTx>>,
    pub(crate) ampdu: Option<DriverAmpduSink<'a>>,
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> DriverTxSink<'a, C, B> {
    #[inline]
    fn tx_pending_active(&self) -> bool {
        self.tx_pending.as_ref().is_some_and(|p| p.is_some())
            || self.ampdu.as_ref().is_some_and(|a| a.in_flight.is_some())
    }

    /// Aborts any queued async STA TX or A-MPDU burst before installing a new
    /// PTK or clearing STA keys so stale-PN / old-key frames cannot be retried
    /// under new keys.
    fn quiesce_pending_tx_for_key_change(&mut self) {
        if let Some(slot_ref) = self.tx_pending.as_deref_mut() {
            if slot_ref.take().is_some() {
                let drained = match self.lmac.poll_tx_once() {
                    TxPollStatus::Completed | TxPollStatus::Timeout => true,
                    TxPollStatus::Pending => {
                        self.lmac.abort_tx_timeout() != LmacError::TxDrainFailed
                    }
                    TxPollStatus::Error(err) => err != LmacError::TxDrainFailed,
                };
                if drained {
                    // JUSTIFICATION: LMAC confirmed TX finished or abort drained DMA.
                    // SAFETY: Hardware TX DMA is quiescent before key rotation/clear.
                    unsafe {
                        self.tx_slot.mark_completed();
                    }
                }
            }
        }
        if let Some(ampdu) = self.ampdu.as_mut() {
            if ampdu.in_flight.take().is_some() {
                let drain_failed = self.lmac.abort_tx_slot_timeout(crate::regs::HwTxSlot::AcVo)
                    == LmacError::TxDrainFailed;
                if !drain_failed {
                    if let Some(slot) = ampdu.ampdu_slot.as_deref_mut() {
                        if slot.is_in_flight() {
                            // JUSTIFICATION: Abort confirmed `HwTxSlot::AcVo` drained cleanly.
                            // SAFETY: Hardware TX DMA is quiescent before key rotation/clear.
                            unsafe {
                                slot.mark_completed();
                            }
                        }
                    }
                    if let Some(chain) = ampdu.ampdu_chain.as_deref_mut() {
                        if chain.is_in_flight() {
                            // JUSTIFICATION: Abort confirmed `HwTxSlot::AcVo` drained cleanly.
                            // SAFETY: Hardware TX DMA is quiescent before key rotation/clear.
                            unsafe {
                                chain.mark_completed();
                            }
                        }
                    }
                }
            }
            *ampdu.retry_next = None;
            *ampdu.burst_retries = 0;
            *ampdu.retry_from_failure = false;
            *ampdu.retry_started_ms = 0;
        }
    }
}

// DEVIATION R5-1: File-wide assertion ratio in smoltcp_phy.rs is below 2.0 under S-5, and ensure_driver_sta is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
fn ensure_driver_sta(condition: bool, error: StaError) -> Result<(), StaError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> StaTxSink for DriverTxSink<'a, C, B> {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        now_ms: u64,
    ) -> Result<(), StaError> {
        const MAX_RETRY_MPDU_LEN: usize = 512;
        const MAX_ACK_RETRIES: usize = 2;
        let tx_crypto = crate::lmac_mmio::default_tx_crypto(mpdu);
        let first_err = match self.send_mpdu_with_crypto(mpdu, rate, wait_ack, tx_crypto, now_ms) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        // Null-Data keepalives and beacon-loss probes (Type=Data 0x08, Subtype=Null 0x40)
        // are retried on future ticks by `StaMacCore`; skipping synchronous 2x 32.8 ms
        // blocking retries prevents 100 ms Core 0 loop stalls while keeping full retries
        // for Auth/Assoc/EAPOL/ADDBA frames.
        let is_null_data = !mpdu.is_empty() && (mpdu[0] & 0xFC) == 0x48;
        let can_retry = wait_ack
            && !is_null_data
            && mpdu.len() <= MAX_RETRY_MPDU_LEN
            && !matches!(
                first_err,
                StaError::Hardware(LmacError::TxBusy | LmacError::TxDrainFailed)
            );
        if !can_retry {
            return Err(first_err);
        }
        let mut retry_buf = [0u8; MAX_RETRY_MPDU_LEN];
        retry_buf[..mpdu.len()].copy_from_slice(mpdu);
        if mpdu.len() > 1 {
            retry_buf[1] |= 0x08;
        }
        let mut last_err = first_err;
        for _ in 0..MAX_ACK_RETRIES {
            match self.send_mpdu_with_crypto(
                &retry_buf[..mpdu.len()],
                WifiPhyRate::Rate1mL,
                true,
                tx_crypto,
                now_ms,
            ) {
                Ok(()) => return Ok(()),
                Err(retry_err) => {
                    last_err = retry_err;
                    if matches!(
                        last_err,
                        StaError::Hardware(LmacError::TxBusy | LmacError::TxDrainFailed)
                    ) {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    fn send_mpdu_with_crypto(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        tx_crypto: TxCrypto,
        _now_ms: u64,
    ) -> Result<(), StaError> {
        if self.tx_pending_active() {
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
        self.lmac
            .set_vif_bssid(crate::lmac_mmio::VifId::Sta, Some(bssid));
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
        if slot == crate::sta_fsm::STA_PTK_KEY_SLOT {
            self.quiesce_pending_tx_for_key_change();
        }
        self.lmac.install_vif_ccmp_key(
            crate::lmac_mmio::VifId::Sta,
            slot,
            Some(bssid),
            key_idx,
            key,
        );
        Ok(())
    }

    // DEVIATION R5-1: File-wide assertion ratio in smoltcp_phy.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    fn on_clear_crypto_keys(&mut self) -> Result<(), StaError> {
        self.quiesce_pending_tx_for_key_change();
        // Slot 0 is always a valid RX BA slot index during STA key teardown.
        let _ = self
            .lmac
            .configure_hw_rx_ba_session(0, [0; 6], 0, 0, 0, false);
        self.lmac.clear_vif_keys(crate::lmac_mmio::VifId::Sta);
        Ok(())
    }

    // DEVIATION R5-1: File-wide assertion ratio in smoltcp_phy.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    fn on_enable_rx_ba(
        &mut self,
        slot: u8,
        ta: [u8; 6],
        tid: u8,
        ssn: u16,
        win_size: u8,
    ) -> Result<(), StaError> {
        ensure_driver_sta(
            slot < crate::regs::MAC_RX_BA_MAX_SLOTS && tid < 16,
            StaError::Hardware(LmacError::InvalidParam),
        )?;
        ensure_driver_sta(
            ssn < 4096 && (1..=64).contains(&win_size) && ta != [0u8; 6] && (ta[0] & 1) == 0,
            StaError::Hardware(LmacError::InvalidParam),
        )?;
        self.lmac
            .configure_hw_rx_ba_session(slot, ta, tid, ssn, win_size, true)
            .map_err(StaError::Hardware)
    }

    // DEVIATION R5-1: File-wide assertion ratio in smoltcp_phy.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    fn on_disable_rx_ba(&mut self, slot: u8) -> Result<(), StaError> {
        ensure_driver_sta(
            slot < crate::regs::MAC_RX_BA_MAX_SLOTS,
            StaError::Hardware(LmacError::InvalidParam),
        )?;
        self.lmac
            .configure_hw_rx_ba_session(slot, [0; 6], 0, 0, 0, false)
            .map_err(StaError::Hardware)
    }

    fn on_phy_rx_enable(&mut self, enabled: bool) {
        if enabled {
            crate::phy_bridge::phy_enable_rx();
        } else {
            crate::phy_bridge::phy_disable_rx();
        }
    }

    fn read_tsf_us(&self) -> u64 {
        self.lmac.read_tsf_us()
    }

    fn arm_tbtt_timer_us(&mut self, target_tsf_us: u64) {
        self.lmac.arm_tbtt_timer_us(target_tsf_us);
    }

    fn is_tbtt_due(&self) -> bool {
        self.lmac.is_tbtt_due()
    }

    fn defers_ba_retry(&self) -> bool {
        true
    }
}

// DEVIATION R5-1: File-wide assertion ratio in smoltcp_phy.rs is below 2.0 under S-5, and ensure_ap_sink is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
fn ensure_ap_sink(condition: bool, error: ApError) -> Result<(), ApError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Bridge adapter fulfilling [`ApTxSink`] via the driver's LMAC and TX slot.
pub(crate) struct ApDriverTxSink<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> {
    pub(crate) lmac: &'a mut LmacHal<C, B>,
    pub(crate) tx_slot: &'a mut WifiTxSlot<1600>,
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> ApTxSink for ApDriverTxSink<'a, C, B> {
    // DEVIATION R5-1: File-wide assertion ratio in smoltcp_phy.rs is below 2.0 under S-5; send_mpdu enforces two ensure_ap_sink checks. Approved by Jose Molina on 2026-12-14.
    fn send_mpdu(&mut self, mpdu: &[u8], rate: WifiPhyRate, wait_ack: bool) -> Result<(), ApError> {
        const MAX_AP_MPDU_LEN: usize = 1600;
        const MAX_RETRY_MPDU_LEN: usize = 512;
        const MAX_ACK_RETRIES: usize = 2;
        ensure_ap_sink(!mpdu.is_empty(), ApError::BufferTooSmall)?;
        ensure_ap_sink(mpdu.len() <= MAX_AP_MPDU_LEN, ApError::BufferTooSmall)?;
        let tx_crypto = crate::lmac_mmio::default_tx_crypto(mpdu);
        let first_res = self.send_mpdu_with_crypto(mpdu, rate, wait_ack, tx_crypto);
        let Err(first_err) = first_res else {
            return Ok(());
        };
        let can_retry = if wait_ack {
            !matches!(
                first_err,
                ApError::Hardware(LmacError::TxBusy | LmacError::TxDrainFailed)
            )
        } else {
            matches!(first_err, ApError::Hardware(LmacError::TxHardwareError))
        };
        if !can_retry || mpdu.len() > MAX_RETRY_MPDU_LEN {
            return Err(first_err);
        }
        let mut retry_buf = [0u8; MAX_RETRY_MPDU_LEN];
        retry_buf[..mpdu.len()].copy_from_slice(mpdu);
        if wait_ack && mpdu.len() > 1 {
            retry_buf[1] |= 0x08;
        }
        let retry_rate = if wait_ack { WifiPhyRate::Rate1mL } else { rate };
        let mut last_err = first_err;
        for _ in 0..MAX_ACK_RETRIES {
            match self.send_mpdu_with_crypto(
                &retry_buf[..mpdu.len()],
                retry_rate,
                wait_ack,
                tx_crypto,
            ) {
                Ok(()) => return Ok(()),
                Err(retry_err) => {
                    last_err = retry_err;
                    let keep_going = if wait_ack {
                        !matches!(
                            last_err,
                            ApError::Hardware(LmacError::TxBusy | LmacError::TxDrainFailed)
                        )
                    } else {
                        matches!(last_err, ApError::Hardware(LmacError::TxHardwareError))
                    };
                    if !keep_going {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    fn send_mpdu_with_crypto(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        tx_crypto: TxCrypto,
    ) -> Result<(), ApError> {
        // JUSTIFICATION: `ApDriverTxSink` is only created on an initialized
        // `WifiController` / `Esp32StaWifiDriver`, whose `init` / `init_pinned`
        // contract guarantees `self.tx_slot` remains pinned in place until `shutdown()`.
        // SAFETY: `self.tx_slot` is never moved while TX DMA is in flight.
        unsafe {
            send_mpdu_on_slot_for_vif(
                self.lmac,
                self.tx_slot,
                mpdu,
                rate,
                wait_ack,
                tx_crypto,
                crate::lmac_mmio::VifId::Ap,
            )
        }
        .map_err(map_slot_tx_err_to_ap)
    }

    fn on_install_ccmp_key(
        &mut self,
        slot: u8,
        key_idx: u8,
        peer_mac: Option<[u8; 6]>,
        key: &[u8; 16],
    ) -> Result<(), ApError> {
        self.lmac
            .install_vif_ccmp_key(crate::lmac_mmio::VifId::Ap, slot, peer_mac, key_idx, key);
        Ok(())
    }

    fn on_clear_ccmp_slot(&mut self, slot: u8) -> Result<(), ApError> {
        self.lmac
            .clear_vif_ccmp_slot(crate::lmac_mmio::VifId::Ap, slot);
        Ok(())
    }
}

/// Fixed-capacity decapsulated Ethernet RX ring queue isolated from TX/LMAC
/// state so [`smoltcp::phy::Device::receive`] can return borrowed
/// [`StaRxToken`] slices alongside [`StaTxToken`].
pub(crate) struct RxEthQueue<const CAP: usize = RX_ETH_QUEUE_CAP> {
    frames: [[u8; 1536]; CAP],
    lens: [u16; CAP],
    head: usize,
    tail: usize,
    count: usize,
}

impl<const CAP: usize> RxEthQueue<CAP> {
    pub(crate) fn init_in_place(slot: &mut MaybeUninit<Self>) -> &mut Self {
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
        // JUSTIFICATION: Initializing `RxEthQueue` directly inside a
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

    pub(crate) const fn new() -> Self {
        Self {
            frames: [[0u8; 1536]; CAP],
            lens: [0u16; CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub(crate) const fn is_full(&self) -> bool {
        self.count >= CAP
    }

    #[inline]
    pub(crate) fn tail_buf_mut(&mut self) -> &mut [u8] {
        &mut self.frames[self.tail]
    }

    #[inline]
    pub(crate) fn commit_tail(&mut self, len: usize) {
        if self.is_full() {
            return;
        }
        let bounded = len.min(self.frames[self.tail].len());
        self.lens[self.tail] = u16::try_from(bounded).unwrap_or(u16::MAX);
        self.tail = (self.tail + 1) % CAP;
        self.count += 1;
    }

    #[inline]
    pub(crate) fn peek_slice(&self) -> Option<&[u8]> {
        self.peek_at(0)
    }

    #[inline]
    pub(crate) fn peek_at(&self, offset: usize) -> Option<&[u8]> {
        if offset >= self.count {
            return None;
        }
        let idx = (self.head + offset) % CAP;
        let len = usize::from(self.lens[idx]).min(self.frames[idx].len());
        Some(&self.frames[idx][..len])
    }

    #[inline]
    pub(crate) fn pop_slice(&mut self) -> Option<&[u8]> {
        if self.count == 0 {
            return None;
        }
        let idx = self.head;
        let len = usize::from(self.lens[idx]).min(self.frames[idx].len());
        self.head = (self.head + 1) % CAP;
        self.count -= 1;
        Some(&self.frames[idx][..len])
    }

    #[cfg(feature = "embassy-net")]
    #[inline]
    pub(crate) fn pop_slice_mut(&mut self) -> Option<&mut [u8]> {
        if self.count == 0 {
            return None;
        }
        let idx = self.head;
        let len = usize::from(self.lens[idx]).min(self.frames[idx].len());
        self.head = (self.head + 1) % CAP;
        self.count -= 1;
        Some(&mut self.frames[idx][..len])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingStaTx {
    pub(crate) mpdu_len: usize,
    pub(crate) rate: WifiPhyRate,
    pub(crate) started_ms: u64,
    pub(crate) used_fallback: bool,
    pub(crate) same_rate_retried: bool,
    pub(crate) tx_crypto: TxCrypto,
}

/// Returns the NAV duration of a non-aggregated frame: SIFS + ACK, or 0
/// without one.
#[inline]
const fn nav_duration_us(rate: WifiPhyRate, wait_ack: bool) -> u16 {
    if wait_ack {
        response_duration_us(rate, false)
    } else {
        0
    }
}

/// Returns the WMM access category of an 802.11 Data MPDU. Frames without a QoS
/// field are Best Effort.
#[inline]
fn mpdu_wmm_ac(mpdu: &[u8]) -> WmmAc {
    match (mpdu.first(), mpdu.get(24)) {
        (Some(fc0), Some(qos)) if fc0 & 0x8C == 0x88 => WmmAc::from_tid(qos & 0x07),
        _ => WmmAc::Be,
    }
}

/// Writes the 802.11 Duration/ID field. The CCMP AAD does not contain it.
#[inline]
fn set_tx_duration(tx_slot: &mut WifiTxSlot<1600>, dur_us: u16) {
    if let Some(field) = tx_slot.buffer_mut_slice().and_then(|b| b.get_mut(2..4)) {
        field.copy_from_slice(&dur_us.to_le_bytes());
    }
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
pub(crate) struct DriverTxState<
    C: crate::hal::ChipLmacHal,
    B: WifiMmioBus,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    pub(crate) lmac: LmacHal<C, B>,
    pub(crate) tx_slot: D::TxSlot,
    pub(crate) sta: StaMacCore,
    pub(crate) ap: MaybeUninit<ApMacCore>,
    pub(crate) ap_active: bool,
    pub(crate) sta_active: bool,
    pub(crate) now_ms: u64,
    pub(crate) initialized: bool,
    pub(crate) tx_pending: Option<PendingStaTx>,
    pub(crate) pending_eth_tx_failures: u32,
    pub(crate) eth_tx_ok: u32,
    pub(crate) last_sta_error: Option<StaError>,
    pub(crate) wmm_tx_queue: WmmTxQueue,
    pub(crate) ampdu_slot: Option<&'static mut crate::ampdu_tx::AmpduTxSlot>,
    pub(crate) ampdu_chain: Option<&'static mut crate::dma_ring::AmpduChainPool<8>>,
    pub(crate) ampdu_max_subframes: u8,
    /// Low 7 bits (`0..=127`) hold empty A-MPDU delimiters; bit 7 (`0x80`)
    /// packs `ampdu_window_pre_staged` so `DriverTxState` keeps zero extra
    /// PSRAM footprint.
    pub(crate) ampdu_empty_delims: u8,
    pub(crate) ampdu_prev_hw_ba: (u8, u16, u32, u32),
    pub(crate) ampdu_sw_fcs: bool,
    pub(crate) ampdu_tx_ok: u32,
    pub(crate) ampdu_tx_fail: u32,
    pub(crate) ampdu_subframes_tx: u32,
    pub(crate) ampdu_partial_ba: u32,
    pub(crate) ampdu_hw_ba_miss: u32,
    pub(crate) ampdu_tx_ack_fail_no_ba: u32,
    pub(crate) ampdu_ack_fail_mask: u16,
    pub(crate) ampdu_ack_fail_last: u16,
    pub(crate) ampdu_ok_le4: u32,
    pub(crate) ampdu_ok_gt4: u32,
    pub(crate) ampdu_noba_le4: u32,
    pub(crate) ampdu_noba_gt4: u32,
    pub(crate) ampdu_timeout: u32,
    pub(crate) ampdu_hw_err: u32,
    pub(crate) ampdu_drain_fail: u32,
    pub(crate) ampdu_submit_err: u32,
    pub(crate) ampdu_consec_fail: u32,
    pub(crate) ampdu_auto_disabled: bool,
    pub(crate) ampdu_reenable_after_ms: u64,
    pub(crate) ampdu_retry_from_failure: bool,
    /// Packed into the 7-byte alignment hole between `ampdu_retry_from_failure`
    /// (at `8k + 0` right after `u64`) and `ampdu_retry_started_ms: u64` for
    /// 0 B `DriverTxState` growth on both `x86_64` and `xtensa`.
    pub(crate) ampdu_quiesce_timeouts: u32,
    pub(crate) ampdu_retry_started_ms: u64,
    pub(crate) ampdu_tx_crypto: TxCrypto,
    pub(crate) ampdu_timeout_ms: u64,
    pub(crate) ampdu_burst_retries: u8,
    pub(crate) ampdu_active_rate: WifiPhyRate,
    pub(crate) ampdu_in_flight: Option<(u8, u64)>,
    pub(crate) ampdu_retry_next: Option<u16>,
    pub(crate) tx_adapt: TxAdapt,
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> Drop
    for DriverTxState<C, B, D>
{
    fn drop(&mut self) {
        self.clear_ap();
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> DriverTxState<C, B, DynamicWifiDma> {
    pub(crate) fn init_in_place_with_external_tx<'s>(
        slot: &'s mut MaybeUninit<Self>,
        bus: B,
        ext_tx: Option<&'static mut WifiTxSlot<1600>>,
    ) -> &'s mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializing `DriverTxState` directly inside a
        // caller-provided `MaybeUninit` slot avoids large stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut()`.
        unsafe {
            let tx_slot_slot = &mut *core::ptr::addr_of_mut!((*ptr).tx_slot)
                .cast::<MaybeUninit<DmaBacking<WifiTxSlot<1600>>>>();
            match ext_tx {
                Some(ext) => {
                    let _ = DmaBacking::init_external_in_place(tx_slot_slot, ext);
                }
                None => {
                    let _ = DmaBacking::init_inline_in_place(tx_slot_slot, |s| {
                        let _ = WifiTxSlot::init_in_place(s);
                    });
                }
            }
            Self::init_common_fields(ptr, bus);
            slot.assume_init_mut()
        }
    }

    pub(crate) const fn new(bus: B) -> Self {
        Self {
            lmac: LmacHal::new_for_chip(bus),
            tx_slot: DmaBacking::new_inline(WifiTxSlot::new()),
            sta: StaMacCore::new([0; 6]),
            ap: MaybeUninit::uninit(),
            ap_active: false,
            sta_active: true,
            now_ms: 0,
            initialized: false,
            tx_pending: None,
            pending_eth_tx_failures: 0,
            eth_tx_ok: 0,
            last_sta_error: None,
            wmm_tx_queue: WmmTxQueue::new(),
            ampdu_slot: None,
            ampdu_chain: None,
            ampdu_max_subframes: 8,
            ampdu_empty_delims: 0,
            ampdu_prev_hw_ba: (0, 0, 0, 0),
            ampdu_sw_fcs: false,
            ampdu_tx_ok: 0,
            ampdu_tx_fail: 0,
            ampdu_subframes_tx: 0,
            ampdu_partial_ba: 0,
            ampdu_hw_ba_miss: 0,
            ampdu_tx_ack_fail_no_ba: 0,
            ampdu_ack_fail_mask: 0,
            ampdu_ack_fail_last: 999,
            ampdu_ok_le4: 0,
            ampdu_ok_gt4: 0,
            ampdu_noba_le4: 0,
            ampdu_noba_gt4: 0,
            ampdu_timeout: 0,
            ampdu_hw_err: 0,
            ampdu_drain_fail: 0,
            ampdu_submit_err: 0,
            ampdu_consec_fail: 0,
            ampdu_auto_disabled: false,
            ampdu_reenable_after_ms: 0,
            ampdu_retry_from_failure: false,
            ampdu_quiesce_timeouts: 0,
            ampdu_retry_started_ms: 0,
            ampdu_tx_crypto: TxCrypto::SoftwareBypass,
            ampdu_timeout_ms: 62,
            ampdu_burst_retries: 0,
            ampdu_active_rate: WifiPhyRate::Mcs0Lgi,
            ampdu_in_flight: None,
            ampdu_retry_next: None,
            tx_adapt: TxAdapt::new(),
        }
    }
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> DriverTxState<C, B, ExternalWifiDma<'a>> {
    pub(crate) fn init_in_place_with_tx_slot<'s>(
        slot: &'s mut MaybeUninit<Self>,
        bus: B,
        tx_slot: &'a mut WifiTxSlot<1600>,
    ) -> &'s mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializing `DriverTxState` directly inside a
        // caller-provided `MaybeUninit` slot (e.g. in PSRAM) avoids stack
        // temporaries while binding `tx_slot` to internal-SRAM DMA storage.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut()`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).tx_slot).write(tx_slot);
            Self::init_common_fields(ptr, bus);
            slot.assume_init_mut()
        }
    }

    pub(crate) fn new_with_tx_slot(bus: B, tx_slot: &'a mut WifiTxSlot<1600>) -> Self {
        Self {
            lmac: LmacHal::new_for_chip(bus),
            tx_slot,
            sta: StaMacCore::new([0; 6]),
            ap: MaybeUninit::uninit(),
            ap_active: false,
            sta_active: true,
            now_ms: 0,
            initialized: false,
            tx_pending: None,
            pending_eth_tx_failures: 0,
            eth_tx_ok: 0,
            last_sta_error: None,
            wmm_tx_queue: WmmTxQueue::new(),
            ampdu_slot: None,
            ampdu_chain: None,
            ampdu_max_subframes: 8,
            ampdu_empty_delims: 0,
            ampdu_prev_hw_ba: (0, 0, 0, 0),
            ampdu_sw_fcs: false,
            ampdu_tx_ok: 0,
            ampdu_tx_fail: 0,
            ampdu_subframes_tx: 0,
            ampdu_partial_ba: 0,
            ampdu_hw_ba_miss: 0,
            ampdu_tx_ack_fail_no_ba: 0,
            ampdu_ack_fail_mask: 0,
            ampdu_ack_fail_last: 999,
            ampdu_ok_le4: 0,
            ampdu_ok_gt4: 0,
            ampdu_noba_le4: 0,
            ampdu_noba_gt4: 0,
            ampdu_timeout: 0,
            ampdu_hw_err: 0,
            ampdu_drain_fail: 0,
            ampdu_submit_err: 0,
            ampdu_consec_fail: 0,
            ampdu_auto_disabled: false,
            ampdu_reenable_after_ms: 0,
            ampdu_retry_from_failure: false,
            ampdu_quiesce_timeouts: 0,
            ampdu_retry_started_ms: 0,
            ampdu_tx_crypto: TxCrypto::SoftwareBypass,
            ampdu_timeout_ms: 62,
            ampdu_burst_retries: 0,
            ampdu_active_rate: WifiPhyRate::Mcs0Lgi,
            ampdu_in_flight: None,
            ampdu_retry_next: None,
            tx_adapt: TxAdapt::new(),
        }
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> DriverTxState<C, B, D> {
    /// Initializes every field of `Self` except `tx_slot` directly in `ptr`.
    ///
    /// # Safety
    /// `ptr` must be non-null, properly aligned, and valid for writes of `Self`,
    /// and caller must initialize `(*ptr).tx_slot` before assuming `Self` is initialized.
    unsafe fn init_common_fields(ptr: *mut Self, bus: B) {
        let _ = |s: &Self| {
            let Self {
                lmac: _,
                tx_slot: _,
                sta: _,
                ap: _,
                ap_active: _,
                sta_active: _,
                now_ms: _,
                initialized: _,
                tx_pending: _,
                pending_eth_tx_failures: _,
                eth_tx_ok: _,
                last_sta_error: _,
                wmm_tx_queue: _,
                ampdu_slot: _,
                ampdu_chain: _,
                ampdu_max_subframes: _,
                ampdu_empty_delims: _,
                ampdu_prev_hw_ba: _,
                ampdu_sw_fcs: _,
                ampdu_tx_ok: _,
                ampdu_tx_fail: _,
                ampdu_subframes_tx: _,
                ampdu_partial_ba: _,
                ampdu_hw_ba_miss: _,
                ampdu_tx_ack_fail_no_ba: _,
                ampdu_ack_fail_mask: _,
                ampdu_ack_fail_last: _,
                ampdu_ok_le4: _,
                ampdu_ok_gt4: _,
                ampdu_noba_le4: _,
                ampdu_noba_gt4: _,
                ampdu_timeout: _,
                ampdu_hw_err: _,
                ampdu_drain_fail: _,
                ampdu_submit_err: _,
                ampdu_consec_fail: _,
                ampdu_auto_disabled: _,
                ampdu_reenable_after_ms: _,
                ampdu_retry_from_failure: _,
                ampdu_quiesce_timeouts: _,
                ampdu_retry_started_ms: _,
                ampdu_tx_crypto: _,
                ampdu_timeout_ms: _,
                ampdu_burst_retries: _,
                ampdu_active_rate: _,
                ampdu_in_flight: _,
                ampdu_retry_next: _,
                tx_adapt: _,
            } = s;
        };
        // JUSTIFICATION: Shared field-by-field in-place initialization avoids
        // staging `DriverTxState` on the stack for both inline and external DMA.
        // SAFETY: Caller guarantees `ptr` is valid for writes of `Self`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).lmac).write(LmacHal::new_for_chip(bus));
            let sta_slot =
                &mut *core::ptr::addr_of_mut!((*ptr).sta).cast::<MaybeUninit<StaMacCore>>();
            let _ = StaMacCore::init_in_place(sta_slot, [0; 6]);
            core::ptr::addr_of_mut!((*ptr).ap_active).write(false);
            core::ptr::addr_of_mut!((*ptr).sta_active).write(true);
            core::ptr::addr_of_mut!((*ptr).now_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).initialized).write(false);
            core::ptr::addr_of_mut!((*ptr).tx_pending).write(None);
            core::ptr::addr_of_mut!((*ptr).pending_eth_tx_failures).write(0);
            core::ptr::addr_of_mut!((*ptr).eth_tx_ok).write(0);
            core::ptr::addr_of_mut!((*ptr).last_sta_error).write(None);
            let wmm_slot = &mut *core::ptr::addr_of_mut!((*ptr).wmm_tx_queue)
                .cast::<MaybeUninit<WmmTxQueue>>();
            let _ = WmmTxQueue::init_in_place(wmm_slot);
            core::ptr::addr_of_mut!((*ptr).ampdu_slot).write(None);
            core::ptr::addr_of_mut!((*ptr).ampdu_chain).write(None);
            core::ptr::addr_of_mut!((*ptr).ampdu_max_subframes).write(8);
            core::ptr::addr_of_mut!((*ptr).ampdu_empty_delims).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_prev_hw_ba).write((0, 0, 0, 0));
            core::ptr::addr_of_mut!((*ptr).ampdu_sw_fcs).write(false);
            core::ptr::addr_of_mut!((*ptr).ampdu_tx_ok).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_tx_fail).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_subframes_tx).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_partial_ba).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_hw_ba_miss).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_tx_ack_fail_no_ba).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_ack_fail_mask).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_ack_fail_last).write(999);
            core::ptr::addr_of_mut!((*ptr).ampdu_ok_le4).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_ok_gt4).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_noba_le4).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_noba_gt4).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_timeout).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_hw_err).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_drain_fail).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_submit_err).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_consec_fail).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_auto_disabled).write(false);
            core::ptr::addr_of_mut!((*ptr).ampdu_reenable_after_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_retry_from_failure).write(false);
            core::ptr::addr_of_mut!((*ptr).ampdu_quiesce_timeouts).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_retry_started_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_tx_crypto).write(TxCrypto::SoftwareBypass);
            core::ptr::addr_of_mut!((*ptr).ampdu_timeout_ms).write(62);
            core::ptr::addr_of_mut!((*ptr).ampdu_burst_retries).write(0);
            core::ptr::addr_of_mut!((*ptr).ampdu_active_rate).write(WifiPhyRate::Mcs0Lgi);
            core::ptr::addr_of_mut!((*ptr).ampdu_in_flight).write(None);
            core::ptr::addr_of_mut!((*ptr).ampdu_retry_next).write(None);
            core::ptr::addr_of_mut!((*ptr).tx_adapt).write(TxAdapt::new());
        }
    }

    const AMPDU_PRE_STAGED_BIT: u8 = 0x80;

    #[inline]
    pub(crate) fn ampdu_window_pre_staged(&self) -> bool {
        (self.ampdu_empty_delims & Self::AMPDU_PRE_STAGED_BIT) != 0
    }

    #[inline]
    pub(crate) fn set_ampdu_window_pre_staged(&mut self, active: bool) {
        if active {
            self.ampdu_empty_delims |= Self::AMPDU_PRE_STAGED_BIT;
        } else {
            self.ampdu_empty_delims &= !Self::AMPDU_PRE_STAGED_BIT;
        }
    }

    #[inline]
    pub(crate) fn ampdu_empty_delims(&self) -> u8 {
        self.ampdu_empty_delims & !Self::AMPDU_PRE_STAGED_BIT
    }

    #[inline]
    pub(crate) fn set_ampdu_empty_delims(&mut self, empty_delims: u8) {
        let flag = self.ampdu_empty_delims & Self::AMPDU_PRE_STAGED_BIT;
        self.ampdu_empty_delims = flag | empty_delims.min(127);
    }

    /// Returns `true` when the TX staging queue has a place for a frame.
    ///
    /// An idle single-frame slot is not sufficient, because an A-MPDU burst can
    /// be on the air while the queue is full. A token without a place loses the
    /// frame without an error.
    pub(crate) fn has_eth_tx_place(&self, origin: EthTxOrigin) -> bool {
        let reserve = match origin {
            EthTxOrigin::New => TX_REPLY_RESERVE,
            EthTxOrigin::Reply => 0,
        };
        self.wmm_tx_queue.len() + reserve < WMM_TX_QUEUE_CAP
    }

    #[inline]
    pub(crate) const fn tx_pending_idle(&self) -> bool {
        self.tx_pending.is_none()
    }

    #[inline]
    pub(crate) fn ap_ref(&self) -> Option<&ApMacCore> {
        if self.ap_active {
            // JUSTIFICATION: `ap_active` tracks initialization state of `self.ap`.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place`.
            Some(unsafe { self.ap.assume_init_ref() })
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn ap_sink_and_core(
        &mut self,
    ) -> (
        &mut LmacHal<C, B>,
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
        (&mut self.lmac, self.tx_slot.as_tx_slot_mut(), ap)
    }

    #[inline]
    pub(crate) fn sta_sink_and_core(&mut self) -> (DriverTxSink<'_, C, B>, &mut StaMacCore) {
        let sink = DriverTxSink {
            lmac: &mut self.lmac,
            tx_slot: self.tx_slot.as_tx_slot_mut(),
            tx_pending: Some(&mut self.tx_pending),
            ampdu: Some(DriverAmpduSink {
                in_flight: &mut self.ampdu_in_flight,
                ampdu_slot: self.ampdu_slot.as_deref_mut(),
                ampdu_chain: self.ampdu_chain.as_deref_mut(),
                retry_next: &mut self.ampdu_retry_next,
                burst_retries: &mut self.ampdu_burst_retries,
                retry_from_failure: &mut self.ampdu_retry_from_failure,
                retry_started_ms: &mut self.ampdu_retry_started_ms,
            }),
        };
        (sink, &mut self.sta)
    }

    pub(crate) fn clear_ap(&mut self) {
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

    pub(crate) fn reclaim_ampdu_if_drained(&mut self) {
        if self.ampdu_in_flight.is_some() {
            return;
        }
        let slot_busy = self
            .ampdu_slot
            .as_ref()
            .is_some_and(|slot| crate::ampdu_tx::AmpduTxSlot::is_in_flight(slot));
        let chain_busy = self.ampdu_chain.as_ref().is_some_and(|p| p.is_in_flight());
        if !(slot_busy || chain_busy) || !self.lmac.try_reclaim_tx_drain() {
            return;
        }
        if let Some(ampdu_slot) = self.ampdu_slot.as_mut() {
            if ampdu_slot.is_in_flight() {
                // JUSTIFICATION: Prior `TxDrainFailed` left `ampdu_slot` in flight;
                // `try_reclaim_tx_drain()` confirmed `TX_ACTIVE == 0` or MAC clocks
                // are gated so hardware TX DMA cannot read `ampdu_slot`.
                // SAFETY: Hardware TX DMA is quiescent and `ampdu_slot` is uniquely borrowed.
                unsafe {
                    ampdu_slot.mark_completed();
                }
            }
        }
        if let Some(ampdu_chain) = self.ampdu_chain.as_mut() {
            if ampdu_chain.is_in_flight() {
                // JUSTIFICATION: Prior `TxDrainFailed` left `ampdu_chain` in flight;
                // `try_reclaim_tx_drain()` confirmed `TX_ACTIVE == 0` or MAC clocks
                // are gated so hardware TX DMA cannot read `ampdu_chain`.
                // SAFETY: Hardware TX DMA is quiescent and `ampdu_chain` is uniquely borrowed.
                unsafe {
                    ampdu_chain.mark_completed();
                }
            }
        }
    }

    pub(crate) fn submit_staged_eth_for_vif(&mut self, vif: crate::lmac_mmio::VifId, frame: &[u8]) {
        if self.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut self.lmac, self.tx_slot.as_tx_slot_mut());
        }
        let has_ampdu_buf = self.ampdu_chain.is_some() || self.ampdu_slot.is_some();
        if has_ampdu_buf {
            self.reclaim_ampdu_if_drained();
        }
        if !self.initialized || frame.is_empty() || frame.len() > TX_ETH_STAGING_MAX {
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            return;
        }
        let tid = classify_eth_wmm_tid(frame);
        let stage_for_ampdu = vif == crate::lmac_mmio::VifId::Sta
            && has_ampdu_buf
            && self.sta.can_tx_ampdu(0)
            && tid == 0;
        if stage_for_ampdu
            && self.tx_pending_idle()
            && !self.tx_slot.as_tx_slot().is_in_flight()
            && self.ampdu_in_flight.is_none()
            && self.ampdu_retry_next.is_none()
            && self.wmm_tx_queue.is_empty()
            && self
                .try_stage_ampdu_writer(vif, frame.len(), |dst| dst.copy_from_slice(frame))
                .is_ok()
        {
            return;
        }
        if !stage_for_ampdu
            && self.tx_pending_idle()
            && !self.tx_slot.as_tx_slot().is_in_flight()
            && self.ampdu_in_flight.is_none()
            && self.ampdu_retry_next.is_none()
            && self.wmm_tx_queue.is_empty()
        {
            // Fast path: encode directly from caller slice into the TX DMA slot,
            // avoiding the extra copy into `self.sta.tx_buf`.
            match vif {
                crate::lmac_mmio::VifId::Ap => {
                    if self.transmit_ap_eth_slice(frame) {
                        self.pending_eth_tx_failures =
                            self.pending_eth_tx_failures.saturating_add(1);
                    } else {
                        self.eth_tx_ok = self.eth_tx_ok.saturating_add(1);
                    }
                }
                crate::lmac_mmio::VifId::Sta => {
                    self.transmit_sta_eth_slice(frame, tid);
                }
            }
            return;
        }
        let ampdu_target = self.ampdu_target_subframes();
        let push_and_maybe_drain = |this: &mut Self, idx: usize| {
            this.wmm_tx_queue
                .push_slice_with_vif_tid(idx, vif, tid, frame);
            this.on_wmm_slot_pushed(vif, tid, ampdu_target);
        };
        if let Some(idx) = self.wmm_tx_queue.next_free_slot() {
            push_and_maybe_drain(self, idx);
            return;
        }
        self.drain_wmm_tx_queue();
        if let Some(idx) = self.wmm_tx_queue.next_free_slot() {
            push_and_maybe_drain(self, idx);
            return;
        }
        self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
    }

    #[inline]
    fn ampdu_target_subframes(&self) -> usize {
        if self.ampdu_chain.is_some() {
            let base = usize::from(self.ampdu_max_subframes.clamp(2, 8));
            let est_rate = self.tx_adapt.best_rate(self.sta.current_data_rate());
            if est_rate.is_ht() && (est_rate.hw_code() & 0x07) <= 5 {
                base.min(6)
            } else {
                base
            }
        } else {
            2
        }
    }

    fn on_wmm_slot_pushed(&mut self, vif: crate::lmac_mmio::VifId, tid: u8, ampdu_target: usize) {
        let has_ampdu_buf = self.ampdu_chain.is_some() || self.ampdu_slot.is_some();
        let stage_for_ampdu = vif == crate::lmac_mmio::VifId::Sta
            && has_ampdu_buf
            && self.sta.can_tx_ampdu(0)
            && tid == 0;
        let can_progress_now =
            self.tx_pending_idle() || self.ampdu_in_flight.is_some() || self.ampdu_auto_disabled;
        let staged_total = if self.ampdu_window_pre_staged() {
            self.sta.tx_ba().pending_count() + self.wmm_tx_queue.len()
        } else {
            self.wmm_tx_queue.len()
        };
        if can_progress_now
            && (!stage_for_ampdu
                || staged_total >= ampdu_target
                || self.wmm_tx_queue.next_free_slot().is_none())
        {
            self.drain_wmm_tx_queue();
        }
    }

    fn try_stage_ampdu_writer<R, F: FnOnce(&mut [u8]) -> R>(
        &mut self,
        vif: crate::lmac_mmio::VifId,
        len: usize,
        f: F,
    ) -> Result<R, F> {
        let has_ampdu_buf = self.ampdu_chain.is_some() || self.ampdu_slot.is_some();
        if !self.initialized
            || vif != crate::lmac_mmio::VifId::Sta
            || !has_ampdu_buf
            || self.ampdu_auto_disabled
            || !self.tx_pending_idle()
            || self.tx_slot.as_tx_slot().is_in_flight()
            || self.ampdu_in_flight.is_some()
            || self.ampdu_retry_next.is_some()
            || !self.wmm_tx_queue.is_empty()
        {
            return Err(f);
        }
        if self.sta.tx_ba().pending_count() == 0 {
            self.set_ampdu_window_pre_staged(false);
            let cur_seq = self.sta.current_tid_seq_num(0);
            self.sta.tx_ba_mut().sync_window_start(cur_seq);
            self.ampdu_tx_crypto = self.sta.data_tx_crypto();
        }
        if self.sta.data_tx_crypto() != self.ampdu_tx_crypto
            || !self.sta.can_queue_eth_inplace_hw_ccmp(len, 0)
        {
            return Err(f);
        }
        let mut mismatch_tid = 0u8;
        let mut mismatched = false;
        let qres = {
            let mut sink = DriverTxSink {
                lmac: &mut self.lmac,
                tx_slot: self.tx_slot.as_tx_slot_mut(),
                tx_pending: None,
                ampdu: Some(DriverAmpduSink {
                    in_flight: &mut self.ampdu_in_flight,
                    ampdu_slot: self.ampdu_slot.as_deref_mut(),
                    ampdu_chain: self.ampdu_chain.as_deref_mut(),
                    retry_next: &mut self.ampdu_retry_next,
                    burst_retries: &mut self.ampdu_burst_retries,
                    retry_from_failure: &mut self.ampdu_retry_from_failure,
                    retry_started_ms: &mut self.ampdu_retry_started_ms,
                }),
            };
            self.sta.queue_eth_writer_for_ampdu(
                len,
                0,
                self.now_ms,
                &mut sink,
                f,
                |eth, actual_tid| {
                    mismatched = true;
                    mismatch_tid = actual_tid;
                    // Entry guard checks `self.wmm_tx_queue.is_empty()`, so slot 0 is free.
                    debug_assert!(self.wmm_tx_queue.is_empty());
                    self.wmm_tx_queue
                        .push_slice_with_vif_tid(0, vif, actual_tid, eth);
                },
            )
        };
        let (user_ret, outcome) = qres?;
        if mismatched {
            let ampdu_target = self.ampdu_target_subframes();
            self.on_wmm_slot_pushed(vif, mismatch_tid, ampdu_target);
            return Ok(user_ret);
        }
        match outcome {
            Some(Ok(())) => {
                self.set_ampdu_window_pre_staged(true);
                let ampdu_target = self.ampdu_target_subframes();
                let next_seq = self.sta.current_tid_seq_num(0);
                if self.sta.tx_ba().pending_count() >= ampdu_target
                    || !self.sta.tx_ba().has_space_for(next_seq)
                {
                    let _ = self.try_flush_pre_staged_ampdu();
                }
            }
            Some(Err(err)) => {
                self.last_sta_error = Some(err);
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            }
            None => {}
        }
        Ok(user_ret)
    }

    fn try_flush_pre_staged_ampdu(&mut self) -> bool {
        if !self.ampdu_window_pre_staged() {
            return false;
        }
        let has_chain = self.ampdu_chain.as_ref().is_some_and(|s| !s.is_in_flight());
        let has_pair = self.ampdu_slot.as_ref().is_some_and(|s| !s.is_in_flight());
        if !self.tx_pending_idle()
            || self.tx_slot.as_tx_slot().is_in_flight()
            || self.ampdu_in_flight.is_some()
            || self.ampdu_retry_next.is_some()
            || !(has_chain || has_pair)
        {
            return false;
        }
        if self.sta.tx_ba().pending_count() == 0 {
            self.set_ampdu_window_pre_staged(false);
            return false;
        }
        if self.sta.data_tx_crypto() != self.ampdu_tx_crypto || !self.sta.can_tx_ampdu(0) {
            let dropped = u32::try_from(self.sta.tx_ba().pending_count()).unwrap_or(u32::MAX);
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(dropped);
            self.set_ampdu_window_pre_staged(false);
            self.sta.tx_ba_mut().clear_pending_and_advance();
            return false;
        }
        let rate = self.sta.current_data_rate();
        self.tx_adapt.set_ht_sgi_20(self.sta.ht_sgi_20());
        self.tx_adapt.begin_window(self.sta.bssid());
        let burst_rate = self
            .tx_adapt
            .select_rate(rate, self.sta.active_ht_mcs_mask());
        let mut max_sub = if has_chain {
            usize::from(self.ampdu_max_subframes.clamp(2, 8))
        } else {
            2
        };
        if burst_rate.is_ht() && (burst_rate.hw_code() & 0x07) <= 5 {
            max_sub = max_sub.min(6);
        }
        let _ = self.top_up_ampdu_window_from_wmm(max_sub, self.ampdu_tx_crypto);
        self.set_ampdu_window_pre_staged(false);
        if self.tx_slot.as_tx_slot().is_in_flight() {
            self.ampdu_retry_from_failure = false;
            self.ampdu_retry_started_ms = 0;
            self.retransmit_pending_ampdu_subframes_single(rate);
            return true;
        }
        if self.sta.tx_ba().pending_count() < 2 {
            self.ampdu_retry_from_failure = false;
            self.ampdu_retry_started_ms = 0;
            self.retransmit_pending_ampdu_subframes_single(rate);
            return true;
        }
        self.ampdu_burst_retries = 0;
        if !self.submit_pending_ampdu(burst_rate, false) {
            self.ampdu_retry_from_failure = true;
            self.ampdu_retry_started_ms = self.now_ms;
            self.retransmit_pending_ampdu_subframes_single(rate);
        }
        true
    }

    fn auto_disable_ampdu_tx(&mut self) {
        const AMPDU_AUTO_DISABLE_COOLDOWN_MS: u64 = 30_000;
        self.ampdu_consec_fail = 0;
        self.ampdu_burst_retries = 0;
        self.ampdu_retry_next = None;
        self.ampdu_retry_from_failure = false;
        self.ampdu_retry_started_ms = 0;
        self.set_ampdu_window_pre_staged(false);
        self.ampdu_auto_disabled = true;
        self.ampdu_reenable_after_ms = self.now_ms.saturating_add(AMPDU_AUTO_DISABLE_COOLDOWN_MS);
        // Tear down the stalled TX BlockAck session so when the cooldown
        // expires, `addba_budget` negotiates a clean synchronized ADDBA.
        self.sta.tx_ba_mut().stop();
        self.sta.set_ampdu_tx_enabled(false);
    }

    fn reset_ampdu_runtime_state(&mut self, clear_ba: bool) {
        self.ampdu_burst_retries = 0;
        self.ampdu_retry_next = None;
        self.ampdu_retry_from_failure = false;
        self.ampdu_retry_started_ms = 0;
        self.set_ampdu_window_pre_staged(false);
        self.ampdu_consec_fail = 0;
        self.ampdu_auto_disabled = false;
        self.ampdu_reenable_after_ms = 0;
        if clear_ba {
            self.sta.tx_ba_mut().stop();
        }
    }

    fn poll_ampdu_in_flight(&mut self) {
        let Some((subframe_cnt, started_ms)) = self.ampdu_in_flight else {
            return;
        };
        let status = self.lmac.poll_tx_slot_once(crate::regs::HwTxSlot::AcVo);
        let timed_out = matches!(status, TxPollStatus::Pending)
            && self.now_ms.saturating_sub(started_ms) >= self.ampdu_timeout_ms;
        if matches!(status, TxPollStatus::Pending) && !timed_out {
            return;
        }
        self.ampdu_in_flight = None;
        let stall_ms = u32::try_from(self.now_ms.saturating_sub(started_ms)).unwrap_or(u32::MAX);
        let timed_out_snap = if timed_out {
            Some(self.lmac.snap_tx_diag_regs(crate::regs::HwTxSlot::AcVo))
        } else {
            None
        };
        let drain_failed = if timed_out {
            self.lmac.abort_tx_slot_timeout(crate::regs::HwTxSlot::AcVo) == LmacError::TxDrainFailed
        } else {
            matches!(status, TxPollStatus::Error(LmacError::TxDrainFailed))
        };
        if !drain_failed {
            if let Some(ampdu_slot) = self.ampdu_slot.as_mut() {
                if ampdu_slot.is_in_flight() {
                    // JUSTIFICATION: Hardware confirmed completion or clean abort drain.
                    // SAFETY: TX DMA is quiescent and no longer owns `ampdu_slot`.
                    unsafe {
                        ampdu_slot.mark_completed();
                    }
                }
            }
            if let Some(ampdu_chain) = self.ampdu_chain.as_mut() {
                if ampdu_chain.is_in_flight() {
                    // JUSTIFICATION: Hardware confirmed completion or clean abort drain.
                    // SAFETY: TX DMA is quiescent and no longer owns `ampdu_chain`.
                    unsafe {
                        ampdu_chain.mark_completed();
                    }
                }
            }
        }
        if drain_failed {
            if let Some(snap) = timed_out_snap {
                self.lmac.set_last_tx_err_diag(snap);
            }
            self.tx_adapt.finish_burst(BurstOutcome::Stalled(stall_ms));
            self.ampdu_drain_fail = self.ampdu_drain_fail.saturating_add(1);
            self.ampdu_tx_fail = self.ampdu_tx_fail.saturating_add(1);
            self.ampdu_consec_fail = self.ampdu_consec_fail.saturating_add(1);
            self.ampdu_burst_retries = 0;
            self.clear_ampdu_retry_state();
            let dropped = u32::try_from(self.sta.tx_ba().pending_count()).unwrap_or(u32::MAX);
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(dropped);
            // DMA/LMAC drain stall is not an RF failure; do not feed rate control (P-1).
            self.sta.tx_ba_mut().clear_pending_and_advance();
            if self.ampdu_consec_fail >= 64 {
                self.auto_disable_ampdu_tx();
            }
            return;
        }
        // The hardware also latches a BlockAck that arrives damaged, and then reports
        // a failed attempt. On silicon, all 2567 latches with a completed attempt
        // were valid, and 32 latches with status 5 were clearly damaged. A damaged
        // bitmap can show a lost frame as received, and then nobody sends it again.
        // The access point discards the copies that a repeated burst can cause.
        let (hw_ba, ba_acked) = if matches!(status, TxPollStatus::Completed) {
            let mut hw_ba = self.lmac.read_tx_blockack(crate::regs::HwTxSlot::AcVo);
            // Wave 13H-3 (fenced re-read only; `rem==1` merge reverted after
            // 13H-3/13H-4 dropped sub_ack): catch a late hardware BlockAck latch
            // update before incrementing `ampdu_hw_ba_miss`.
            if hw_ba == self.ampdu_prev_hw_ba {
                self.lmac.mem_barrier();
                hw_ba = self.lmac.read_tx_blockack(crate::regs::HwTxSlot::AcVo);
            }
            let (ba_tid, ba_ssn, bm_lo, bm_hi) = hw_ba;
            let ba_bitmap = u64::from(bm_lo) | (u64::from(bm_hi) << 32);
            let old_win_start = self.sta.tx_ba().win_start();
            let ba_changed = hw_ba != self.ampdu_prev_hw_ba;
            let acked = if ba_tid == 0
                && (ba_changed || self.ampdu_burst_retries > 0)
                && (ba_bitmap != 0 || ba_ssn != old_win_start)
            {
                self.sta.tx_ba_mut().process_block_ack(ba_ssn, ba_bitmap)
            } else {
                0
            };
            (hw_ba, acked)
        } else {
            ((0, 0, 0, 0), 0)
        };
        if ba_acked > 0 {
            self.ampdu_prev_hw_ba = hw_ba;
            self.tx_adapt.finish_burst(BurstOutcome::Acked(ba_acked));
            self.ampdu_consec_fail = 0;
            if subframe_cnt <= 4 {
                self.ampdu_ok_le4 = self.ampdu_ok_le4.saturating_add(1);
            } else {
                self.ampdu_ok_gt4 = self.ampdu_ok_gt4.saturating_add(1);
            }
            self.sta.record_eth_tx_sample(self.ampdu_active_rate, true);
            let rem = self.sta.tx_ba().pending_count();
            self.eth_tx_ok = self.eth_tx_ok.saturating_add(ba_acked as u32);
            self.sta.record_hw_ba_ack(ba_acked as u32);
            if rem > 0 {
                self.ampdu_partial_ba = self.ampdu_partial_ba.saturating_add(1);
                // Reset burst retries only when a majority of subframes ACKed;
                // drain remaining holes before starting a fresh 8-frame burst
                // so compact hole retries clear the AP reorder window quickly.
                if ba_acked.saturating_mul(2) >= usize::from(subframe_cnt) {
                    self.ampdu_burst_retries = 0;
                }
                self.retry_or_fallback_ampdu_pending();
            } else {
                self.ampdu_tx_ok = self.ampdu_tx_ok.saturating_add(1);
                self.ampdu_burst_retries = 0;
                self.ampdu_retry_next = None;
                self.ampdu_retry_from_failure = false;
                self.ampdu_retry_started_ms = 0;
                // A burst below the rate of the controller is no evidence for a
                // higher single-frame rate.
                let slower = self.ampdu_active_rate.hw_code() & 0x07
                    < self.sta.current_data_rate().hw_code() & 0x07;
                self.sta
                    .record_eth_tx_outcome_ext(true, false, slower, self.now_ms);
            }
            return;
        }
        if let Some(snap) = timed_out_snap {
            self.lmac.set_last_tx_err_diag(snap);
        }
        let ack_fail_status = match status {
            TxPollStatus::Error(LmacError::TxAckFailed(st)) => Some(st & 0x0F),
            _ => None,
        };
        if ack_fail_status.is_some_and(|st| self.tx_adapt.is_cts_failure(st)) {
            // Hardware stopped at the RTS and did not send the burst. This costs
            // about 0.3 ms, so it has its own retry limit and does not count as a
            // lost burst for the burst retries, the auto-disable, or the rate.
            self.tx_adapt.finish_burst(BurstOutcome::CtsTimeout);
            self.ampdu_subframes_tx = self
                .ampdu_subframes_tx
                .saturating_sub(u32::from(subframe_cnt));
            if self.sta.tx_ba().pending_count() >= 2
                && self.tx_adapt.take_cts_retry()
                && self.submit_pending_ampdu(self.ampdu_active_rate, self.ampdu_burst_retries > 0)
            {
                return;
            }
        } else {
            self.tx_adapt.finish_burst(match (status, ack_fail_status) {
                (TxPollStatus::Completed, _) | (_, Some(_)) => BurstOutcome::NoBlockAck,
                _ => BurstOutcome::Stalled(stall_ms),
            });
        }
        if matches!(status, TxPollStatus::Completed) {
            self.ampdu_hw_ba_miss = self.ampdu_hw_ba_miss.saturating_add(1);
            if self.sta.tx_ba().pending_count() == 0 {
                self.ampdu_burst_retries = 0;
                self.ampdu_retry_next = None;
                self.ampdu_retry_from_failure = false;
                self.ampdu_retry_started_ms = 0;
                return;
            }
            self.ampdu_tx_fail = self.ampdu_tx_fail.saturating_add(1);
            self.ampdu_consec_fail = self.ampdu_consec_fail.saturating_add(1);
            self.sta.tx_ba_mut().mark_pending_retry();
            self.retry_or_fallback_ampdu_pending();
        } else {
            if timed_out || matches!(status, TxPollStatus::Timeout) {
                self.ampdu_timeout = self.ampdu_timeout.saturating_add(1);
            } else if matches!(status, TxPollStatus::Error(LmacError::TxHardwareError)) {
                self.ampdu_hw_err = self.ampdu_hw_err.saturating_add(1);
            } else {
                self.ampdu_tx_ack_fail_no_ba = self.ampdu_tx_ack_fail_no_ba.saturating_add(1);
                if subframe_cnt <= 4 {
                    self.ampdu_noba_le4 = self.ampdu_noba_le4.saturating_add(1);
                } else {
                    self.ampdu_noba_gt4 = self.ampdu_noba_gt4.saturating_add(1);
                }
                if let TxPollStatus::Error(LmacError::TxAckFailed(st)) = status {
                    let nib = u8::try_from(st & 0x0F).unwrap_or(0);
                    self.ampdu_ack_fail_mask |= 1u16 << nib;
                    self.ampdu_ack_fail_last = u16::from(nib);
                }
            }
            if self.sta.tx_ba().pending_count() == 0 {
                self.ampdu_burst_retries = 0;
                self.ampdu_retry_next = None;
                self.ampdu_retry_from_failure = false;
                self.ampdu_retry_started_ms = 0;
                return;
            }
            self.ampdu_tx_fail = self.ampdu_tx_fail.saturating_add(1);
            self.ampdu_consec_fail = self.ampdu_consec_fail.saturating_add(1);
            self.sta.tx_ba_mut().mark_pending_retry();
            self.retry_or_fallback_ampdu_pending();
        }
        if self.ampdu_consec_fail >= 64 {
            self.auto_disable_ampdu_tx();
        }
    }

    fn retry_or_fallback_ampdu_pending(&mut self) {
        if self.sta.tx_ba().pending_count() == 0 {
            self.ampdu_burst_retries = 0;
            self.ampdu_retry_next = None;
            self.ampdu_retry_from_failure = false;
            self.ampdu_retry_started_ms = 0;
            return;
        }
        // `tx_adapt::BurstRatePolicy` selects the burst rate from the goodput.
        // Do not feed negative EWMA samples from A-MPDU `no_ba` or partial-BA
        // bursts: on busy 2.4 GHz links `no_ba` occurs at similar rates across
        // 65 Mbps (43%) and 6.5 Mbps (47%), so negative burst samples lock
        // `ewma_prob` below `PROBE_UP_MIN_EWMA` (750) and ratchet down to MCS0.
        // Single-frame retries in `drive_sta_tx_from` record real SNR failures.
        let has_chain = self.ampdu_chain.as_ref().is_some_and(|s| !s.is_in_flight());
        let has_pair = self.ampdu_slot.as_ref().is_some_and(|s| !s.is_in_flight());
        if self.ampdu_burst_retries < 6
            && self.sta.tx_ba().pending_count() >= 2
            && (has_chain || has_pair)
        {
            self.ampdu_burst_retries = self.ampdu_burst_retries.saturating_add(1);
            // A lost probe burst goes out again at the best known rate.
            let best = self.tx_adapt.best_rate(self.ampdu_active_rate);
            let next_rate = if self.ampdu_burst_retries >= 4 {
                let supported_mask = self.sta.selected_supported_rates_mask();
                next_sta_data_fallback_rate_clamped(best, supported_mask)
                    .filter(|r| r.is_ht())
                    .unwrap_or(best)
            } else {
                best
            };
            if self.submit_pending_ampdu(next_rate, true) {
                return;
            }
        }
        self.ampdu_burst_retries = 0;
        self.ampdu_retry_from_failure = true;
        self.ampdu_retry_started_ms = self.now_ms;
        self.ampdu_retry_next = Some(self.sta.tx_ba().win_start() & 0x0FFF);
    }

    #[inline(never)]
    fn submit_pending_ampdu(&mut self, rate: WifiPhyRate, is_retry: bool) -> bool {
        let tx_crypto = self.sta.data_tx_crypto();
        if self.sta.tx_ba().pending_count() > 0 && tx_crypto != self.ampdu_tx_crypto {
            self.sta.tx_ba_mut().stop();
            self.ampdu_retry_next = None;
            self.ampdu_retry_from_failure = false;
            self.ampdu_retry_started_ms = 0;
            return false;
        }
        let dur_us = response_duration_us(rate, true);
        self.sta.tx_ba_mut().set_pending_duration(dur_us);
        let empty_delims = self.ampdu_empty_delims();
        let chain_ready = self.ampdu_chain.as_ref().is_some_and(|s| !s.is_in_flight());
        let slot_ready = self.ampdu_slot.as_ref().is_some_and(|s| !s.is_in_flight());
        let (desc_addr, first_mpdu_len, total_ampdu_len, subframe_cnt, used_chain) = if chain_ready
        {
            let Some(ampdu_chain) = self.ampdu_chain.take() else {
                return false;
            };
            let mut slices: [&[u8]; 8] = [&[]; 8];
            let cnt = self.sta.tx_ba().pending_slices_into(&mut slices);
            let res = if cnt >= 2 {
                // JUSTIFICATION: `ampdu_chain` is a `'static` internal-SRAM
                // DMA pool pinned for the lifetime of the driver and checked
                // `!is_in_flight()` immediately above.
                // SAFETY: `ampdu_chain` stays at a fixed internal-SRAM address
                // and is not owned by TX DMA (`chain_ready` is true).
                unsafe { ampdu_chain.tx_prepare_chain(&slices[..cnt], empty_delims) }
            } else {
                Err(DmaRingError::BufferTooShort)
            };
            self.ampdu_chain = Some(ampdu_chain);
            match res {
                Ok((d, f, t)) => (d, f, t, cnt as u8, true),
                Err(_) => return false,
            }
        } else if slot_ready {
            let Some(ampdu_slot) = self.ampdu_slot.take() else {
                return false;
            };
            let res = match self.sta.tx_ba().first_two_pending_slices() {
                Some((m0, m1)) => {
                    // JUSTIFICATION: `ampdu_slot` is a `'static` internal-SRAM
                    // DMA slot pinned for the lifetime of the driver and checked
                    // `!is_in_flight()` immediately above.
                    // SAFETY: `ampdu_slot` stays at a fixed internal-SRAM address
                    // and is not owned by TX DMA (`slot_ready` is true).
                    unsafe { ampdu_slot.tx_prepare_ampdu_pair(m0, m1) }
                }
                None => Err(DmaRingError::BufferTooShort),
            };
            self.ampdu_slot = Some(ampdu_slot);
            match res {
                Ok((d, f, t)) => (d, f, t, 2u8, false),
                Err(_) => return false,
            }
        } else {
            return false;
        };

        let airtime_us = estimate_tx_duration_us(total_ampdu_len, rate);
        // Hardware `lifetime_tu = 48` (~49.2 ms) terminates STA TX cleanly;
        // keep software timeout >= 62 ms so backoff + airtime + 1 ms tick
        // quantization never race hardware completion into false abort timeouts.
        self.ampdu_timeout_ms = (u64::from(airtime_us) / 1000).saturating_add(58).max(62);
        self.ampdu_active_rate = rate;
        if self.ampdu_burst_retries == 0 {
            self.ampdu_prev_hw_ba = self.lmac.read_tx_blockack(crate::regs::HwTxSlot::AcVo);
        }

        let access = self.tx_adapt.begin_burst_with_retry(
            self.sta.be_edca(),
            rate,
            total_ampdu_len,
            airtime_us,
            subframe_cnt,
            is_retry,
        );
        let submit_res = self.lmac.submit_ampdu_chain_slot_with_access(
            crate::regs::HwTxSlot::AcVo,
            desc_addr,
            first_mpdu_len,
            total_ampdu_len,
            rate,
            dur_us,
            tx_crypto,
            crate::lmac_mmio::VifId::Sta,
            Some(access),
        );
        if submit_res.is_err() {
            self.tx_adapt.cancel_burst();
            if used_chain {
                if let Some(ampdu_chain) = self.ampdu_chain.as_mut() {
                    // JUSTIFICATION: `submit_ampdu_chain_slot` failed before arming DMA.
                    // SAFETY: Hardware DMA does not own `ampdu_chain`.
                    unsafe {
                        ampdu_chain.mark_completed();
                    }
                }
            } else if let Some(ampdu_slot) = self.ampdu_slot.as_mut() {
                // JUSTIFICATION: `submit_ampdu_chain_slot` failed before arming DMA.
                // SAFETY: Hardware DMA does not own `ampdu_slot`.
                unsafe {
                    ampdu_slot.mark_completed();
                }
            }
            self.ampdu_submit_err = self.ampdu_submit_err.saturating_add(1);
            self.ampdu_tx_fail = self.ampdu_tx_fail.saturating_add(1);
            self.ampdu_consec_fail = self.ampdu_consec_fail.saturating_add(1);
            if self.ampdu_consec_fail >= 64 {
                self.auto_disable_ampdu_tx();
            }
            return false;
        }
        self.ampdu_subframes_tx = self
            .ampdu_subframes_tx
            .saturating_add(u32::from(subframe_cnt));
        self.ampdu_in_flight = Some((subframe_cnt, self.now_ms));
        if let Some(wait_us) = ht_ampdu_quiesce_wait_us(rate, subframe_cnt, airtime_us) {
            if !self
                .lmac
                .quiesce_spi0_during_ht_burst(crate::regs::HwTxSlot::AcVo, wait_us, 240)
            {
                self.ampdu_quiesce_timeouts = self.ampdu_quiesce_timeouts.saturating_add(1);
            }
        }
        true
    }

    #[inline]
    fn clear_ampdu_retry_state(&mut self) {
        self.ampdu_retry_next = None;
        self.ampdu_retry_from_failure = false;
        self.ampdu_retry_started_ms = 0;
        self.set_ampdu_window_pre_staged(false);
    }

    fn copy_next_ampdu_retry_into_slot(
        &mut self,
        min_seq: u16,
    ) -> Result<Option<(u16, usize)>, u16> {
        let Some(slot_buf) = self.tx_slot.as_tx_slot_mut().buffer_mut_slice() else {
            return match self.sta.copy_tx_ba_frame_from_seq_to_tx_buf(min_seq) {
                Some((seq, _)) => Err((seq.wrapping_add(1)) & 0x0FFF),
                None => Ok(None),
            };
        };
        let slot_cap = slot_buf.len();
        if let Some(found) = self.sta.tx_ba().copy_frame_from_seq(min_seq, slot_buf) {
            return Ok(Some(found));
        }
        if slot_cap < crate::ampdu_tx::TX_BA_MAX_MPDU {
            if let Some((seq, _)) = self.sta.copy_tx_ba_frame_from_seq_to_tx_buf(min_seq) {
                return Err((seq.wrapping_add(1)) & 0x0FFF);
            }
        }
        Ok(None)
    }

    fn try_step_ampdu_retry(&mut self) -> bool {
        const AMPDU_RETRY_BUDGET_MS: u64 = 150;
        for _ in 0..crate::sta_fsm::STA_BA_WIN {
            let Some(min_seq) = self.ampdu_retry_next else {
                return false;
            };
            if self.sta.data_tx_crypto() != self.ampdu_tx_crypto {
                self.sta.tx_ba_mut().stop();
                self.clear_ampdu_retry_state();
                return false;
            }
            if self.ampdu_retry_from_failure
                && self.ampdu_retry_started_ms != 0
                && self.now_ms.saturating_sub(self.ampdu_retry_started_ms) >= AMPDU_RETRY_BUDGET_MS
            {
                let dropped = u32::try_from(self.sta.tx_ba().pending_count()).unwrap_or(u32::MAX);
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(dropped);
                self.sta.tx_ba_mut().clear_pending_and_advance();
                self.clear_ampdu_retry_state();
                return false;
            }
            let (seq, len) = match self.copy_next_ampdu_retry_into_slot(min_seq) {
                Ok(Some(found)) => found,
                Ok(None) => {
                    self.clear_ampdu_retry_state();
                    self.sta.tx_ba_mut().clear_pending_and_advance();
                    return false;
                }
                Err(next_seq) => {
                    // Slot error is not an RF failure; do not feed rate control (P-1).
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                    self.ampdu_retry_next = Some(next_seq);
                    continue;
                }
            };
            let next_seq = (seq.wrapping_add(1)) & 0x0FFF;
            let rate = self.sta.current_data_rate();
            let same_rate_retried = self.ampdu_retry_from_failure;
            // Keep `used_fallback = false` for the initial single-frame retry so
            // an ACKed retry after an A-MPDU rate change does not call
            // `on_tx_failure()` and cascade down to MCS0 (`drive_sta_tx_from`
            // sets `used_fallback = true` only if the single frame itself falls back).
            let used_fallback = false;
            let tx_crypto = self.ampdu_tx_crypto;
            self.ampdu_retry_next = Some(next_seq);
            self.drive_sta_tx_from(len, rate, used_fallback, same_rate_retried, tx_crypto);
            if !self.tx_pending_idle() || self.tx_slot.as_tx_slot().is_in_flight() {
                return true;
            }
            let preempt = self
                .wmm_tx_queue
                .peek_highest_meta()
                .is_some_and(|(_, vif, ac, _)| {
                    vif == crate::lmac_mmio::VifId::Ap || matches!(ac, WmmAc::Vo | WmmAc::Vi)
                });
            if preempt {
                return false;
            }
        }
        false
    }

    fn retransmit_pending_ampdu_subframes_single(&mut self, _rate: WifiPhyRate) {
        if self.sta.tx_ba().pending_count() > 0 {
            self.ampdu_retry_next = Some(self.sta.tx_ba().win_start() & 0x0FFF);
        } else {
            self.ampdu_retry_next = None;
            self.ampdu_retry_from_failure = false;
            self.ampdu_retry_started_ms = 0;
        }
    }

    #[inline]
    pub(crate) fn needs_wmm_drain(&self) -> bool {
        !self.wmm_tx_queue.is_empty()
            || self.ampdu_in_flight.is_some()
            || self.ampdu_retry_next.is_some()
            || self.sta.tx_ba().pending_count() > 0
            || self.ampdu_auto_disabled
            || self.tx_slot.as_tx_slot().is_in_flight()
            || self
                .ampdu_slot
                .as_ref()
                .is_some_and(|slot| crate::ampdu_tx::AmpduTxSlot::is_in_flight(slot))
            || self.ampdu_chain.as_ref().is_some_and(|p| p.is_in_flight())
    }

    fn top_up_ampdu_window_from_wmm(
        &mut self,
        max_sub: usize,
        queue_crypto: crate::lmac_mmio::TxCrypto,
    ) -> usize {
        if self.sta.data_tx_crypto() != queue_crypto {
            return 0;
        }
        let mut queued = 0usize;
        while self.sta.tx_ba().pending_count() < max_sub && queued < max_sub {
            let Some((idx, vif, _, len)) = self.wmm_tx_queue.peek_highest_meta() else {
                break;
            };
            if vif != crate::lmac_mmio::VifId::Sta || self.wmm_tx_queue.slot_tid(idx) != 0 {
                break;
            }
            let q = {
                let mut sink = DriverTxSink {
                    lmac: &mut self.lmac,
                    tx_slot: self.tx_slot.as_tx_slot_mut(),
                    tx_pending: None,
                    ampdu: Some(DriverAmpduSink {
                        in_flight: &mut self.ampdu_in_flight,
                        ampdu_slot: self.ampdu_slot.as_deref_mut(),
                        ampdu_chain: self.ampdu_chain.as_deref_mut(),
                        retry_next: &mut self.ampdu_retry_next,
                        burst_retries: &mut self.ampdu_burst_retries,
                        retry_from_failure: &mut self.ampdu_retry_from_failure,
                        retry_started_ms: &mut self.ampdu_retry_started_ms,
                    }),
                };
                self.sta.queue_eth_for_ampdu(
                    self.wmm_tx_queue.frame_slice(idx, len),
                    self.now_ms,
                    &mut sink,
                )
            };
            if !matches!(q, Ok(true)) {
                break;
            }
            self.wmm_tx_queue.mark_slot_free(idx);
            queued += 1;
        }
        queued
    }

    fn try_flush_ampdu_pair_from_wmm(&mut self) -> bool {
        let has_chain = self.ampdu_chain.as_ref().is_some_and(|s| !s.is_in_flight());
        let has_pair = self.ampdu_slot.as_ref().is_some_and(|s| !s.is_in_flight());
        if !self.tx_pending_idle()
            || self.tx_slot.as_tx_slot().is_in_flight()
            || self.ampdu_in_flight.is_some()
            || self.ampdu_retry_next.is_some()
            || !(has_chain || has_pair)
            || !self.sta.can_tx_ampdu(0)
            || self.wmm_tx_queue.len() < 2
            || self.sta.tx_ba().pending_count() != 0
        {
            return false;
        }
        let Some((idx1, vif1, _, _)) = self.wmm_tx_queue.peek_highest_meta() else {
            return false;
        };
        if vif1 != crate::lmac_mmio::VifId::Sta || self.wmm_tx_queue.slot_tid(idx1) != 0 {
            return false;
        }
        let cur_seq = self.sta.current_tid_seq_num(0);
        self.sta.tx_ba_mut().sync_window_start(cur_seq);
        let queue_crypto = self.sta.data_tx_crypto();
        self.ampdu_tx_crypto = queue_crypto;

        let rate = self.sta.current_data_rate();
        self.tx_adapt.set_ht_sgi_20(self.sta.ht_sgi_20());
        self.tx_adapt.begin_window(self.sta.bssid());
        let burst_rate = self
            .tx_adapt
            .select_rate(rate, self.sta.active_ht_mcs_mask());
        let mut max_sub = if has_chain {
            usize::from(self.ampdu_max_subframes.clamp(2, 8))
        } else {
            2
        };
        if burst_rate.is_ht() && (burst_rate.hw_code() & 0x07) <= 5 {
            max_sub = max_sub.min(6);
        }
        let queued = self.top_up_ampdu_window_from_wmm(max_sub, queue_crypto);
        if queued == 0 {
            self.sta.tx_ba_mut().clear_pending_and_advance();
            return false;
        }
        if self.tx_slot.as_tx_slot().is_in_flight() {
            self.ampdu_retry_from_failure = false;
            self.ampdu_retry_started_ms = 0;
            self.retransmit_pending_ampdu_subframes_single(rate);
            return true;
        }

        if self.sta.tx_ba().pending_count() < 2 {
            self.ampdu_retry_from_failure = false;
            self.ampdu_retry_started_ms = 0;
            self.retransmit_pending_ampdu_subframes_single(rate);
            return true;
        }
        self.ampdu_burst_retries = 0;
        if !self.submit_pending_ampdu(burst_rate, false) {
            self.ampdu_retry_from_failure = true;
            self.ampdu_retry_started_ms = self.now_ms;
            self.retransmit_pending_ampdu_subframes_single(rate);
        }
        true
    }

    pub(crate) fn drain_wmm_tx_queue(&mut self) {
        if !self.initialized {
            return;
        }
        if self.ampdu_auto_disabled && self.now_ms >= self.ampdu_reenable_after_ms {
            self.ampdu_auto_disabled = false;
            self.ampdu_reenable_after_ms = 0;
            self.ampdu_consec_fail = 0;
            self.sta.set_ampdu_tx_enabled(true);
        }
        let has_ampdu = self.ampdu_chain.is_some() || self.ampdu_slot.is_some();
        if !has_ampdu && self.wmm_tx_queue.is_empty() {
            return;
        }
        for _ in 0..WMM_TX_QUEUE_CAP {
            if self.ampdu_in_flight.is_some() {
                self.poll_ampdu_in_flight();
                if self.ampdu_in_flight.is_some() {
                    break;
                }
            }
            if has_ampdu {
                self.reclaim_ampdu_if_drained();
            }
            if self.tx_pending_idle() {
                reclaim_tx_slot_if_drained(&mut self.lmac, self.tx_slot.as_tx_slot_mut());
            }
            if !self.tx_pending_idle() || self.tx_slot.as_tx_slot().is_in_flight() {
                break;
            }
            if has_ampdu {
                if !self.ampdu_window_pre_staged()
                    && self.ampdu_retry_next.is_none()
                    && self.sta.tx_ba().pending_count() > 0
                {
                    self.ampdu_retry_next = Some(self.sta.tx_ba().win_start() & 0x0FFF);
                    if self.ampdu_retry_started_ms == 0 {
                        self.ampdu_retry_started_ms = self.now_ms;
                    }
                }
                let preempt_frame = (self.ampdu_retry_next.is_some()
                    || self.ampdu_window_pre_staged())
                    && self
                        .wmm_tx_queue
                        .peek_highest_meta()
                        .is_some_and(|(_, vif, ac, _)| {
                            vif == crate::lmac_mmio::VifId::Ap
                                || matches!(ac, WmmAc::Vo | WmmAc::Vi)
                        });
                if !preempt_frame {
                    if self.try_flush_pre_staged_ampdu() {
                        if self.ampdu_in_flight.is_some()
                            || self.tx_slot.as_tx_slot().is_in_flight()
                            || !self.tx_pending_idle()
                        {
                            break;
                        }
                        continue;
                    }
                    if self.try_step_ampdu_retry() {
                        break;
                    }
                    if self.try_flush_ampdu_pair_from_wmm() {
                        break;
                    }
                }
            }
            let Some((idx, vif, _, len)) = self.wmm_tx_queue.peek_highest_meta() else {
                break;
            };
            self.transmit_wmm_slot(idx, vif, len);
        }
    }

    fn transmit_wmm_slot(&mut self, idx: usize, vif: crate::lmac_mmio::VifId, len: usize) {
        if len == 0 || len > TX_ETH_STAGING_MAX {
            self.wmm_tx_queue.mark_slot_free(idx);
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            return;
        }
        match vif {
            crate::lmac_mmio::VifId::Ap => {
                if self.transmit_wmm_ap_slot(idx, len) {
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                } else {
                    self.eth_tx_ok = self.eth_tx_ok.saturating_add(1);
                }
            }
            crate::lmac_mmio::VifId::Sta => {
                self.transmit_wmm_sta_slot(idx, len);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn ensure_ap_gtk_hw_key_if_group(&mut self, da: &[u8; 6]) {
        if (da[0] & 0x01) == 0 {
            return;
        }
        let (lmac, tx_slot, ap_opt) = self.ap_sink_and_core();
        if let Some(ap) = ap_opt {
            let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
            ap.ensure_gtk_hw_key_installed(&mut ap_sink);
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_ap_tx_pn_exhaustion_if_needed(
        &mut self,
        da: &[u8; 6],
        res: &Result<(usize, bool, TxCrypto), crate::ap_fsm::ApError>,
    ) {
        if matches!(
            res,
            Err(crate::ap_fsm::ApError::Frame(
                crate::frames_80211::FrameError::InvalidPacketNumber
            ))
        ) {
            let (lmac, tx_slot, ap_opt) = self.ap_sink_and_core();
            if let Some(ap) = ap_opt {
                let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                ap.on_tx_pn_exhausted(da, &mut ap_sink);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn transmit_wmm_ap_slot(&mut self, idx: usize, len: usize) -> bool {
        if !self.ap_active {
            self.wmm_tx_queue.mark_slot_free(idx);
            return true;
        }
        let mut da = [0u8; 6];
        let has_hdr = {
            let eth = self.wmm_tx_queue.frame_slice(idx, len);
            if eth.len() >= 14 {
                da.copy_from_slice(&eth[0..6]);
                true
            } else {
                false
            }
        };
        if has_hdr {
            self.ensure_ap_gtk_hw_key_if_group(&da);
        }
        let mpdu_meta = {
            // JUSTIFICATION: `ap_active` tracks initialization of `self.ap`.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place`.
            let ap = unsafe { self.ap.assume_init_mut() };
            let Some(slot_buf) = self.tx_slot.as_tx_slot_mut().buffer_mut_slice() else {
                self.wmm_tx_queue.mark_slot_free(idx);
                return true;
            };
            let eth_frame = self.wmm_tx_queue.frame_slice(idx, len);
            if ap.buffer_eth_if_ps(eth_frame) {
                self.wmm_tx_queue.mark_slot_free(idx);
                return false;
            }
            ap.prepare_eth_mpdu(eth_frame, slot_buf)
        };
        self.wmm_tx_queue.mark_slot_free(idx);
        if has_hdr {
            self.handle_ap_tx_pn_exhaustion_if_needed(&da, &mpdu_meta);
        }
        self.finish_ap_eth_tx(mpdu_meta)
    }

    fn transmit_wmm_sta_slot(&mut self, idx: usize, len: usize) {
        let tid = self.wmm_tx_queue.slot_tid(idx);
        let (bssid, pn, seq) = {
            let mut sink = DriverTxSink {
                lmac: &mut self.lmac,
                tx_slot: self.tx_slot.as_tx_slot_mut(),
                tx_pending: None,
                ampdu: Some(DriverAmpduSink {
                    in_flight: &mut self.ampdu_in_flight,
                    ampdu_slot: self.ampdu_slot.as_deref_mut(),
                    ampdu_chain: self.ampdu_chain.as_deref_mut(),
                    retry_next: &mut self.ampdu_retry_next,
                    burst_retries: &mut self.ampdu_burst_retries,
                    retry_from_failure: &mut self.ampdu_retry_from_failure,
                    retry_started_ms: &mut self.ampdu_retry_started_ms,
                }),
            };
            match self
                .sta
                .begin_staged_eth_tx_tid(tid, self.now_ms, &mut sink)
            {
                Ok(meta) => meta,
                Err(e) => {
                    self.wmm_tx_queue.mark_slot_free(idx);
                    self.last_sta_error = Some(e);
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                    return;
                }
            }
        };
        let encode_res = {
            let Some(slot_buf) = self.tx_slot.as_tx_slot_mut().buffer_mut_slice() else {
                self.wmm_tx_queue.mark_slot_free(idx);
                self.last_sta_error = Some(StaError::Hardware(LmacError::TxDrainFailed));
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                return;
            };
            let eth_frame = self.wmm_tx_queue.frame_slice(idx, len);
            self.sta
                .encode_eth_mpdu_slice_tid(eth_frame, tid, bssid, pn, seq, slot_buf)
        };
        self.wmm_tx_queue.mark_slot_free(idx);
        let mpdu_len = match encode_res {
            Ok(n) => n,
            Err(e) => {
                self.last_sta_error = Some(e);
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                return;
            }
        };
        let tx_crypto = self.sta.data_tx_crypto();
        let initial_rate = self.sta.current_data_rate();
        self.drive_sta_tx_from(mpdu_len, initial_rate, false, false, tx_crypto);
    }

    #[cold]
    #[inline(never)]
    fn transmit_staged_ap_eth(&mut self, len: usize) -> bool {
        if !self.ap_active {
            return true;
        }
        let mut da = [0u8; 6];
        let has_hdr = match self.sta.tx_buf_slice().get(..len) {
            Some(eth) if eth.len() >= 14 => {
                da.copy_from_slice(&eth[0..6]);
                true
            }
            _ => false,
        };
        if has_hdr {
            self.ensure_ap_gtk_hw_key_if_group(&da);
        }
        let mpdu_meta = {
            // JUSTIFICATION: `ap_active` tracks initialization state of `self.ap`.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place`.
            let ap = unsafe { self.ap.assume_init_mut() };
            let Some(slot_buf) = self.tx_slot.as_tx_slot_mut().buffer_mut_slice() else {
                return true;
            };
            let Some(eth_frame) = self.sta.tx_buf_slice().get(..len) else {
                return true;
            };
            if ap.buffer_eth_if_ps(eth_frame) {
                return false;
            }
            ap.prepare_eth_mpdu(eth_frame, slot_buf)
        };
        if has_hdr {
            self.handle_ap_tx_pn_exhaustion_if_needed(&da, &mpdu_meta);
        }
        self.finish_ap_eth_tx(mpdu_meta)
    }

    #[cold]
    #[inline(never)]
    fn transmit_ap_eth_slice(&mut self, eth_frame: &[u8]) -> bool {
        if !self.ap_active {
            return true;
        }
        let mut da = [0u8; 6];
        let has_hdr = if eth_frame.len() >= 14 {
            da.copy_from_slice(&eth_frame[0..6]);
            true
        } else {
            false
        };
        if has_hdr {
            self.ensure_ap_gtk_hw_key_if_group(&da);
        }
        let mpdu_meta = {
            // JUSTIFICATION: `ap_active` tracks initialization state of `self.ap`.
            // SAFETY: `self.ap` was initialized via `ApMacCore::init_in_place`.
            let ap = unsafe { self.ap.assume_init_mut() };
            let Some(slot_buf) = self.tx_slot.as_tx_slot_mut().buffer_mut_slice() else {
                return true;
            };
            if ap.buffer_eth_if_ps(eth_frame) {
                return false;
            }
            ap.prepare_eth_mpdu(eth_frame, slot_buf)
        };
        if has_hdr {
            self.handle_ap_tx_pn_exhaustion_if_needed(&da, &mpdu_meta);
        }
        self.finish_ap_eth_tx(mpdu_meta)
    }

    #[cold]
    #[inline(never)]
    fn finish_ap_eth_tx(
        &mut self,
        mpdu_meta: Result<(usize, bool, TxCrypto), crate::ap_fsm::ApError>,
    ) -> bool {
        let Ok((mpdu_len, is_group, tx_crypto)) = mpdu_meta else {
            return true;
        };
        if is_group {
            // JUSTIFICATION: `DriverTxState::transmit_staged_ap_eth` runs only
            // after `initialized == true`, so `self.tx_slot` stays pinned until
            // `shutdown()`.
            // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
            return unsafe {
                send_in_place_on_slot_with_crypto_for_vif(
                    &mut self.lmac,
                    self.tx_slot.as_tx_slot_mut(),
                    mpdu_len,
                    WifiPhyRate::Rate1mL,
                    false,
                    tx_crypto,
                    crate::lmac_mmio::VifId::Ap,
                )
            }
            .is_err();
        }
        // JUSTIFICATION: `self.tx_slot` remains pinned until `shutdown()`.
        // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
        match unsafe {
            send_in_place_on_slot_with_crypto_for_vif(
                &mut self.lmac,
                self.tx_slot.as_tx_slot_mut(),
                mpdu_len,
                WifiPhyRate::Rate6m,
                true,
                tx_crypto,
                crate::lmac_mmio::VifId::Ap,
            )
        } {
            Ok(()) => false,
            Err(
                SlotTxError::Ring(DmaRingError::TxBusy)
                | SlotTxError::Lmac(LmacError::TxDrainFailed),
            ) => true,
            Err(_) => {
                set_tx_retry_bit(self.tx_slot.as_tx_slot_mut());
                // JUSTIFICATION: `self.tx_slot` remains pinned until `shutdown()`.
                // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
                unsafe {
                    send_in_place_on_slot_with_crypto_for_vif(
                        &mut self.lmac,
                        self.tx_slot.as_tx_slot_mut(),
                        mpdu_len,
                        WifiPhyRate::Rate1mL,
                        true,
                        tx_crypto,
                        crate::lmac_mmio::VifId::Ap,
                    )
                }
                .is_err()
            }
        }
    }

    #[inline]
    fn finish_sta_tx_ok(&mut self, used_fallback: bool, same_rate_retried: bool) {
        self.tx_pending = None;
        self.sta
            .record_eth_tx_outcome_ext(true, used_fallback, same_rate_retried, self.now_ms);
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

    /// Records a non-RF hardware TX drain stall without feeding rate control
    /// (`P-1`), leaving `tx_slot.in_flight = true` so subsequent TX cannot
    /// overwrite a live DMA buffer.
    #[inline]
    fn record_sta_tx_drain_failed(&mut self) {
        self.tx_pending = None;
        self.last_sta_error = Some(StaError::Hardware(LmacError::TxDrainFailed));
        self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
    }

    #[inline]
    fn mark_tx_slot_completed(&mut self) {
        // JUSTIFICATION: LMAC confirmed TX finished or drained cleanly.
        // SAFETY: Hardware TX DMA is quiescent (`TX_ACTIVE == 0`).
        unsafe {
            self.tx_slot.as_tx_slot_mut().mark_completed();
        }
    }

    fn drive_sta_tx_from(
        &mut self,
        mpdu_len: usize,
        mut rate: WifiPhyRate,
        mut used_fallback: bool,
        mut same_rate_retried: bool,
        tx_crypto: TxCrypto,
    ) {
        loop {
            let dur = response_duration_us(rate, false);
            set_tx_duration(self.tx_slot.as_tx_slot_mut(), dur);
            // JUSTIFICATION: `DriverTxState::drive_sta_tx_from` runs only after
            // `initialized == true`, so `self.tx_slot` stays pinned until `shutdown()`.
            // SAFETY: `self.tx_slot` is never relocated while TX DMA is in flight.
            let desc_addr =
                match unsafe { self.tx_slot.as_tx_slot_mut().tx_prepare_in_place(mpdu_len) } {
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
                // JUSTIFICATION: `tx_prepare_in_place` marked the slot in-flight,
                // but `submit_tx_async_with_crypto` has not triggered TX DMA yet.
                // SAFETY: Hardware TX DMA is quiescent and cannot concurrently write `tx_slot`.
                let mpdu = &unsafe { self.tx_slot.as_tx_slot().buffer_slice() }[..mpdu_len];
                let access = (mpdu_wmm_ac(mpdu) == WmmAc::Be)
                    .then(|| self.tx_adapt.single_access(self.sta.be_edca()));
                self.lmac
                    .submit_sta_mpdu_with_access(desc_addr, mpdu_len, rate, dur, tx_crypto, access)
            };
            if let Err(err) = submit_res {
                self.mark_tx_slot_completed();
                self.finish_sta_tx_err(used_fallback, StaError::Hardware(err));
                return;
            }

            let fail_err = match self.lmac.poll_tx_once() {
                TxPollStatus::Completed => {
                    self.mark_tx_slot_completed();
                    self.tx_adapt.on_single(true);
                    self.sta.record_eth_tx_sample(rate, true);
                    self.finish_sta_tx_ok(used_fallback, same_rate_retried);
                    return;
                }
                TxPollStatus::Pending => {
                    self.tx_pending = Some(PendingStaTx {
                        mpdu_len,
                        rate,
                        started_ms: self.now_ms,
                        used_fallback,
                        same_rate_retried,
                        tx_crypto,
                    });
                    return;
                }
                TxPollStatus::Error(LmacError::TxDrainFailed) => {
                    let _ = used_fallback;
                    self.record_sta_tx_drain_failed();
                    return;
                }
                TxPollStatus::Timeout => LmacError::TxTimeout,
                TxPollStatus::Error(err) => err,
            };
            self.mark_tx_slot_completed();
            if fail_err != LmacError::TxTimeout {
                self.tx_adapt.on_single(false);
            }
            // Record an EWMA failure only once a rate actually failed to deliver
            // (after same-rate retry or on hardware timeout) so a single collided
            // attempt does not lock the controller down at `6.5 Mbps` on busy 2.4 GHz links.
            if same_rate_retried || fail_err == LmacError::TxTimeout {
                self.sta.record_eth_tx_sample(rate, false);
            }
            if !same_rate_retried && fail_err != LmacError::TxTimeout {
                set_tx_retry_bit(self.tx_slot.as_tx_slot_mut());
                same_rate_retried = true;
                continue;
            }
            let supported_mask = self.sta.selected_supported_rates_mask();
            if let Some(next_rate) = next_sta_data_fallback_rate_clamped(rate, supported_mask) {
                set_tx_retry_bit(self.tx_slot.as_tx_slot_mut());
                rate = next_rate;
                used_fallback = true;
                continue;
            }
            self.finish_sta_tx_err(used_fallback, StaError::Hardware(fail_err));
            return;
        }
    }

    pub(crate) fn advance_pending_tx(&mut self, hw_tx_timeout_irq: bool) {
        let Some(pending) = self.tx_pending else {
            return;
        };
        let fail_err = match self.lmac.poll_tx_once() {
            TxPollStatus::Completed => {
                self.mark_tx_slot_completed();
                self.tx_adapt.on_single(true);
                self.sta.record_eth_tx_sample(pending.rate, true);
                self.finish_sta_tx_ok(pending.used_fallback, pending.same_rate_retried);
                self.drain_wmm_tx_queue();
                return;
            }
            TxPollStatus::Error(LmacError::TxDrainFailed) => {
                let _ = pending.used_fallback;
                self.record_sta_tx_drain_failed();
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
        let skip_same_rate = fail_err == LmacError::TxTimeout;
        if !skip_same_rate {
            self.tx_adapt.on_single(false);
        }
        if pending.same_rate_retried || skip_same_rate {
            self.sta.record_eth_tx_sample(pending.rate, false);
        }
        self.retry_or_fail_pending_tx(pending, fail_err, skip_same_rate);
    }

    fn poll_tx_timeout(&mut self, pending: PendingStaTx) {
        let err = self.lmac.abort_tx_timeout();
        if err == LmacError::TxDrainFailed {
            let _ = pending.used_fallback;
            self.record_sta_tx_drain_failed();
            return;
        }
        self.mark_tx_slot_completed();
        self.sta.record_eth_tx_sample(pending.rate, false);
        self.retry_or_fail_pending_tx(pending, err, true);
    }

    fn retry_or_fail_pending_tx(
        &mut self,
        pending: PendingStaTx,
        fail_err: LmacError,
        skip_same_rate: bool,
    ) {
        if !pending.same_rate_retried && !skip_same_rate {
            set_tx_retry_bit(self.tx_slot.as_tx_slot_mut());
            self.drive_sta_tx_from(
                pending.mpdu_len,
                pending.rate,
                pending.used_fallback,
                true,
                pending.tx_crypto,
            );
            return;
        }
        let supported_mask = self.sta.selected_supported_rates_mask();
        if let Some(next_rate) = next_sta_data_fallback_rate_clamped(pending.rate, supported_mask) {
            set_tx_retry_bit(self.tx_slot.as_tx_slot_mut());
            self.drive_sta_tx_from(pending.mpdu_len, next_rate, true, true, pending.tx_crypto);
        } else {
            self.finish_sta_tx_err(pending.used_fallback, StaError::Hardware(fail_err));
            self.drain_wmm_tx_queue();
        }
    }

    pub(crate) fn cancel_pending_tx(&mut self) {
        if self.ampdu_in_flight.take().is_some() {
            let drain_failed = self.lmac.abort_tx_slot_timeout(crate::regs::HwTxSlot::AcVo)
                == LmacError::TxDrainFailed;
            if !drain_failed {
                if let Some(ampdu_slot) = self.ampdu_slot.as_mut() {
                    if ampdu_slot.is_in_flight() {
                        // JUSTIFICATION: Abort confirmed `HwTxSlot::AcVo` drained cleanly.
                        // SAFETY: Hardware TX DMA is quiescent and no longer owns `ampdu_slot`.
                        unsafe {
                            ampdu_slot.mark_completed();
                        }
                    }
                }
                if let Some(ampdu_chain) = self.ampdu_chain.as_mut() {
                    if ampdu_chain.is_in_flight() {
                        // JUSTIFICATION: Abort confirmed `HwTxSlot::AcVo` drained cleanly.
                        // SAFETY: Hardware TX DMA is quiescent and no longer owns `ampdu_chain`.
                        unsafe {
                            ampdu_chain.mark_completed();
                        }
                    }
                }
            }
        }
        self.reset_ampdu_runtime_state(true);
        self.tx_adapt.cancel_burst();
        if let Some(pending) = self.tx_pending.take() {
            match self.lmac.poll_tx_once() {
                TxPollStatus::Completed => {
                    self.mark_tx_slot_completed();
                    self.finish_sta_tx_ok(pending.used_fallback, pending.same_rate_retried);
                    return;
                }
                TxPollStatus::Error(LmacError::TxDrainFailed) => {
                    let _ = pending.used_fallback;
                    self.record_sta_tx_drain_failed();
                    return;
                }
                TxPollStatus::Pending => {
                    let err = self.lmac.abort_tx_timeout();
                    if err == LmacError::TxDrainFailed {
                        let _ = pending.used_fallback;
                        self.record_sta_tx_drain_failed();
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
        reclaim_tx_slot_if_drained(&mut self.lmac, self.tx_slot.as_tx_slot_mut());
    }

    fn transmit_sta_eth_slice(&mut self, eth_frame: &[u8], tid: u8) {
        let (bssid, pn, seq) = {
            let mut sink = DriverTxSink {
                lmac: &mut self.lmac,
                tx_slot: self.tx_slot.as_tx_slot_mut(),
                tx_pending: None,
                ampdu: Some(DriverAmpduSink {
                    in_flight: &mut self.ampdu_in_flight,
                    ampdu_slot: self.ampdu_slot.as_deref_mut(),
                    ampdu_chain: self.ampdu_chain.as_deref_mut(),
                    retry_next: &mut self.ampdu_retry_next,
                    burst_retries: &mut self.ampdu_burst_retries,
                    retry_from_failure: &mut self.ampdu_retry_from_failure,
                    retry_started_ms: &mut self.ampdu_retry_started_ms,
                }),
            };
            match self
                .sta
                .begin_staged_eth_tx_tid(tid, self.now_ms, &mut sink)
            {
                Ok(meta) => meta,
                Err(e) => {
                    self.last_sta_error = Some(e);
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                    return;
                }
            }
        };

        let mpdu_len = {
            let Some(slot_buf) = self.tx_slot.as_tx_slot_mut().buffer_mut_slice() else {
                self.last_sta_error = Some(StaError::Hardware(LmacError::TxDrainFailed));
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                return;
            };
            match self
                .sta
                .encode_eth_mpdu_slice_tid(eth_frame, tid, bssid, pn, seq, slot_buf)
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
        let initial_rate = self.sta.current_data_rate();
        self.drive_sta_tx_from(mpdu_len, initial_rate, false, false, tx_crypto);
    }

    fn transmit_staged_sta_eth(&mut self, len: usize) {
        let tid = self
            .sta
            .tx_buf_slice()
            .get(..len)
            .map_or(0, classify_eth_wmm_tid);
        let (bssid, pn, seq) = {
            let mut sink = DriverTxSink {
                lmac: &mut self.lmac,
                tx_slot: self.tx_slot.as_tx_slot_mut(),
                tx_pending: None,
                ampdu: Some(DriverAmpduSink {
                    in_flight: &mut self.ampdu_in_flight,
                    ampdu_slot: self.ampdu_slot.as_deref_mut(),
                    ampdu_chain: self.ampdu_chain.as_deref_mut(),
                    retry_next: &mut self.ampdu_retry_next,
                    burst_retries: &mut self.ampdu_burst_retries,
                    retry_from_failure: &mut self.ampdu_retry_from_failure,
                    retry_started_ms: &mut self.ampdu_retry_started_ms,
                }),
            };
            match self
                .sta
                .begin_staged_eth_tx_tid(tid, self.now_ms, &mut sink)
            {
                Ok(meta) => meta,
                Err(e) => {
                    self.last_sta_error = Some(e);
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                    return;
                }
            }
        };

        let mpdu_len = {
            let Some(slot_buf) = self.tx_slot.as_tx_slot_mut().buffer_mut_slice() else {
                self.last_sta_error = Some(StaError::Hardware(LmacError::TxDrainFailed));
                self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                return;
            };
            match self
                .sta
                .encode_staged_eth_mpdu_tid(len, tid, bssid, pn, seq, slot_buf)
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
        let initial_rate = self.sta.current_data_rate();
        self.drive_sta_tx_from(mpdu_len, initial_rate, false, false, tx_crypto);
    }

    pub(crate) fn transmit_smol_tx_buf(&mut self, len: usize) {
        let vif = if self.ap_active {
            crate::lmac_mmio::VifId::Ap
        } else {
            crate::lmac_mmio::VifId::Sta
        };
        self.transmit_smol_tx_buf_for_vif(vif, len);
    }

    pub(crate) fn transmit_smol_tx_buf_for_vif(
        &mut self,
        vif: crate::lmac_mmio::VifId,
        len: usize,
    ) {
        if !self.initialized || len == 0 || len > TX_ETH_STAGING_MAX {
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            return;
        }
        if self.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut self.lmac, self.tx_slot.as_tx_slot_mut());
        }
        if !self.tx_pending_idle() || self.tx_slot.as_tx_slot().is_in_flight() {
            self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
            return;
        }
        match vif {
            crate::lmac_mmio::VifId::Ap => {
                if self.transmit_staged_ap_eth(len) {
                    self.pending_eth_tx_failures = self.pending_eth_tx_failures.saturating_add(1);
                } else {
                    self.eth_tx_ok = self.eth_tx_ok.saturating_add(1);
                }
            }
            crate::lmac_mmio::VifId::Sta => {
                self.transmit_staged_sta_eth(len);
            }
        }
    }
}

/// Interior-mutable wrapper around [`DriverTxState`] that supports in-place
/// `MaybeUninit` initialization without stack copies and allows [`StaNetDevice`]
/// and [`ApNetDevice`] to share TX/LMAC state when split from [`WifiController`].
#[repr(C, align(4))]
pub(crate) struct TxCell<
    C: crate::hal::ChipLmacHal,
    B: WifiMmioBus,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    /// Runtime borrow state checked in both debug and release builds:
    /// `0` = unborrowed, `> 0` = active shared borrows, `-1` = active mutable borrow.
    borrow_state: core::cell::Cell<isize>,
    inner: core::cell::UnsafeCell<DriverTxState<C, B, D>>,
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> TxCell<C, B, DynamicWifiDma> {
    pub(crate) fn init_in_place_with_external_tx<'s>(
        slot: &'s mut MaybeUninit<Self>,
        bus: B,
        ext_tx: Option<&'static mut WifiTxSlot<1600>>,
    ) -> &'s mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializes `TxCell` in-place inside caller's `MaybeUninit`
        // slot to avoid stack-allocating `DriverTxState`.
        // SAFETY: `ptr` is non-null, properly aligned, and both fields are initialized
        // before `slot.assume_init_mut()`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).borrow_state).write(core::cell::Cell::new(0));
            let inner_slot = &mut *core::ptr::addr_of_mut!((*ptr).inner)
                .cast::<MaybeUninit<DriverTxState<C, B, DynamicWifiDma>>>();
            let _ = DriverTxState::init_in_place_with_external_tx(inner_slot, bus, ext_tx);
            slot.assume_init_mut()
        }
    }

    pub(crate) const fn new(bus: B) -> Self {
        Self {
            borrow_state: core::cell::Cell::new(0),
            inner: core::cell::UnsafeCell::new(DriverTxState::new(bus)),
        }
    }
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> TxCell<C, B, ExternalWifiDma<'a>> {
    pub(crate) fn init_in_place_with_tx_slot<'s>(
        slot: &'s mut MaybeUninit<Self>,
        bus: B,
        tx_slot: &'a mut WifiTxSlot<1600>,
    ) -> &'s mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializes `TxCell` in-place inside caller's `MaybeUninit`
        // slot with an external internal-SRAM `WifiTxSlot`.
        // SAFETY: `ptr` is non-null, properly aligned, and both fields are initialized
        // before `slot.assume_init_mut()`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).borrow_state).write(core::cell::Cell::new(0));
            let inner_slot = &mut *core::ptr::addr_of_mut!((*ptr).inner)
                .cast::<MaybeUninit<DriverTxState<C, B, ExternalWifiDma<'a>>>>();
            let _ = DriverTxState::init_in_place_with_tx_slot(inner_slot, bus, tx_slot);
            slot.assume_init_mut()
        }
    }

    pub(crate) fn new_with_tx_slot(bus: B, tx_slot: &'a mut WifiTxSlot<1600>) -> Self {
        Self {
            borrow_state: core::cell::Cell::new(0),
            inner: core::cell::UnsafeCell::new(DriverTxState::new_with_tx_slot(bus, tx_slot)),
        }
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> TxCell<C, B, D> {
    #[inline]
    pub(crate) fn get_ref(&self) -> &DriverTxState<C, B, D> {
        assert!(
            self.borrow_state.get() >= 0,
            "TxCell::get_ref while mutably borrowed"
        );
        // JUSTIFICATION: Only called when `&WifiController` is held, which
        // statically excludes any active `StaNetDevice` / `ApNetDevice` borrow,
        // and runtime-checked against `borrow_state >= 0`.
        // SAFETY: No mutable borrow of `self.inner` is active.
        unsafe { &*self.inner.get() }
    }

    #[inline]
    pub(crate) fn get_mut(&mut self) -> &mut DriverTxState<C, B, D> {
        assert!(
            self.borrow_state.get() == 0,
            "TxCell::get_mut while borrowed"
        );
        self.inner.get_mut()
    }

    #[inline]
    #[cfg(any(test, feature = "embassy-net"))]
    pub(crate) fn try_with_ref<R>(
        &self,
        f: impl FnOnce(&DriverTxState<C, B, D>) -> R,
    ) -> Option<R> {
        struct ReleaseShared<'a>(&'a core::cell::Cell<isize>);
        impl Drop for ReleaseShared<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() - 1);
            }
        }
        let state = self.borrow_state.get();
        if state < 0 || state == isize::MAX {
            return None;
        }
        self.borrow_state.set(state + 1);
        let _guard = ReleaseShared(&self.borrow_state);
        // JUSTIFICATION: `borrow_state > 0` excludes mutable borrows for the
        // duration of `f` in both debug and release builds.
        // SAFETY: No mutable borrow of `self.inner` can coexist while `borrow_state > 0`.
        Some(f(unsafe { &*self.inner.get() }))
    }

    #[inline]
    pub(crate) fn try_with_mut<R>(
        &self,
        f: impl FnOnce(&mut DriverTxState<C, B, D>) -> R,
    ) -> Option<R> {
        struct ReleaseMut<'a>(&'a core::cell::Cell<isize>);
        impl Drop for ReleaseMut<'_> {
            fn drop(&mut self) {
                self.0.set(0);
            }
        }
        if self.borrow_state.get() != 0 {
            return None;
        }
        self.borrow_state.set(-1);
        let _guard = ReleaseMut(&self.borrow_state);
        // JUSTIFICATION: `borrow_state == -1` enforces exclusive mutable access
        // for the duration of `f` in both debug and release builds.
        // SAFETY: No other shared or mutable borrow of `self.inner` is active.
        Some(f(unsafe { &mut *self.inner.get() }))
    }

    /// Runs caller closure `f` against an unborrowed local staging buffer before
    /// acquiring `&mut DriverTxState`, preventing re-entrant aliasing UB when `f`
    /// accesses a sibling split device.
    pub(crate) fn consume_tx_token<R, F: FnOnce(&mut [u8]) -> R>(&self, len: usize, f: F) -> R {
        if len == 0 || len > TX_ETH_STAGING_MAX {
            let _ = self.try_with_mut(|tx| {
                tx.pending_eth_tx_failures = tx.pending_eth_tx_failures.saturating_add(1);
            });
            return drop_tx_token_with_scratch(len, f);
        }
        const SMALL_TX_STAGING_LEN: usize = 128;
        if len <= SMALL_TX_STAGING_LEN {
            let mut staging = [0u8; SMALL_TX_STAGING_LEN];
            let result = f(&mut staging[..len]);
            let _ = self.try_with_mut(|tx| {
                let vif = if tx.ap_active {
                    crate::lmac_mmio::VifId::Ap
                } else {
                    crate::lmac_mmio::VifId::Sta
                };
                tx.submit_staged_eth_for_vif(vif, &staging[..len]);
            });
            return result;
        }
        let mut staging = [0u8; TX_ETH_STAGING_MAX];
        let result = f(&mut staging[..len]);
        let _ = self.try_with_mut(|tx| {
            let vif = if tx.ap_active {
                crate::lmac_mmio::VifId::Ap
            } else {
                crate::lmac_mmio::VifId::Sta
            };
            tx.submit_staged_eth_for_vif(vif, &staging[..len]);
        });
        result
    }

    fn try_with_mut_or<T, U, G>(&self, arg: T, g: G) -> Result<U, T>
    where
        G: FnOnce(&mut DriverTxState<C, B, D>, T) -> Result<U, T>,
    {
        if self.borrow_state.get() != 0 {
            return Err(arg);
        }
        struct ReleaseMut<'a>(&'a core::cell::Cell<isize>);
        impl Drop for ReleaseMut<'_> {
            fn drop(&mut self) {
                self.0.set(0);
            }
        }
        self.borrow_state.set(-1);
        let _guard = ReleaseMut(&self.borrow_state);
        // JUSTIFICATION: `borrow_state == -1` enforces exclusive mutable access
        // for the duration of `g` in both debug and release builds.
        // SAFETY: No other shared or mutable borrow of `self.inner` is active.
        g(unsafe { &mut *self.inner.get() }, arg)
    }

    /// Writes caller closure `f` directly into an active `TxBaSession` slot
    /// at [`crate::frames_80211::HW_CCMP_ETH_PRE_OFFSET`] (`28`) for inline
    /// hardware-CCMP TID-0 A-MPDU TX, or directly into a free `WmmTxQueue` slot
    /// when BA is inactive or full. Falls back to an unborrowed local staging
    /// buffer if `try_with_mut_or` is contended or `WmmTxQueue` is full.
    pub(crate) fn consume_tx_token_for_vif<R, F: FnOnce(&mut [u8]) -> R>(
        &self,
        vif: crate::lmac_mmio::VifId,
        len: usize,
        f: F,
    ) -> R {
        if len == 0 || len > TX_ETH_STAGING_MAX {
            let _ = self.try_with_mut(|tx| {
                tx.pending_eth_tx_failures = tx.pending_eth_tx_failures.saturating_add(1);
            });
            return drop_tx_token_with_scratch(len, f);
        }
        const SMALL_TX_STAGING_LEN: usize = 128;
        if len <= SMALL_TX_STAGING_LEN {
            let mut staging = [0u8; SMALL_TX_STAGING_LEN];
            let result = f(&mut staging[..len]);
            let _ = self.try_with_mut(|tx| {
                tx.submit_staged_eth_for_vif(vif, &staging[..len]);
            });
            return result;
        }
        let fallback_cb = match self.try_with_mut_or(f, |tx, writer| {
            let has_ampdu_buf = tx.ampdu_chain.is_some() || tx.ampdu_slot.is_some();
            if has_ampdu_buf {
                tx.reclaim_ampdu_if_drained();
            }
            if tx.tx_pending_idle() {
                reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
            }
            if !tx.initialized {
                return Err(writer);
            }
            let unqueued_writer = match tx.try_stage_ampdu_writer(vif, len, writer) {
                Ok(res) => return Ok(res),
                Err(returned_writer) => returned_writer,
            };
            let Some(idx) = tx.wmm_tx_queue.next_free_slot() else {
                return Err(unqueued_writer);
            };
            let (res, tid) = tx
                .wmm_tx_queue
                .push_with_vif(idx, vif, len, unqueued_writer);
            let ampdu_target = tx.ampdu_target_subframes();
            tx.on_wmm_slot_pushed(vif, tid, ampdu_target);
            Ok(res)
        }) {
            Ok(res) => return res,
            Err(returned_cb) => returned_cb,
        };
        let mut staging = [0u8; TX_ETH_STAGING_MAX];
        let result = fallback_cb(&mut staging[..len]);
        let _ = self.try_with_mut(|tx| {
            tx.submit_staged_eth_for_vif(vif, &staging[..len]);
        });
        result
    }
}

pub(crate) struct RxDiagCounters {
    pub(crate) rx_dropped_overflow: u32,
    pub(crate) last_connected_rx_info: Option<(u8, u8, u16)>,
    pub(crate) rx_popped_total: u32,
    pub(crate) rx_malformed_total: u32,
    pub(crate) last_non_beacon_rx: Option<(u8, u8, u8, u16)>,
    pub(crate) rx_protected_total: u32,
    pub(crate) last_protected_rx_info: Option<(u8, u8)>,
    pub(crate) rx_eth_delivered: u32,
    pub(crate) rx_bssid_data_total: u32,
    pub(crate) rx_bssid_err_total: u32,
    pub(crate) last_bssid_data_rx: Option<(u8, u8, u16)>,
    pub(crate) rx_bssid_invalid_frame: u32,
    pub(crate) rx_bssid_not_for_us: u32,
    pub(crate) last_invalid_lens: Option<(u16, u16)>,
    /// Time of the first poll that found the ISR-owned RX DMA halted.
    pub(crate) rx_halt_since_ms: Option<u64>,
    /// Time of the first poll that found the Ethernet RX queue full.
    pub(crate) rx_eth_full_since_ms: Option<u64>,
}

impl RxDiagCounters {
    pub(crate) const fn new() -> Self {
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
            rx_halt_since_ms: None,
            rx_eth_full_since_ms: None,
        }
    }
}

/// Diagnostic snapshot of RX ring & LMAC DMA state returned by
/// [`Esp32StaWifiDriver::take_rx_diag_snapshot`].
pub type RxDiagSnapshot = (u32, u32, u32, u32, u8, Option<(u8, u8, u8, u16)>, u32, u32);

/// High-level ESP32 802.11 STA Wi-Fi driver and smoltcp PHY device.
///
/// Compatibility wrapper around [`crate::controller::WifiController`] preserving
/// the single-`Device` [`smoltcp::phy::Device`] API. For concurrent `AP+STA`
/// networking, use [`crate::controller::WifiController::split_devices`].
#[repr(C, align(4))]
pub struct Esp32StaWifiDriver<
    C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip,
    B: WifiMmioBus = crate::lmac_mmio::HardwareWifiMmioBus<C>,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    pub(crate) controller: crate::controller::WifiController<C, B, D>,
}

impl<B: WifiMmioBus> Esp32StaWifiDriver<crate::hal::Esp32Chip, B, DynamicWifiDma> {
    /// Creates an uninitialized Wi-Fi driver for [`Esp32Chip`](crate::hal::Esp32Chip)
    /// bound to the specified MMIO bus.
    pub const fn new(bus: B) -> Self {
        Self::new_for_chip(bus)
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus>
    Esp32StaWifiDriver<C, B, crate::dma_ring::ExternalWifiDma<'static>>
{
    /// Initializes an [`Esp32StaWifiDriver`] backed solely by external `'static`
    /// internal-SRAM [`WifiDmaBuffers`] without allocating dead inline DMA storage
    /// inside PSRAM.
    pub fn init_in_place_with_static_dma<'a>(
        slot: &'a mut MaybeUninit<Self>,
        bus: B,
        dma: &'static mut crate::dma_ring::WifiDmaBuffers,
    ) -> &'a mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializes `Esp32StaWifiDriver` directly inside `slot` without stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>` and `controller` is initialized before `assume_init_mut`.
        unsafe {
            let ctrl_slot = &mut *core::ptr::addr_of_mut!((*ptr).controller).cast::<MaybeUninit<
                crate::controller::WifiController<C, B, crate::dma_ring::ExternalWifiDma<'static>>,
            >>();
            let _ = crate::controller::WifiController::init_in_place_with_dma(ctrl_slot, bus, dma);
            slot.assume_init_mut()
        }
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> Esp32StaWifiDriver<C, B, DynamicWifiDma> {
    /// Initializes an [`Esp32StaWifiDriver`] directly inside `slot` while binding
    /// hardware RX and TX DMA to `'static` internal-SRAM buffers.
    pub fn init_in_place_with_external_dma<'a>(
        slot: &'a mut MaybeUninit<Self>,
        bus: B,
        rx_ring: &'static mut crate::dma_ring::WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
        tx_slot: &'static mut WifiTxSlot<1600>,
    ) -> &'a mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializes `Esp32StaWifiDriver` directly inside `slot` without stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>` and `controller` is initialized before `assume_init_mut`.
        unsafe {
            let ctrl_slot = &mut *core::ptr::addr_of_mut!((*ptr).controller)
                .cast::<MaybeUninit<crate::controller::WifiController<C, B, DynamicWifiDma>>>();
            let _ = crate::controller::WifiController::init_in_place_with_external_dma(
                ctrl_slot, bus, rx_ring, tx_slot,
            );
            slot.assume_init_mut()
        }
    }
    /// Initializes an [`Esp32StaWifiDriver`] directly inside `slot`, avoiding a
    /// large stack allocation when instantiating in static or heap storage.
    pub fn init_in_place(slot: &mut MaybeUninit<Self>, bus: B) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializing `Esp32StaWifiDriver` directly inside a
        // caller-provided `MaybeUninit` slot avoids allocating the full struct
        // on the stack before moving into pinned heap or static storage.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and `controller` is initialized before `assume_init_mut`.
        unsafe {
            let ctrl_slot = &mut *core::ptr::addr_of_mut!((*ptr).controller)
                .cast::<MaybeUninit<crate::controller::WifiController<C, B, DynamicWifiDma>>>();
            let _ = crate::controller::WifiController::init_in_place(ctrl_slot, bus);
            slot.assume_init_mut()
        }
    }

    /// Creates an uninitialized Wi-Fi driver for chip backend `C` bound to `bus`.
    pub const fn new_for_chip(bus: B) -> Self {
        Self {
            controller: crate::controller::WifiController::new_for_chip(bus),
        }
    }
}

impl<'a, B: WifiMmioBus> Esp32StaWifiDriver<crate::hal::Esp32Chip, B, ExternalWifiDma<'a>> {
    /// Creates an uninitialized Wi-Fi driver for [`Esp32Chip`](crate::hal::Esp32Chip)
    /// backed by external internal-SRAM [`WifiDmaBuffers`].
    pub fn new_with_dma(bus: B, dma: &'a mut WifiDmaBuffers) -> Self {
        Self::new_for_chip_with_dma(bus, dma)
    }
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> Esp32StaWifiDriver<C, B, ExternalWifiDma<'a>> {
    /// Initializes an [`Esp32StaWifiDriver`] directly inside `slot` (such as
    /// external PSRAM) using separately allocated internal-SRAM [`WifiDmaBuffers`].
    pub fn init_in_place_with_dma<'s>(
        slot: &'s mut MaybeUninit<Self>,
        bus: B,
        dma: &'a mut WifiDmaBuffers,
    ) -> &'s mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializing `Esp32StaWifiDriver` directly inside a
        // caller-provided `MaybeUninit` slot avoids stack temporaries while
        // placing LMAC DMA rings in caller-owned internal SRAM.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and `controller` is initialized before `assume_init_mut`.
        unsafe {
            let ctrl_slot = &mut *core::ptr::addr_of_mut!((*ptr).controller)
                .cast::<MaybeUninit<crate::controller::WifiController<C, B, ExternalWifiDma<'a>>>>(
                );
            let _ = crate::controller::WifiController::init_in_place_with_dma(ctrl_slot, bus, dma);
            slot.assume_init_mut()
        }
    }

    /// Creates an uninitialized Wi-Fi driver for chip backend `C` bound to
    /// `bus` and external internal-SRAM [`WifiDmaBuffers`].
    pub fn new_for_chip_with_dma(bus: B, dma: &'a mut WifiDmaBuffers) -> Self {
        Self {
            controller: crate::controller::WifiController::new_for_chip_with_dma(bus, dma),
        }
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage + 'static>
    Esp32StaWifiDriver<C, B, D>
{
    /// Initializes hardware MAC, DMA rings, and baseband PHY on a pinned driver.
    #[inline(never)]
    pub fn init_pinned(
        self: Pin<&mut Self>,
        custom_mac: Option<[u8; 6]>,
    ) -> Result<[u8; 6], DriverError> {
        // JUSTIFICATION: `controller` is structurally pinned inside `Esp32StaWifiDriver`.
        // SAFETY: `self: Pin<&mut Self>` guarantees `self.controller` never moves.
        let ctrl = unsafe { self.map_unchecked_mut(|s| &mut s.controller) };
        ctrl.init_pinned(custom_mac)
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> Esp32StaWifiDriver<C, B, D> {
    /// Drains raw MPDUs queued by [`crate::irq::wifi_mac_hard_isr`] through the
    /// underlying [`crate::controller::WifiController`] without touching
    /// `rx_ring`.
    pub fn poll_with_isr_rx<const N: usize>(
        &mut self,
        now_ms: u64,
        isr_rx: &crate::irq::IsrRawRxQueue<N>,
        spill: Option<&dyn ExternalRxSpillQueue>,
    ) -> Result<(), DriverError> {
        self.controller.poll_with_isr_rx(now_ms, isr_rx, spill)
    }

    /// Marks whether [`crate::irq::wifi_mac_hard_isr`] exclusively owns the
    /// driver's `rx_ring`.
    pub fn set_isr_rx_owned(&mut self, owned: bool) {
        self.controller.set_isr_rx_owned(owned);
    }

    /// Returns `true` when [`crate::irq::wifi_mac_hard_isr`] exclusively owns
    /// the driver's `rx_ring`.
    #[must_use]
    pub fn is_isr_rx_owned(&self) -> bool {
        self.controller.is_isr_rx_owned()
    }

    /// Returns the raw pointer to the driver's [`WifiRxRing`](crate::dma_ring::WifiRxRing)
    /// for [`WifiIsrContext`](crate::irq::WifiIsrContext) registration without
    /// creating an aliasing `&mut` reference.
    #[must_use]
    pub fn rx_ring_raw_ptr(&mut self) -> *mut crate::dma_ring::WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self.controller.rx_ring_raw_ptr()
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> core::ops::Deref
    for Esp32StaWifiDriver<C, B, D>
{
    type Target = crate::controller::WifiController<C, B, D>;

    fn deref(&self) -> &Self::Target {
        &self.controller
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> core::ops::DerefMut
    for Esp32StaWifiDriver<C, B, D>
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.controller
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> smoltcp::phy::Device
    for Esp32StaWifiDriver<C, B, D>
{
    type RxToken<'a>
        = StaRxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = StaTxToken<'a, C, B, D>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.controller.legacy_receive()
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        self.controller.legacy_transmit()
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
    use crate::ap_fsm::ApConfig;
    use crate::dma_ring::DmaBuffer;
    use crate::dma_ring::WifiRxDmaDesc;
    use crate::dma_ring::RX_CTRL_LEN;
    use crate::dma_ring::{RxPop, WifiRxRing};
    use crate::lmac_mmio::MockWifiMmioBus;
    use crate::sta_fsm::{StaConnectConfig, StaState};
    use esp32_cam_wpa2::ie::gen_wpa_ie;
    use esp32_cam_wpa2::ie::WPA_CIPHER_CCMP;
    use esp32_cam_wpa2::ie::WPA_KEY_MGMT_PSK;
    use esp32_cam_wpa2::ie::WPA_PROTO_RSN;
    use smoltcp::phy::Device;
    use smoltcp::phy::TxToken;
    use smoltcp::time::Instant;

    fn alloc_test_driver<B: WifiMmioBus>(
        bus: B,
    ) -> Pin<std::boxed::Box<Esp32StaWifiDriver<crate::hal::Esp32Chip, B>>> {
        let mut boxed =
            std::boxed::Box::<Esp32StaWifiDriver<crate::hal::Esp32Chip, B>>::new_uninit();
        let _ = Esp32StaWifiDriver::init_in_place(&mut boxed, bus);
        // JUSTIFICATION: Every field of `Esp32StaWifiDriver` was initialized
        // in-place by `Esp32StaWifiDriver::init_in_place`.
        // SAFETY: `boxed` is fully initialized and pinned on the heap.
        let init_box = unsafe { boxed.assume_init() };
        std::boxed::Box::into_pin(init_box)
    }

    /// Test-only shadow layout matching `#[repr(C, align(4))] WifiRxRing<DEFAULT_RX_SLOTS, 1600>`
    /// so driver tests can simulate hardware DMA writes into HW-owned slots.
    #[repr(C, align(4))]
    struct MockRxRingLayout {
        descs: core::cell::UnsafeCell<[WifiRxDmaDesc; DEFAULT_RX_SLOTS]>,
        buffers: core::cell::UnsafeCell<[DmaBuffer<1600>; DEFAULT_RX_SLOTS]>,
        head: usize,
        tail: usize,
        armed: bool,
        _pin: core::marker::PhantomPinned,
    }

    fn sim_hw_rx_slot(
        driver: &mut Esp32StaWifiDriver<crate::hal::Esp32Chip, MockWifiMmioBus>,
        idx: usize,
        rssi_byte: u8,
        rx_state: u8,
        sig_len: u16,
        desc_payload_len: usize,
        body: &[u8],
    ) {
        assert!(idx < DEFAULT_RX_SLOTS);
        assert!(
            core::mem::size_of::<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>()
                >= core::mem::size_of::<MockRxRingLayout>()
        );
        assert_eq!(
            core::mem::align_of::<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>(),
            core::mem::align_of::<MockRxRingLayout>()
        );
        let desc_len = (RX_CTRL_LEN + desc_payload_len) as u32;
        let ring_ptr =
            core::ptr::addr_of_mut!(*driver.controller.rx_ring_mut()).cast::<MockRxRingLayout>();
        // JUSTIFICATION: Driver-level test simulating hardware DMA completion
        // into an armed `WifiRxRing<DEFAULT_RX_SLOTS, 1600>` slot via its `#[repr(C, align(4))]`
        // `UnsafeCell` storage.
        // SAFETY: `MockRxRingLayout` has the same leading `#[repr(C, align(4))]`
        // fields and alignment as `WifiRxRing<DEFAULT_RX_SLOTS, 1600>` and is not
        // larger, only `descs` and `buffers` are used, `idx < DEFAULT_RX_SLOTS`, and
        // `driver` is exclusively borrowed in a single-threaded host test.
        unsafe {
            let b = &mut (*(*ring_ptr).buffers.get())[idx].0;
            let mut words = [0u32; 7];
            words[0] = u32::from(rssi_byte.wrapping_add(crate::dma_ring::RX_CTRL_RSSI_OFFSET));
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
        if let Some(d0) = driver.controller.rx_ring_mut().desc(0) {
            assert!(d0.is_owner_hw());
        }
        if let Some(d1) = driver.controller.rx_ring_mut().desc(1) {
            assert!(d1.is_owner_hw());
        }

        // Verify rx_ring is now empty and head advanced past both slots.
        assert_eq!(driver.controller.rx_ring_mut().pop_received(), RxPop::Empty);
        assert_eq!(driver.controller.rx_ring_mut().head_index(), 2);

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
        let _ = driver_pin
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
        let _ = driver_pin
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
        let ring_ptr =
            core::ptr::addr_of_mut!(*driver.controller.rx_ring_mut()).cast::<MockRxRingLayout>();
        // JUSTIFICATION: Host test simulates hardware writing a multi-descriptor
        // SOF-only slot without EOF into `WifiRxRing`.
        // SAFETY: `MockRxRingLayout` matches `WifiRxRing<DEFAULT_RX_SLOTS, 1600>` layout.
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
        assert!(driver
            .controller
            .rx_ring_mut()
            .desc(0)
            .expect("d0")
            .is_owner_hw());
        assert!(driver
            .controller
            .rx_ring_mut()
            .desc(1)
            .expect("d1")
            .is_owner_hw());
        assert_eq!(driver.controller.rx_ring_mut().head_index(), 2);
        assert_eq!(driver.controller.rx_ring_mut().pop_received(), RxPop::Empty);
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
        let _ = driver_pin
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

        let tx = driver.controller.tx_mut();
        let mut sink = DriverTxSink {
            lmac: &mut tx.lmac,
            tx_slot: &mut tx.tx_slot,
            tx_pending: None,
            ampdu: None,
        };
        let frame1 = [0xAAu8; 24];
        let err1 = sink.send_mpdu(&frame1, WifiPhyRate::Rate1mL, false, 100);
        assert_eq!(err1, Err(StaError::Hardware(LmacError::TxDrainFailed)));
        // M-074: Slot MUST remain in_flight so DMA buffer cannot be overwritten.
        assert!(driver.tx_slot().is_in_flight());
        // JUSTIFICATION: Verifying in-flight buffer contents in host mock test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        assert_eq!(&unsafe { driver.tx_slot().buffer_slice() }[..24], &frame1);

        // Second TX attempt MUST fail with TxDrainFailed (from TxBusy) and MUST
        // NOT overwrite the in-flight buffer contents.
        let tx = driver.controller.tx_mut();
        let mut sink2 = DriverTxSink {
            lmac: &mut tx.lmac,
            tx_slot: &mut tx.tx_slot,
            tx_pending: None,
            ampdu: None,
        };
        let frame2 = [0x55u8; 24];
        let err2 = sink2.send_mpdu(&frame2, WifiPhyRate::Rate1mL, false, 101);
        assert_eq!(err2, Err(StaError::Hardware(LmacError::TxDrainFailed)));
        assert!(driver.tx_slot().is_in_flight());
        // JUSTIFICATION: Verifying in-flight buffer contents in host mock test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        assert_eq!(&unsafe { driver.tx_slot().buffer_slice() }[..24], &frame1);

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
        let tx = driver.controller.tx_mut();
        let mut sink3 = DriverTxSink {
            lmac: &mut tx.lmac,
            tx_slot: &mut tx.tx_slot,
            tx_pending: None,
            ampdu: None,
        };
        assert_eq!(
            sink3.send_mpdu(&frame2, WifiPhyRate::Rate1mL, false, 103),
            Ok(())
        );
        assert!(!driver.tx_slot().is_in_flight());
        assert_eq!(
            &driver
                .tx_slot()
                .try_buffer_slice()
                .expect("tx slot reclaimed")[..24],
            &frame2
        );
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
        let _ = driver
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
            let tx = drv.controller.tx_mut();
            let mut sink = DriverTxSink {
                lmac: &mut tx.lmac,
                tx_slot: &mut tx.tx_slot,
                tx_pending: None,
                ampdu: None,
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
            let tx = drv.controller.tx_mut();
            let mut sink2 = DriverTxSink {
                lmac: &mut tx.lmac,
                tx_slot: &mut tx.tx_slot,
                tx_pending: None,
                ampdu: None,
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
            let tx = drv.controller.tx_mut();
            let mut sink3 = DriverTxSink {
                lmac: &mut tx.lmac,
                tx_slot: &mut tx.tx_slot,
                tx_pending: None,
                ampdu: None,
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
        assert!(!driver.controller.rx_ring().is_armed());
    }

    #[test]
    fn test_oversized_tx_token_rejected_without_truncation() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        let mut driver_pin = alloc_test_driver(bus);
        let _ = driver_pin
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
        assert_eq!(
            m.reg(crate::regs::AUTOACK_RATE_INIT_REGS[7]),
            0x090B_0B0B,
            "default BGN init must keep proprietary ESP-LR disabled"
        );
        assert_eq!(m.reg(crate::regs::AUTOACK_RATE_INIT_REGS[6]), 0x0909_0909);
        assert_eq!(
            m.reg(crate::regs::MAC_LOW_RATE_DISABLE_REG_6860) & 0x0000_0C00,
            0
        );
        assert_eq!(
            m.reg(crate::regs::MAC_LOW_RATE_DISABLE_REG_687C) & 0x0000_0800,
            0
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
            let _ = driver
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
        assert_eq!(
            driver.enter_ap_mode(cfg.clone()),
            Err(DriverError::NotInitialized)
        );

        let _ = driver_pin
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
        let beacon_len = crate::frames_80211::build_beacon_with_tim(
            &ap_mac,
            b"KlipperCam-Setup-D4EC",
            6,
            100,
            10_000,
            0,
            0,
            2,
            false,
            0,
            &mut expected_beacon,
        )
        .expect("expected beacon");
        let buf = driver
            .tx_slot()
            .try_buffer_slice()
            .expect("tx slot reclaimed");
        assert_eq!(&buf[..beacon_len], &expected_beacon[..beacon_len]);
        let beacon = crate::frames_80211::parse_beacon_or_probe_resp(&buf[..beacon_len], -35)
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
        let ring_ptr =
            core::ptr::addr_of_mut!(*driver.controller.rx_ring_mut()).cast::<MockRxRingLayout>();
        // JUSTIFICATION: Host test injects a multi-descriptor SOF-only slot.
        // SAFETY: `MockRxRingLayout` matches `WifiRxRing<DEFAULT_RX_SLOTS, 1600>` layout.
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
            assert!(driver
                .controller
                .rx_ring_mut()
                .desc(idx)
                .expect("desc")
                .is_owner_hw());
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
        assert_eq!(
            driver
                .tx_slot()
                .try_buffer_slice()
                .expect("tx slot reclaimed")[1],
            0x02
        ); // FromDS=1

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
            let _ = driver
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
        let _ = driver_pin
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

        let mut sink = {
            let tx = driver.controller.tx_mut();
            ApDriverTxSink {
                lmac: &mut tx.lmac,
                tx_slot: &mut tx.tx_slot,
            }
        };
        let frame1 = [0xAAu8; 24];
        let err1 = sink.send_mpdu(&frame1, WifiPhyRate::Rate1mL, false);
        assert_eq!(err1, Err(ApError::Hardware(LmacError::TxDrainFailed)));
        assert!(driver.tx_slot().is_in_flight());
        // JUSTIFICATION: Verifying in-flight buffer contents in host mock test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        assert_eq!(&unsafe { driver.tx_slot().buffer_slice() }[..24], &frame1);

        driver.lmac_mut().bus_mut().auto_tx_err = 0;
        driver.lmac_mut().bus_mut().auto_tx_done = true;
        driver
            .lmac_mut()
            .bus_mut()
            .set_reg(crate::regs::MAC_CLK_RST_REG, 0);
        let frame2 = [0x33u8; 24];
        let mut sink2 = {
            let tx = driver.controller.tx_mut();
            ApDriverTxSink {
                lmac: &mut tx.lmac,
                tx_slot: &mut tx.tx_slot,
            }
        };
        assert_eq!(
            sink2.send_mpdu(&frame2, WifiPhyRate::Rate1mL, false),
            Ok(())
        );
        assert!(!driver.tx_slot().is_in_flight());
        assert_eq!(
            &driver
                .tx_slot()
                .try_buffer_slice()
                .expect("tx slot reclaimed")[..24],
            &frame2
        );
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
        let _ = driver_pin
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
        let _ = driver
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
        let _ = driver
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
        let _ = driver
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
        drv.connect(cfg.clone(), now_ms).expect("connect");

        for _ in 1..13 {
            now_ms += 115;
            drv.poll(now_ms).expect("scan dwell poll");
        }
        now_ms += 115;
        let res = drv.poll(now_ms);
        assert_eq!(res, Err(DriverError::Sta(StaError::NoSuitableAp)));
        assert_eq!(drv.take_last_sta_error(), Some(StaError::NoSuitableAp));
        assert_eq!(drv.take_last_sta_error(), None);

        // Re-trigger via scan sweep and verify `connect()` clears `last_sta_error`.
        now_ms += 2_000;
        drv.connect(cfg.clone(), now_ms).expect("reconnect");
        for _ in 1..13 {
            now_ms += 115;
            drv.poll(now_ms).expect("scan dwell poll 2");
        }
        now_ms += 115;
        assert_eq!(
            drv.poll(now_ms),
            Err(DriverError::Sta(StaError::NoSuitableAp))
        );
        now_ms += 2_000;
        drv.connect(cfg, now_ms).expect("connect clears last error");
        assert_eq!(drv.take_last_sta_error(), None);
    }

    #[test]
    #[cfg(not(miri))]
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
        let _ = driver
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
            now_ms += 115;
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
        let _ = driver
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
            now_ms += 115;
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
        snonce.copy_from_slice(
            &drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[32 + 17..32 + 49],
        );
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

        let _ = driver_pin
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
        let _ = driver
            .as_mut()
            .init_pinned(Some(ap_mac))
            .expect("init_pinned");

        // JUSTIFICATION: Driving AP mode and RX burst assertions on a pinned local driver.
        // SAFETY: `driver` remains pinned for the entire test lifetime.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };
        assert_eq!(drv.capabilities().max_burst_size, Some(RX_ETH_QUEUE_CAP));
        const { assert!(RX_ETH_QUEUE_CAP >= MAX_RX_PER_POLL) };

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
        // 2 frames recycled -> 2 per-descriptor reloads.
        assert_eq!(
            drv.lmac().bus().rx_ctrl_reload_count,
            reloads_before_assoc + 2
        );
        assert_eq!(drv.ap_associated_clients(), 1);

        // Fill `burst` RX ring descriptors starting at `head_index() == 2` with
        // valid Data frames (wrapping around ring) and verify batched reloads
        // plus simultaneous `StaRxToken` + `StaTxToken` consumption.
        let burst = MAX_RX_PER_POLL.min(AP_RX_ETH_QUEUE_CAP);
        let head = drv.controller.rx_ring_mut().head_index();
        for offset in 0..burst {
            let slot = (head + offset) % DEFAULT_RX_SLOTS;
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

        let expected_reloads = burst.div_ceil(RX_DMA_RELOAD_BATCH);
        let reloads_before_burst = drv.lmac().bus().rx_ctrl_reload_count;
        drv.poll(30).expect("poll burst");
        assert_eq!(
            drv.lmac().bus().rx_ctrl_reload_count,
            reloads_before_burst + expected_reloads
        );
        assert_eq!(drv.rx_queue_len(), burst);
        assert_eq!(drv.rx_dropped_overflow(), 0);

        for offset in 0..burst {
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

        #[cfg(not(feature = "compact"))]
        {
            // 5-frame batch -> 5 per-descriptor reloads.
            let head2 = drv.controller.rx_ring_mut().head_index();
            for offset in 0..5usize {
                let slot = (head2 + offset) % DEFAULT_RX_SLOTS;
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
                reloads_before_five + 5
            );
            assert_eq!(drv.rx_queue_len(), 5);
        }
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
        let _ = driver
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
            now_ms += 115;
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
        snonce.copy_from_slice(
            &drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[32 + 17..32 + 49],
        );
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

        // Fill rx_queue to RX_ETH_QUEUE_CAP using CCMP-protected FromDS Data frames.
        for pn in 1u64..=(RX_ETH_QUEUE_CAP as u64) {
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

        let gm1_pn = (RX_ETH_QUEUE_CAP + 1) as u64;
        let mut gm1_hdr = [0u8; 24];
        gm1_hdr[0] = 0x08;
        gm1_hdr[1] = 0x42; // FromDS=1 | Protected=1
        gm1_hdr[4..10].copy_from_slice(&sta_mac);
        gm1_hdr[10..16].copy_from_slice(&bssid);
        gm1_hdr[16..22].copy_from_slice(&bssid);
        gm1_hdr[22..24].copy_from_slice(&((gm1_pn as u16) << 4).to_le_bytes());

        let mut gm1_enc = [0u8; 256];
        let gm1_len = esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(
            &ptk.tk,
            0,
            gm1_pn,
            &gm1_hdr,
            &gm1_eapol,
            &mut gm1_enc,
        )
        .expect("encrypt gm1");
        let gm1_slot = drv.controller.rx_ring_mut().head_index();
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
        let tx_mpdu =
            &drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[..tx_frame_len - 4];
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
        let (d10, d10_len) = make_data((RX_ETH_QUEUE_CAP + 2) as u64);
        drv.push_mock_rx_mpdu(&d10[..d10_len], -45)
            .expect("fill back to full");
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP);

        let (d11, d11_len) = make_data((RX_ETH_QUEUE_CAP + 3) as u64);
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
        let _ = driver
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
            now_ms += 115;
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
        snonce.copy_from_slice(
            &drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[32 + 17..32 + 49],
        );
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
        drv.set_hw_ccmp_tx(false);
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
        let tx_mpdu =
            &drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[..tx_frame_len - 4];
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

        // While tx_slot is in_flight, Device::transmit fills WmmTxQueue up to the
        // reply reserve and then returns None. Device::receive uses the reserve,
        // so new traffic does not starve RX.
        for q_idx in 0..WMM_TX_QUEUE_CAP - TX_REPLY_RESERVE {
            let queued_tok = drv
                .transmit(Instant::from_millis(12))
                .expect("wmm queue slot available");
            queued_tok.consume(18, |buf| {
                buf[0..6].copy_from_slice(&sa);
                buf[6..12].copy_from_slice(&sta_mac);
                buf[12..14].copy_from_slice(&[0x08, 0x00]);
                buf[14..18].copy_from_slice(&[b'Q', b'0' + q_idx as u8, 0, 0]);
            });
        }
        assert!(drv.transmit(Instant::from_millis(12)).is_none());
        let (rx_tok, _tx_tok) = drv
            .receive(Instant::from_millis(12))
            .expect("receive must drain rx_queue while tx_slot is in_flight");
        smoltcp::phy::RxToken::consume(rx_tok, |eth| {
            assert_eq!(eth.len(), 16);
            assert_eq!(&eth[14..16], b"HI");
        });
        assert_eq!(drv.rx_queue_len(), 0);
        assert!(drv.tx_slot().is_in_flight());

        // Once hardware drains (TX_ACTIVE == 0), poll/transmit reclaims tx_slot
        // and drains WmmTxQueue cleanly.
        drv.lmac_mut()
            .bus_mut()
            .set_reg(crate::regs::MAC_CLK_RST_REG, 0);
        drv.lmac_mut().bus_mut().auto_tx_err = 0;
        drv.lmac_mut().bus_mut().auto_tx_done = true;
        drv.poll(now_ms + 10).expect("drain wmm queue");
        assert!(drv.transmit(Instant::from_millis(14)).is_some());
        assert!(!drv.tx_slot().is_in_flight());
    }

    fn connect_sta_for_test(
        drv: &mut Esp32StaWifiDriver<crate::hal::Esp32Chip, MockWifiMmioBus>,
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
            *now_ms += 115;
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
        snonce.copy_from_slice(
            &drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[32 + 17..32 + 49],
        );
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

        let _ = driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver` stays pinned on the heap until drop.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        let mut now_ms = 1_000u64;
        let tk = connect_sta_for_test(drv, sta_mac, bssid, b"BurstNet", &mut now_ms);

        // Enqueue `RX_ETH_QUEUE_CAP` CCMP frames across `MAX_RX_PER_POLL` poll batches.
        let mut start_head = drv.controller.rx_ring_mut().head_index();
        for offset in 0..RX_ETH_QUEUE_CAP {
            let slot = (start_head + (offset % MAX_RX_PER_POLL)) % DEFAULT_RX_SLOTS;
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
            if (offset + 1) % MAX_RX_PER_POLL == 0 || offset + 1 == RX_ETH_QUEUE_CAP {
                now_ms += 10;
                drv.poll(now_ms).expect("poll RX burst");
                start_head = drv.controller.rx_ring_mut().head_index();
            }
        }
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP);
        assert_eq!(drv.rx_dropped_overflow(), 0);
        assert_eq!(drv.controller.rx_ring_mut().pop_received(), RxPop::Empty);
        for slot in 0..DEFAULT_RX_SLOTS {
            assert!(drv
                .controller
                .rx_ring_mut()
                .desc(slot)
                .expect("desc")
                .is_owner_hw());
        }

        // Inject an overflow valid CCMP frame via RX DMA while rx_eth_queue is FULL.
        let overflow_pn = (RX_ETH_QUEUE_CAP + 1) as u64;
        let slot9 = drv.controller.rx_ring_mut().head_index();
        let mut hdr9 = [0u8; 24];
        hdr9[0] = 0x08;
        hdr9[1] = 0x42;
        hdr9[4..10].copy_from_slice(&sta_mac);
        hdr9[10..16].copy_from_slice(&bssid);
        hdr9[16..22].copy_from_slice(&sa);
        hdr9[22..24].copy_from_slice(&((overflow_pn as u16) << 4).to_le_bytes());
        let pt9 = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, b'B', b'9'];
        let mut enc9 = [0u8; 64];
        let enc9_len = esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(
            &tk,
            0,
            overflow_pn,
            &hdr9,
            &pt9,
            &mut enc9,
        )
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
        assert_eq!(drv.rx_queue_len(), RX_ETH_QUEUE_CAP);
        assert_eq!(drv.rx_dropped_overflow(), 1);
        assert!(drv
            .controller
            .rx_ring_mut()
            .desc(slot9)
            .expect("slot9")
            .is_owner_hw());

        // Consume all queued frames in exact FIFO order.
        for offset in 0..RX_ETH_QUEUE_CAP {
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
    #[cfg(not(miri))]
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
        let _ = driver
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
        drv.set_hw_ccmp_tx(false);
        let tx_tok = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("tx token");
        tx_tok.consume(24, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..24].copy_from_slice(b"ASYNC_DATA");
        });

        // Zero blocking inside transmit(); TX stays Pending at Rate24m.
        assert_eq!(drv.lmac().bus().delay_us_total, delays_before);
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.controller.tx_mut().tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 0);
        assert_eq!(drv.extra_diag_counts().0, 0);
        assert_eq!(
            (drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) >> 12) & 0x1F,
            u32::from(WifiPhyRate::Rate24m.hw_code())
        );

        // GAP-03: Device::transmit remains available while async TX owns tx_slot
        // because WmmTxQueue has 4 staging slots.
        assert!(drv
            .transmit(Instant::from_millis((now_ms + 1) as i64))
            .is_some());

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
        let rx_slot = drv.controller.rx_ring_mut().head_index();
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

        now_ms += 2;
        drv.poll(now_ms).expect("poll while TX pending");
        assert_eq!(drv.rx_queue_len(), 1);
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.controller.tx_mut().tx_pending_idle());
        let (rx_tok, _tx_tok) = drv
            .receive(Instant::from_millis(now_ms as i64))
            .expect("receive must drain rx_queue while async TX is pending");
        smoltcp::phy::RxToken::consume(rx_tok, |eth| {
            assert_eq!(eth.len(), 16);
            assert_eq!(&eth[14..16], b"RX");
        });
        assert_eq!(drv.rx_queue_len(), 0);

        // Advance past ASYNC_TX_ATTEMPT_TIMEOUT_MS -> Timeout aborts Rate24m
        // and immediately steps down to Rate12m (skipping duplicate same-rate retry),
        // then Rate6m.
        now_ms += 45;
        drv.poll(now_ms).expect("poll timeout -> Rate12m retry");
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.controller.tx_mut().tx_pending_idle());
        // JUSTIFICATION: Verifying in-flight retry frame in host mock test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        assert_eq!(unsafe { drv.tx_slot().buffer_slice() }[1] & 0x08, 0x08);
        assert_eq!(
            (drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) >> 12) & 0x1F,
            u32::from(WifiPhyRate::Rate12m.hw_code())
        );

        now_ms += 55;
        drv.poll(now_ms).expect("poll timeout -> Rate6m retry");
        assert!(drv.tx_slot().is_in_flight());
        assert!(!drv.controller.tx_mut().tx_pending_idle());
        // JUSTIFICATION: Verifying in-flight retry frame in host mock test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        assert_eq!(unsafe { drv.tx_slot().buffer_slice() }[1] & 0x08, 0x08);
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
        assert!(drv.controller.tx_mut().tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 0);
        assert_eq!(drv.extra_diag_counts().1, 1);

        // Verify retried MPDU in tx_slot retains valid CCMP MIC.
        let tx_frame_len = usize::from(drv.tx_slot().desc().payload_len());
        let tx_mpdu =
            &drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[..tx_frame_len - 4];
        let mut plain = [0u8; 128];
        let (pt_len, _, _) =
            esp32_cam_wpa2::crypto::ccm::ccmp_decrypt_mpdu(&tk, tx_mpdu, &mut plain)
                .expect("Rate6m retry MPDU keeps valid CCMP MIC");
        assert_eq!(&plain[8..pt_len], b"ASYNC_DATA");

        // New TX tokens are now unlocked.
        assert!(drv.transmit(Instant::from_millis(now_ms as i64)).is_some());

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
        assert!(!drv.controller.tx_mut().tx_pending_idle());
        drv.enter_ap_mode(ApConfig::for_setup_mac(sta_mac, 6))
            .expect("enter_ap_mode aborts pending TX cleanly");
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.controller.tx_mut().tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 1);
        drv.exit_ap_mode();
        drv.lmac_mut().bus_mut().auto_tx_done = true;
        let _ = connect_sta_for_test(drv, sta_mac, bssid, b"AsyncTxNet", &mut now_ms);
        drv.lmac_mut().bus_mut().auto_tx_done = false;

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
        assert!(!drv.controller.tx_mut().tx_pending_idle());
        drv.shutdown();
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.controller.tx_mut().tx_pending_idle());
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
        let _ = driver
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
        drv.set_hw_ccmp_tx(false);
        let tx_tok = drv
            .transmit(Instant::from_millis(now_ms as i64))
            .expect("tx token");
        tx_tok.consume(24, |buf| {
            buf[0..6].copy_from_slice(&sa);
            buf[6..12].copy_from_slice(&sta_mac);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14..24].copy_from_slice(b"NO_1M_FALL");
        });

        // After Rate24m..Rate6m -> Rate11mL -> Rate11mS all fail, TX finishes in error at
        // Rate11mS (11 Mbps short CCK) and never drops to Rate1mL.
        assert!(!drv.tx_slot().is_in_flight());
        assert!(drv.controller.tx_mut().tx_pending_idle());
        assert_eq!(drv.pending_eth_tx_failures(), 1);
        assert_eq!(
            (drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) >> 12) & 0x1F,
            u32::from(WifiPhyRate::Rate11mS.hw_code())
        );
        assert_eq!(
            drv.tx_slot().try_buffer_slice().expect("tx slot reclaimed")[1] & 0x08,
            0x08
        );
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
        let _ = driver
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver` stays pinned on the heap until drop.
        let drv = unsafe { driver.as_mut().get_unchecked_mut() };

        // Default is Hardware CCMP (`hw_ccmp_tx() == true`).
        assert!(drv.hw_ccmp_tx());
        drv.set_hw_ccmp_tx(false);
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

        let expected_hw_bits = 4 << crate::regs::TX_PLCP1_KEY_SLOT_SHIFT;
        assert_eq!(
            drv.lmac().bus().reg(crate::regs::TX_PLCP1_REG) & 0x01FE_0000,
            expected_hw_bits
        );
        let expected_mpdu_len = 26 + 8 + 8 + 10 + 8;
        assert_eq!(
            usize::from(drv.tx_slot().desc().payload_len()),
            expected_mpdu_len + 4
        );
        // JUSTIFICATION: Verifying in-flight HW CCMP TX buffer layout in host mock test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        let dma_buf = &unsafe { drv.tx_slot().buffer_slice() }[..expected_mpdu_len];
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
        // JUSTIFICATION: Verifying in-flight HW CCMP retry buffer layout in host mock test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        let retry_buf = &unsafe { drv.tx_slot().buffer_slice() }[..expected_mpdu_len];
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
        let _ = driver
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
        assert!(drv.controller.tx_mut().tx_pending_idle());

        // Verify busy-fallback when `tx_pending` is active and `WmmTxQueue` is full
        // also yields an exact `len` buffer and increments `pending_eth_tx_failures`.
        drv.controller.tx_mut().tx_pending = Some(PendingStaTx {
            mpdu_len: 64,
            rate: WifiPhyRate::Rate11mL,
            started_ms: 0,
            used_fallback: false,
            same_rate_retried: false,
            tx_crypto: TxCrypto::None,
        });
        for _ in 0..WMM_TX_QUEUE_CAP {
            let queued_len = drv.controller.tx_cell().consume_tx_token(128, |b| {
                b.fill(0x11);
                b.len()
            });
            assert_eq!(queued_len, 128);
        }
        assert_eq!(drv.pending_eth_tx_failures(), 1);
        let busy_len = drv.controller.tx_cell().consume_tx_token(128, |b| {
            b.fill(0x11);
            b.len()
        });
        assert_eq!(busy_len, 128);
        assert_eq!(drv.pending_eth_tx_failures(), 2);
        assert!(!drv.tx_slot().is_in_flight());
    }

    #[test]
    fn test_wmm_tx_queue_priority_ordering() {
        let mut q = WmmTxQueue::new();
        assert!(q.is_empty());

        let make_ipv4_dscp = |buf: &mut [u8], dscp: u8, tag: u8| {
            buf.fill(0);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14] = 0x45;
            buf[15] = dscp << 2;
            buf[16] = tag;
        };

        // Enqueue entries in ascending priority order up to `WMM_TX_QUEUE_CAP`.
        #[cfg(not(feature = "compact"))]
        {
            let s0 = q.next_free_slot().expect("slot 0");
            q.push_with(s0, 20, |b| make_ipv4_dscp(b, 8, b'K')); // Bk
            let s1 = q.next_free_slot().expect("slot 1");
            assert_ne!(s0, s1);
            q.push_with(s1, 20, |b| make_ipv4_dscp(b, 0, b'E')); // Be
            let s2 = q.next_free_slot().expect("slot 2");
            q.push_with(s2, 20, |b| make_ipv4_dscp(b, 32, b'I')); // Vi
            let s3 = q.next_free_slot().expect("slot 3");
            q.push_with(s3, 20, |b| make_ipv4_dscp(b, 46, b'O')); // Vo
            for extra in 4..WMM_TX_QUEUE_CAP {
                let s = q.next_free_slot().expect("extra slot");
                q.push_with(s, 20, |b| make_ipv4_dscp(b, 8, b'X' + extra as u8));
                // Lower priority Bk fillers so Vo/Vi/Be/K still pop in order first (except K FIFO).
                let _ = extra;
            }
            assert!(q.is_full());
            assert!(q.next_free_slot().is_none());

            let mut out = [0u8; 32];
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], b'O'); // Vo first
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], b'I'); // Vi second
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], b'E'); // Be third
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], b'K'); // Bk fourth (oldest Bk)
            for _ in 4..WMM_TX_QUEUE_CAP {
                assert_eq!(q.pop_highest(&mut out), Some(20));
            }
            assert!(q.is_empty());
        }
        #[cfg(feature = "compact")]
        {
            let s0 = q.next_free_slot().expect("slot 0");
            q.push_with(s0, 20, |b| make_ipv4_dscp(b, 8, b'K')); // Bk
            let s1 = q.next_free_slot().expect("slot 1");
            assert_ne!(s0, s1);
            q.push_with(s1, 20, |b| make_ipv4_dscp(b, 46, b'O')); // Vo
            assert!(q.is_full());
            assert!(q.next_free_slot().is_none());

            let mut out = [0u8; 32];
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], b'O'); // Vo first
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], b'K'); // Bk second
            assert!(q.is_empty());
        }
    }

    #[test]
    fn test_wmm_tx_queue_per_ac_ring_wraparound_and_init_in_place() {
        let mut raw = MaybeUninit::<WmmTxQueue>::uninit();
        let q = WmmTxQueue::init_in_place(&mut raw);
        let make_dscp = |buf: &mut [u8], dscp: u8, tag: u8| {
            buf.fill(0);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
            buf[14] = 0x45;
            buf[15] = dscp << 2;
            buf[16] = tag;
        };
        let mut out = [0u8; 32];
        for round in 0u8..((WMM_TX_QUEUE_CAP as u8) * 2 + 3) {
            let s0 = q.next_free_slot().expect("s0");
            q.push_with(s0, 20, |b| make_dscp(b, 0, round));
            assert_eq!(q.slot_tid(s0), 0);
            let s1 = q.next_free_slot().expect("s1");
            q.push_with(s1, 20, |b| make_dscp(b, 46, round.wrapping_add(100)));
            assert_eq!(q.slot_tid(s1), 6);
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], round.wrapping_add(100));
            assert_eq!(q.pop_highest(&mut out), Some(20));
            assert_eq!(out[16], round);
            assert!(q.is_empty());
        }
    }

    #[test]
    fn test_ap_sta_concurrent_mode_rx_dispatch_and_ticks() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let ap_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let cfg = ApConfig::for_setup_mac(ap_mac, 6);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        let _ = driver_pin
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let drv = unsafe { driver_pin.as_mut().get_unchecked_mut() };

        assert!(!drv.is_ap_mode());
        assert!(!drv.is_ap_sta_active());
        drv.enter_ap_sta_mode(cfg, 1000).expect("enter_ap_sta_mode");
        assert!(drv.is_ap_mode());
        assert!(drv.is_ap_sta_active());

        // 1. AP Probe Request (addr1 = broadcast) triggers AP Probe Response TX via AP FSM.
        let client_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];
        let mut probe_req = [0u8; 40];
        probe_req[0] = 0x40; // Probe Request
        probe_req[4..10].copy_from_slice(&[0xFF; 6]);
        probe_req[10..16].copy_from_slice(&client_mac);
        probe_req[16..22].copy_from_slice(&[0xFF; 6]);
        // Wildcard SSID IE (ID=0, len=0) at offset 24..26 + 4-byte FCS.
        let mut rx_buf = [0u8; 30];
        rx_buf[..26].copy_from_slice(&probe_req[..26]);
        let slot0 = drv.controller.rx_ring_mut().head_index();
        sim_hw_rx_slot(drv, slot0, 0xD8, 0, 30, 30, &rx_buf);

        // 2. STA starts scanning on channel 6 and receives a Beacon in AP+STA mode.
        let upstream_bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x44];
        drv.controller
            .tx_mut()
            .sta
            .set_country(crate::sta_fsm::CountryCode::Us);
        let tx = drv.controller.tx_mut();
        tx.sta
            .start_connect(
                StaConnectConfig::from_slices(b"Upstream", b"password123", None, -90).expect("cfg"),
                1000,
                &mut DriverTxSink {
                    lmac: &mut tx.lmac,
                    tx_slot: &mut tx.tx_slot,
                    tx_pending: None,
                    ampdu: None,
                },
            )
            .expect("start_connect");
        assert_eq!(drv.state(), StaState::Scanning);

        // Inject a Beacon from upstream_bssid (broadcast addr1) so STA records scan candidate.
        let mut beacon = [0u8; 128];
        let blen = crate::frames_80211::build_beacon(
            &upstream_bssid,
            b"Upstream",
            6,
            100,
            10_000,
            1,
            &mut beacon,
        )
        .expect("beacon");
        let slot1 = (slot0 + 1) % DEFAULT_RX_SLOTS;
        sim_hw_rx_slot(
            drv,
            slot1,
            0xD6,
            0,
            (blen + 4) as u16,
            blen + 4,
            &beacon[..blen + 4],
        );

        drv.poll(1050).expect("poll in ap+sta mode");
        assert!(
            drv.ap_stats().is_some_and(|s| s.probe_resp_ok >= 1),
            "AP should have handled Probe Request in AP+STA mode"
        );
        assert!(
            !drv.controller.tx_mut().sta.scan_candidates().is_empty()
                || drv.state() == StaState::AuthWait
                || drv.state() == StaState::Scanning,
            "STA poll_tick and RX dispatch ran in AP+STA mode"
        );

        // Exiting AP mode restores pure STA mode.
        drv.exit_ap_mode();
        assert!(!drv.is_ap_mode());
        assert!(!drv.is_ap_sta_active());
    }

    struct FixedSpillQueue {
        frames: core::cell::UnsafeCell<[[u8; 64]; 8]>,
        lens: core::cell::UnsafeCell<[usize; 8]>,
        head: core::sync::atomic::AtomicUsize,
        tail: core::sync::atomic::AtomicUsize,
    }

    // SAFETY: FixedSpillQueue is a single-producer single-consumer lock-free ring
    // synchronized via Acquire/Release operations on `head` and `tail`.
    unsafe impl Sync for FixedSpillQueue {}

    impl FixedSpillQueue {
        const fn new() -> Self {
            Self {
                frames: core::cell::UnsafeCell::new([[0u8; 64]; 8]),
                lens: core::cell::UnsafeCell::new([0; 8]),
                head: core::sync::atomic::AtomicUsize::new(0),
                tail: core::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl ExternalRxSpillQueue for FixedSpillQueue {
        fn push(&self, frame: &[u8]) -> bool {
            let tail = self.tail.load(core::sync::atomic::Ordering::Relaxed);
            let head = self.head.load(core::sync::atomic::Ordering::Acquire);
            if tail.wrapping_sub(head) >= 8 || frame.len() > 64 {
                return false;
            }
            let slot = tail % 8;
            // SAFETY: SPSC producer owns `slot` while `tail - head < 8` and `frame.len() <= 64`.
            unsafe {
                let dst = self.frames.get().cast::<[u8; 64]>().add(slot).cast::<u8>();
                core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
                *self.lens.get().cast::<usize>().add(slot) = frame.len();
            }
            self.tail
                .store(tail.wrapping_add(1), core::sync::atomic::Ordering::Release);
            true
        }

        fn pop(&self, out: &mut [u8]) -> Option<usize> {
            let head = self.head.load(core::sync::atomic::Ordering::Relaxed);
            let tail = self.tail.load(core::sync::atomic::Ordering::Acquire);
            if head == tail {
                return None;
            }
            let slot = head % 8;
            // SAFETY: SPSC consumer owns `slot` while `head != tail`.
            let n = unsafe {
                let len = (*self.lens.get().cast::<usize>().add(slot)).min(out.len());
                let src = self.frames.get().cast::<[u8; 64]>().add(slot).cast::<u8>();
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), len);
                len
            };
            self.head
                .store(head.wrapping_add(1), core::sync::atomic::Ordering::Release);
            Some(n)
        }

        fn len(&self) -> usize {
            let tail = self.tail.load(core::sync::atomic::Ordering::Acquire);
            let head = self.head.load(core::sync::atomic::Ordering::Acquire);
            tail.wrapping_sub(head)
        }
    }

    #[test]
    fn test_poll_with_rx_spill_queues_overflow_frames() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        let _ = driver_pin
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let drv = unsafe { driver_pin.as_mut().get_unchecked_mut() };

        // Configure AP mode and associate a client so open Data frames decapsulate cleanly.
        let cfg = ApConfig::for_setup_mac(bssid, 6);
        drv.enter_ap_mode(cfg.clone()).expect("enter_ap_mode");
        let client_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x55];
        {
            let (lmac, tx_slot, ap) = drv.controller.tx_mut().ap_sink_and_core();
            let ap = ap.expect("ap");
            let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
            let mut auth = [0u8; 30];
            auth[0] = 0xB0;
            auth[4..10].copy_from_slice(&bssid);
            auth[10..16].copy_from_slice(&client_mac);
            auth[16..22].copy_from_slice(&bssid);
            auth[26] = 1;
            let _ = ap.handle_rx_mpdu(&auth, 100, &mut ap_sink, &mut []);
            let mut assoc = [0u8; 64];
            assoc[0] = 0x00;
            assoc[4..10].copy_from_slice(&bssid);
            assoc[10..16].copy_from_slice(&client_mac);
            assoc[16..22].copy_from_slice(&bssid);
            assoc[24..28].copy_from_slice(&[0x01, 0x00, 0x0A, 0x00]);
            assoc[28] = 0; // SSID IE
            assoc[29] = cfg.ssid_len as u8;
            assoc[30..30 + cfg.ssid_len].copy_from_slice(cfg.ssid_bytes());
            let _ = ap.handle_rx_mpdu(&assoc[..30 + cfg.ssid_len], 110, &mut ap_sink, &mut []);
        }

        let build_tods_data = |tag: u8, seq: u16| -> [u8; 42] {
            let mut mpdu = [0u8; 42];
            mpdu[0] = 0x08; // Data
            mpdu[1] = 0x01; // ToDS
            mpdu[4..10].copy_from_slice(&bssid);
            mpdu[10..16].copy_from_slice(&client_mac);
            mpdu[16..22].copy_from_slice(&[0xFF; 6]);
            mpdu[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
            mpdu[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
            mpdu[32] = tag;
            mpdu
        };

        // Fill internal AP rx_queue to capacity (`AP_RX_ETH_QUEUE_CAP`).
        for i in 0..AP_RX_ETH_QUEUE_CAP {
            let mpdu = build_tods_data(i as u8, i as u16);
            drv.push_mock_rx_mpdu(&mpdu[..38], -40).expect("push");
        }
        assert_eq!(drv.rx_queue_len(), AP_RX_ETH_QUEUE_CAP);

        // Inject 2 more Data frames into rx_ring and poll_with_rx_spill.
        let head = drv.controller.rx_ring_mut().head_index();
        for i in 0..2usize {
            let mpdu = build_tods_data((100 + i) as u8, (100 + i) as u16);
            sim_hw_rx_slot(drv, (head + i) % DEFAULT_RX_SLOTS, 0xD8, 0, 42, 42, &mpdu);
        }

        let spill = FixedSpillQueue::new();
        drv.poll_with_rx_spill(200, &spill)
            .expect("poll_with_rx_spill");
        assert_eq!(spill.len(), 2);
        let mut out = [0u8; 64];
        assert_eq!(spill.pop(&mut out), Some(20));
        assert_eq!(out[14], 100);
        assert_eq!(spill.pop(&mut out), Some(20));
        assert_eq!(out[14], 101);
        assert!(spill.is_empty());

        // Exercise GAP-15 / GAP-20 driver API surface.
        drv.set_tx_power_qdbm(64);
        drv.set_bandwidth(crate::phy_bridge::WifiBandwidth::Ht40);
        drv.set_country(crate::sta_fsm::CountryCode::Us);
        drv.set_power_save_mode(crate::frames_80211::PowerSaveMode::Minimum);
        drv.set_multicast_filter(&[[0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]])
            .expect("multicast filter");
        drv.send_espnow_frame([0xFF; 6], b"ping")
            .expect("send_espnow_frame");
    }

    #[test]
    fn test_tx_cell_runtime_borrow_exclusivity() {
        let cell: TxCell<crate::hal::Esp32Chip, MockWifiMmioBus> =
            TxCell::new(MockWifiMmioBus::new());
        // Shared borrows can nest, but exclude mutable borrows.
        let shared_ok = cell.try_with_ref(|_| {
            assert!(cell.try_with_ref(|_| true).is_some());
            assert!(cell.try_with_mut(|_| ()).is_none());
            true
        });
        assert_eq!(shared_ok, Some(true));

        // Mutable borrow excludes both nested mutable and shared borrows.
        let mut_ok = cell.try_with_mut(|_| {
            assert!(cell.try_with_mut(|_| ()).is_none());
            assert!(cell.try_with_ref(|_| ()).is_none());
            true
        });
        assert_eq!(mut_ok, Some(true));

        // Borrows release cleanly after closure returns.
        assert_eq!(cell.try_with_mut(|_| 42u32), Some(42));
    }

    #[test]
    fn test_driver_addba_programs_hw_rx_ba_registers_and_delba_clears_slot() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut driver_pin = alloc_test_driver(bus);
        let _ = driver_pin
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // JUSTIFICATION: Heap-pinned test driver never relocated for test lifetime.
        // SAFETY: `driver_pin` stays pinned on the heap until drop.
        let drv = unsafe { driver_pin.as_mut().get_unchecked_mut() };

        drv.controller
            .tx_mut()
            .sta
            .force_open_connected_for_test(bssid);
        drv.controller
            .tx_mut()
            .sta
            .set_selected_ht_capable_for_test(true);

        let mut addba_req = [0u8; 33];
        addba_req[0] = 0xD0; // Action
        addba_req[4..10].copy_from_slice(&sta_mac);
        addba_req[10..16].copy_from_slice(&bssid);
        addba_req[16..22].copy_from_slice(&bssid);
        addba_req[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());
        addba_req[24] = 3; // BlockAck
        addba_req[25] = 0; // ADDBA Request
        addba_req[26] = 7; // dialog token
        let ba_param = 0x0002u16 | (8u16 << 6); // TID 0, win 8
        addba_req[27..29].copy_from_slice(&ba_param.to_le_bytes());
        addba_req[31..33].copy_from_slice(&(0x123u16 << 4).to_le_bytes());

        drv.push_mock_rx_mpdu(&addba_req, -42)
            .expect("push ADDBA Request");

        let ctrl_reg = drv
            .controller
            .tx_mut()
            .lmac
            .bus()
            .reg(crate::regs::MAC_RX_BA_CTRL_BASE_REG);
        let win_ssn_reg = drv
            .controller
            .tx_mut()
            .lmac
            .bus()
            .reg(crate::regs::MAC_RX_BA_WIN_SSN_BASE_REG);
        assert_eq!(
            ctrl_reg, 0xC000_0005,
            "ADDBA Request must program hardware RX BA scoreboard slot 0"
        );
        let expected_win: u32 = if cfg!(feature = "compact") { 2 } else { 8 };
        assert_eq!(win_ssn_reg, (expected_win << 13) | 0x123);

        let mut delba = [0u8; 30];
        delba[0] = 0xD0;
        delba[4..10].copy_from_slice(&sta_mac);
        delba[10..16].copy_from_slice(&bssid);
        delba[16..22].copy_from_slice(&bssid);
        delba[22..24].copy_from_slice(&(2u16 << 4).to_le_bytes());
        delba[24] = 3;
        delba[25] = 2; // DELBA
        delba[26..28].copy_from_slice(&(1u16 << 11).to_le_bytes()); // TID 0, initiator=true
        delba[28..30].copy_from_slice(&37u16.to_le_bytes());

        drv.push_mock_rx_mpdu(&delba, -42).expect("push DELBA");
        assert_eq!(
            drv.controller
                .tx_mut()
                .lmac
                .bus()
                .reg(crate::regs::MAC_RX_BA_CTRL_BASE_REG),
            0,
            "DELBA must tear down hardware RX BA scoreboard slot 0"
        );
    }

    struct OneShotTxErrBus {
        inner: MockWifiMmioBus,
        fail_triggers_left: usize,
        tx_triggers_seen: usize,
    }

    impl WifiMmioBus for OneShotTxErrBus {
        fn read_reg(&self, addr: u32) -> u32 {
            self.inner.read_reg(addr)
        }

        fn write_reg(&mut self, addr: u32, val: u32) {
            if addr == crate::regs::tx_plcp0_trig_reg(crate::regs::HwTxSlot::AcVo)
                && (val & crate::regs::TX_PLCP0_TRIGGER_BITS) == crate::regs::TX_PLCP0_TRIGGER_BITS
            {
                self.tx_triggers_seen += 1;
                if self.fail_triggers_left > 0 {
                    self.fail_triggers_left -= 1;
                    self.inner.auto_tx_done = false;
                    self.inner.auto_tx_err = 1;
                } else {
                    self.inner.auto_tx_err = 0;
                    self.inner.auto_tx_done = true;
                }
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

    #[test]
    fn test_ap_driver_tx_sink_retries_transient_tx_hw_error_with_retry_bit() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut inner = MockWifiMmioBus::new();
        inner.auto_init_3d24 = true;
        inner.auto_tx_done = true;
        let bus = OneShotTxErrBus {
            inner,
            fail_triggers_left: 1,
            tx_triggers_seen: 0,
        };
        let mut boxed = std::boxed::Box::<
            crate::controller::WifiController<crate::hal::Esp32Chip, OneShotTxErrBus>,
        >::new_uninit();
        let _ = crate::controller::WifiController::init_in_place(&mut boxed, bus);
        // JUSTIFICATION: `init_in_place` initialized every field of `WifiController`.
        // SAFETY: Heap-allocated `boxed` remains at a fixed address for the test lifetime.
        let mut ctrl_box = unsafe { boxed.assume_init() };
        let ctrl = &mut *ctrl_box;
        // JUSTIFICATION: `ctrl_box` is never moved out of its heap allocation.
        // SAFETY: Pinned reference holds until `ctrl.shutdown()`.
        let _ = unsafe { core::pin::Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some(ap_mac))
            .expect("init_pinned");

        let mut auth_resp = [0u8; 30];
        auth_resp[0] = 0xB0;
        auth_resp[1] = 0x00;
        auth_resp[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        auth_resp[10..16].copy_from_slice(&ap_mac);
        auth_resp[16..22].copy_from_slice(&ap_mac);

        {
            let tx = ctrl.tx_mut();
            let (lmac, tx_slot, _) = tx.ap_sink_and_core();
            let mut sink = ApDriverTxSink { lmac, tx_slot };
            sink.send_mpdu(&auth_resp, WifiPhyRate::Rate1mL, true)
                .expect("one-shot TX_ERR_STATUS_REG must succeed on automatic retry");
        }
        assert_eq!(ctrl.lmac().bus().tx_triggers_seen, 2);
        assert_ne!(
            ctrl.tx_slot()
                .try_buffer_slice()
                .expect("tx slot reclaimed")[1]
                & 0x08,
            0,
            "Retransmitted unicast management frame must set IEEE 802.11 Retry bit (0x08)"
        );
        ctrl.shutdown();
    }

    #[test]
    fn test_ap_driver_tx_sink_retries_no_ack_beacon_collision_without_retry_bit() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut inner = MockWifiMmioBus::new();
        inner.auto_init_3d24 = true;
        inner.auto_tx_done = true;
        let bus = OneShotTxErrBus {
            inner,
            fail_triggers_left: 1,
            tx_triggers_seen: 0,
        };
        let mut boxed = std::boxed::Box::<
            crate::controller::WifiController<crate::hal::Esp32Chip, OneShotTxErrBus>,
        >::new_uninit();
        let _ = crate::controller::WifiController::init_in_place(&mut boxed, bus);
        // JUSTIFICATION: `init_in_place` initialized every field of `WifiController`.
        // SAFETY: Heap-allocated `boxed` remains at a fixed address for the test lifetime.
        let mut ctrl_box = unsafe { boxed.assume_init() };
        let ctrl = &mut *ctrl_box;
        // JUSTIFICATION: `ctrl_box` is never moved out of its heap allocation.
        // SAFETY: Pinned reference holds until `ctrl.shutdown()`.
        let _ = unsafe { core::pin::Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some(ap_mac))
            .expect("init_pinned");

        let mut beacon = [0u8; 64];
        beacon[0] = 0x80;
        beacon[1] = 0x00;
        beacon[4..10].fill(0xFF);
        beacon[10..16].copy_from_slice(&ap_mac);
        beacon[16..22].copy_from_slice(&ap_mac);

        {
            let tx = ctrl.tx_mut();
            let (lmac, tx_slot, _) = tx.ap_sink_and_core();
            let mut sink = ApDriverTxSink { lmac, tx_slot };
            sink.send_mpdu(&beacon, WifiPhyRate::Rate1mL, false)
                .expect("pre-air TxHardwareError collision on NO_ACK Beacon must retry");
        }
        assert_eq!(ctrl.lmac().bus().tx_triggers_seen, 2);
        assert_eq!(
            ctrl.tx_slot()
                .try_buffer_slice()
                .expect("tx slot reclaimed")[1]
                & 0x08,
            0,
            "Broadcast NO_ACK Beacon retry after pre-air CSMA collision must keep Retry bit 0"
        );
        assert_eq!(
            ctrl.lmac()
                .bus()
                .inner
                .reg(crate::regs::TX_TIMEOUT_EDCA_REG)
                & 0x0FFF,
            512,
            "TX_TIMEOUT_EDCA_REG[11:0] must use 512 TU (0x200) matching libpp.a::lmacSetTxFrame"
        );
        ctrl.shutdown();
    }

    #[test]
    fn test_rekey_ptk_install_and_clear_quiesce_pending_tx() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut drv_box = std::boxed::Box::new(Esp32StaWifiDriver::new(bus));
        // JUSTIFICATION: `drv_box` is never moved out of its heap allocation.
        // SAFETY: Pinned reference holds until `drv.shutdown()`.
        let mut drv_pin = unsafe { core::pin::Pin::new_unchecked(&mut *drv_box) };
        // SAFETY: `drv_pin` stays pinned on the heap for the full test lifetime.
        let drv = unsafe { drv_pin.as_mut().get_unchecked_mut() };
        // SAFETY: `drv` stays pinned until `drv.shutdown()`.
        let _ = unsafe { drv.init(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])) }.expect("init");

        let pending_sample = PendingStaTx {
            mpdu_len: 40,
            rate: WifiPhyRate::Mcs0Lgi,
            used_fallback: false,
            same_rate_retried: false,
            started_ms: 100,
            tx_crypto: TxCrypto::None,
        };

        // Case 1: PTK install on STA_PTK_KEY_SLOT clears pending TX and unblocks send_mpdu.
        drv.controller.tx_mut().tx_pending = Some(pending_sample);
        {
            let (mut sink, _) = drv.controller.tx_mut().sta_sink_and_core();
            sink.on_install_ccmp_key(
                crate::sta_fsm::STA_PTK_KEY_SLOT,
                0,
                [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                &[0x42u8; 16],
            )
            .expect("ptk install");
        }
        assert!(drv.controller.tx_mut().tx_pending_idle());

        // Case 2: Non-PTK (GTK) slot install leaves pending TX untouched.
        drv.controller.tx_mut().tx_pending = Some(pending_sample);
        {
            let (mut sink, _) = drv.controller.tx_mut().sta_sink_and_core();
            sink.on_install_ccmp_key(1, 1, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], &[0x24u8; 16])
                .expect("gtk install");
        }
        assert!(!drv.controller.tx_mut().tx_pending_idle());

        // Case 3: Clearing STA crypto keys clears pending TX.
        {
            let (mut sink, _) = drv.controller.tx_mut().sta_sink_and_core();
            sink.on_clear_crypto_keys().expect("clear keys");
        }
        assert!(drv.controller.tx_mut().tx_pending_idle());

        // Case 4 (LOGIC-034): PTK install and key clear quiesce live DriverTxState
        // A-MPDU fields and mark an in-flight AmpduChainPool completed when drained.
        {
            let mut chain = std::boxed::Box::new(crate::dma_ring::AmpduChainPool::<8>::new());
            let m0 = [0x88u8; 32];
            let m1 = [0x88u8; 32];
            // JUSTIFICATION: Host test prepares local A-MPDU chain on heap (no HW DMA).
            // SAFETY: `chain` stays pinned inside this block until `mark_completed()`.
            let _ = unsafe { chain.tx_prepare_chain(&[&m0, &m1], 0) }.expect("prepare chain");
            assert!(chain.is_in_flight());
            let tx = drv.controller.tx_mut();
            tx.ampdu_in_flight = Some((2, 100));
            tx.ampdu_retry_next = Some(42);
            tx.ampdu_burst_retries = 3;
            tx.ampdu_retry_from_failure = true;
            tx.ampdu_retry_started_ms = 90;
            {
                let mut sink = DriverTxSink {
                    lmac: &mut tx.lmac,
                    tx_slot: tx.tx_slot.as_tx_slot_mut(),
                    tx_pending: Some(&mut tx.tx_pending),
                    ampdu: Some(DriverAmpduSink {
                        in_flight: &mut tx.ampdu_in_flight,
                        ampdu_slot: None,
                        ampdu_chain: Some(&mut *chain),
                        retry_next: &mut tx.ampdu_retry_next,
                        burst_retries: &mut tx.ampdu_burst_retries,
                        retry_from_failure: &mut tx.ampdu_retry_from_failure,
                        retry_started_ms: &mut tx.ampdu_retry_started_ms,
                    }),
                };
                sink.on_install_ccmp_key(1, 1, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], &[0x11u8; 16])
                    .expect("gtk install");
            }
            assert_eq!(tx.ampdu_in_flight, Some((2, 100)));
            assert!(chain.is_in_flight());
            assert_eq!(tx.ampdu_retry_next, Some(42));
            {
                let mut sink = DriverTxSink {
                    lmac: &mut tx.lmac,
                    tx_slot: tx.tx_slot.as_tx_slot_mut(),
                    tx_pending: Some(&mut tx.tx_pending),
                    ampdu: Some(DriverAmpduSink {
                        in_flight: &mut tx.ampdu_in_flight,
                        ampdu_slot: None,
                        ampdu_chain: Some(&mut *chain),
                        retry_next: &mut tx.ampdu_retry_next,
                        burst_retries: &mut tx.ampdu_burst_retries,
                        retry_from_failure: &mut tx.ampdu_retry_from_failure,
                        retry_started_ms: &mut tx.ampdu_retry_started_ms,
                    }),
                };
                sink.on_install_ccmp_key(
                    crate::sta_fsm::STA_PTK_KEY_SLOT,
                    0,
                    [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                    &[0x33u8; 16],
                )
                .expect("ptk install quiesces ampdu");
            }
            assert!(tx.ampdu_in_flight.is_none());
            assert!(!chain.is_in_flight());
            assert_eq!(tx.ampdu_retry_next, None);
            assert_eq!(tx.ampdu_burst_retries, 0);
            assert!(!tx.ampdu_retry_from_failure);
            assert_eq!(tx.ampdu_retry_started_ms, 0);
        }

        drv.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_scan_roam_candidates_preserves_same_ssid_bssids_and_restores_policy() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid_weak = [0x02, 0xAA, 0xBB, 0x00, 0x00, 0x01];
        let bssid_strong = [0x02, 0xAA, 0xBB, 0x00, 0x00, 0x02];
        let bssid_other = [0x02, 0xCC, 0xDD, 0x00, 0x00, 0x03];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut drv_box = std::boxed::Box::new(Esp32StaWifiDriver::new(bus));
        // JUSTIFICATION: `drv_box` is never moved out of its heap allocation.
        // SAFETY: Pinned reference holds until `drv.shutdown()`.
        let mut drv_pin = unsafe { core::pin::Pin::new_unchecked(&mut *drv_box) };
        // SAFETY: `drv_pin` stays pinned on the heap for the full test lifetime.
        let drv = unsafe { drv_pin.as_mut().get_unchecked_mut() };
        // SAFETY: `drv` stays pinned until `drv.shutdown()`.
        let _ = unsafe { drv.init(Some(sta_mac)) }.expect("init");
        drv.controller
            .tx_mut()
            .sta
            .force_open_connected_for_test(bssid_weak);

        let mut b_weak = [0u8; 128];
        let len_weak = crate::frames_80211::build_beacon(
            &bssid_weak,
            b"HomeWiFi",
            1,
            100,
            10_000,
            0,
            &mut b_weak,
        )
        .expect("beacon weak");
        let mut b_strong = [0u8; 128];
        let len_strong = crate::frames_80211::build_beacon(
            &bssid_strong,
            b"HomeWiFi",
            6,
            100,
            10_000,
            0,
            &mut b_strong,
        )
        .expect("beacon strong");
        let mut b_other = [0u8; 128];
        let len_other = crate::frames_80211::build_beacon(
            &bssid_other,
            b"NeighborNet",
            11,
            100,
            10_000,
            0,
            &mut b_other,
        )
        .expect("beacon other");

        // Classic ESP32 raw DMA RSSI byte subtracts 96 (20 -> -76 dBm, 36 -> -60 dBm, 46 -> -50 dBm).
        sim_hw_rx_slot(
            drv,
            0,
            20,
            0,
            (len_weak + 4) as u16,
            len_weak,
            &b_weak[..len_weak],
        );
        sim_hw_rx_slot(
            drv,
            1,
            36,
            0,
            (len_strong + 4) as u16,
            len_strong,
            &b_strong[..len_strong],
        );
        sim_hw_rx_slot(
            drv,
            2,
            46,
            0,
            (len_other + 4) as u16,
            len_other,
            &b_other[..len_other],
        );

        let mut out = [RoamScanEntry::empty(); MAX_DISCOVERED_NETWORKS];
        let count = drv
            .controller
            .scan_roam_candidates(b"HomeWiFi", 0, || 0, || {}, &mut out)
            .expect("scan_roam_candidates");
        assert_eq!(count, 2);
        assert_eq!(out[0].bssid, bssid_strong);
        assert_eq!(out[0].channel, 6);
        assert_eq!(out[1].bssid, bssid_weak);
        assert_eq!(out[1].channel, 1);
        assert!(out[0].rssi > out[1].rssi);
        assert_eq!(
            drv.lmac_mut()
                .bus()
                .read_reg(crate::regs::RX_POLICY_BASE_REG)
                & crate::regs::RX_POLICY_PROMISC_BYPASS,
            0,
            "connected roam scan must clear RX_POLICY_PROMISC_BYPASS via set_vif_bssid"
        );

        drv.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn esp32_sta_wifi_driver_isr_rx_methods_drain_queue_8() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        assert!(!drv_mut.is_isr_rx_owned());
        drv_mut.set_isr_rx_owned(true);
        assert!(drv_mut.is_isr_rx_owned());

        let raw_queue = std::boxed::Box::new(crate::irq::IsrRawRxQueue::<8>::new());
        let mut mpdu = [0u8; 40];
        mpdu[0] = 0x08;
        mpdu[1] = 0x02;
        mpdu[4..10].copy_from_slice(&sta_mac);
        mpdu[10..16].copy_from_slice(&bssid);
        mpdu[16..22].copy_from_slice(&src_mac);
        mpdu[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        mpdu[30..32].copy_from_slice(&[0x08, 0x00]);

        for seq in 0u8..7 {
            let rx_ring = drv_mut.rx_ring_raw_ptr();
            // SAFETY: ISR is not running concurrently in this single-threaded test.
            let ring_idx = unsafe { (*rx_ring).head_index() };
            mpdu[22] = seq;
            sim_hw_rx_slot(drv_mut, ring_idx, 40, 0, 44, 40, &mpdu);
            drv_mut
                .lmac_mut()
                .bus_mut()
                .write_reg(crate::regs::INT_STATUS_REG, crate::regs::INT_RX_MASK);
            let isr_bus: &dyn crate::irq::IsrMmioBus = drv_mut.lmac().bus();
            // SAFETY: `rx_ring`, `raw_queue`, and `isr_bus` remain valid for the ISR call.
            let mut isr_ctx = unsafe {
                crate::irq::WifiIsrContext::new(rx_ring, Some(&*raw_queue), Some(isr_bus))
            };
            // SAFETY: `isr_ctx` pointers remain valid for the duration of the ISR call.
            unsafe {
                crate::irq::wifi_mac_hard_isr(&mut isr_ctx);
            }
        }

        assert_eq!(raw_queue.len(), 7);
        drv_mut
            .poll_with_isr_rx(200, &raw_queue, None)
            .expect("poll_with_isr_rx with N=8");
        assert!(raw_queue.is_empty());
        assert_eq!(drv_mut.take_rx_diag_snapshot().0, 7);

        drv_mut.set_isr_rx_owned(false);
        assert!(!drv_mut.is_isr_rx_owned());
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_ampdu_no_ba_and_partial_ba_do_not_ratchet_rate_down() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(crate::regs::HwTxSlot::AcVo);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x41];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        drv_mut
            .controller
            .tx_mut()
            .sta
            .force_open_connected_for_test(bssid);

        let initial_rate = drv_mut.controller.tx_mut().sta.current_data_rate();
        assert_eq!(initial_rate, WifiPhyRate::Rate24m);

        // Case A: 6 consecutive no-BA TX failures must not drop EWMA below 750 or step down.
        {
            let tx = drv_mut.controller.tx_mut();
            tx.sta.tx_ba_mut().activate(0, 10, 8);
            let mpdu = [0x88u8; 32];
            tx.sta.tx_ba_mut().queue_frame(10, &mpdu).expect("q10");
            tx.sta.tx_ba_mut().queue_frame(11, &mpdu).expect("q11");
            tx.ampdu_prev_hw_ba = (0, 0, 0, 0);
            for _ in 0..6 {
                tx.ampdu_in_flight = Some((2, 0));
                tx.ampdu_active_rate = initial_rate;
                crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(crate::regs::HwTxSlot::AcVo, 1);
                tx.poll_ampdu_in_flight();
            }
            assert_eq!(tx.ampdu_tx_ack_fail_no_ba, 6);
            assert_eq!(tx.sta.current_data_rate(), initial_rate);
            assert!(
                tx.sta.rate_controller().ewma_prob(initial_rate) >= 750,
                "no-BA bursts must not lock probe-up below 750, got {}",
                tx.sta.rate_controller().ewma_prob(initial_rate)
            );
        }

        // Case B: Partial BA with 1 acknowledged subframe records a positive EWMA sample.
        {
            let tx = drv_mut.controller.tx_mut();
            tx.ampdu_prev_hw_ba = (0, 0, 0, 0);
            tx.lmac.bus_mut().write_reg(
                crate::regs::tx_ba_tid_ssn_reg(crate::regs::HwTxSlot::AcVo),
                10,
            );
            tx.lmac.bus_mut().write_reg(
                crate::regs::tx_ba_bitmap_lo_reg(crate::regs::HwTxSlot::AcVo),
                0x01,
            );
            tx.lmac.bus_mut().write_reg(
                crate::regs::tx_ba_bitmap_hi_reg(crate::regs::HwTxSlot::AcVo),
                0x00,
            );
            tx.ampdu_in_flight = Some((2, 0));
            tx.ampdu_active_rate = initial_rate;
            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(crate::regs::HwTxSlot::AcVo, 0);
            tx.poll_ampdu_in_flight();
            assert_eq!(tx.ampdu_partial_ba, 1);
            assert_eq!(tx.sta.current_data_rate(), initial_rate);
            assert!(
                tx.sta.rate_controller().ewma_prob(initial_rate) > 750,
                "partial BA must raise EWMA above 750, got {}",
                tx.sta.rate_controller().ewma_prob(initial_rate)
            );
        }

        // Case C: ACKed single-frame retry after a rate change must not count as fallback failure.
        {
            let tx = drv_mut.controller.tx_mut();
            tx.sta.tx_ba_mut().activate(0, 20, 8);
            let mpdu = [0x88u8; 32];
            tx.sta.tx_ba_mut().queue_frame(20, &mpdu).expect("q20");
            tx.ampdu_active_rate = WifiPhyRate::Rate36m;
            tx.ampdu_retry_from_failure = true;
            tx.ampdu_retry_started_ms = 10;
            tx.ampdu_retry_next = Some(20);
            tx.ampdu_tx_crypto = tx.sta.data_tx_crypto();
            tx.now_ms = 15;
            let _ = tx.try_step_ampdu_retry();
            assert_eq!(tx.sta.data_tx_fallback_ok(), 0);
            assert_eq!(tx.sta.data_tx_primary_ok(), 1);
        }

        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(crate::regs::HwTxSlot::AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    /// The hardware also latches a BlockAck that arrives damaged, and then
    /// reports a failed attempt (status 5). The values are from silicon: the
    /// access point had not received sequence number 3453, but the damaged
    /// bitmap shows it as received.
    #[test]
    fn test_ampdu_ignores_blockack_latch_when_hardware_reports_failure() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x43]))
            .expect("init_pinned");
        // JUSTIFICATION: The test must change fields of the pinned driver.
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let tx = drv_mut.controller.tx_mut();
        tx.sta
            .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x44]);
        tx.sta.tx_ba_mut().activate(0, 3451, 8);
        for seq in 3451..3459 {
            tx.sta
                .tx_ba_mut()
                .queue_frame(seq, &[0x88u8; 32])
                .expect("queue");
        }
        let set_latch = |tx: &mut DriverTxState<_, MockWifiMmioBus, _>, ssn, lo, hi| {
            let bus = tx.lmac.bus_mut();
            bus.write_reg(crate::regs::tx_ba_tid_ssn_reg(AcVo), ssn);
            bus.write_reg(crate::regs::tx_ba_bitmap_lo_reg(AcVo), lo);
            bus.write_reg(crate::regs::tx_ba_bitmap_hi_reg(AcVo), hi);
        };

        tx.ampdu_prev_hw_ba = (0, 0, 0, 0);
        set_latch(tx, 3394, 0xCFFF_FFFF, 0x2DF6_7440);
        tx.ampdu_in_flight = Some((8, 0));
        crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 5);
        tx.poll_ampdu_in_flight();
        assert_eq!(
            tx.sta.tx_ba().pending_bitmap(),
            0xFF,
            "a damaged BlockAck must not retire a frame"
        );
        assert_eq!(tx.ampdu_tx_ack_fail_no_ba, 1);

        // The next, valid BlockAck shows that only 3453 is missing.
        tx.ampdu_prev_hw_ba = (0, 3394, 0xCFFF_FFFF, 0x2DF6_7440);
        set_latch(tx, 3395, 0xFFFF_FFFF, 0xFBFF_FFFF);
        tx.ampdu_in_flight = Some((8, 0));
        crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 0);
        tx.poll_ampdu_in_flight();
        assert_eq!(tx.sta.tx_ba().pending_count(), 1);
        assert_eq!(tx.sta.tx_ba().win_start(), 3453);

        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_ampdu_rts_backoff_and_missing_cts_accounting() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        bus.stuck_rng = None;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x61]))
            .expect("init_pinned");
        // JUSTIFICATION: The test must change fields of the pinned driver.
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.lmac.bus_mut().stuck_rng = Some(0xFFFF_FFFF);
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x62]);
            // JUSTIFICATION: The driver field needs a `&'static mut` chain.
            // SAFETY: `chain` comes from `Box::into_raw`, and the test frees it only
            // after `tx.ampdu_chain` is cleared.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.ampdu_tx_crypto = tx.sta.data_tx_crypto();
            tx.sta.tx_ba_mut().activate(0, 10, 8);
            for seq in 10..14 {
                let mut mpdu = [0x88u8; 1400];
                mpdu[1] = 0x01;
                tx.sta.tx_ba_mut().queue_frame(seq, &mpdu).expect("queue");
            }
            tx.now_ms = 100;

            let plcp0 = |tx: &DriverTxState<_, MockWifiMmioBus>| {
                tx.lmac.bus().last_tx_plcp0_triggered & crate::regs::TX_PLCP0_RTS
            };
            let edca = |tx: &DriverTxState<_, MockWifiMmioBus>| {
                let reg = tx.lmac.bus().reg(crate::regs::TX_TIMEOUT_EDCA_REG);
                ((reg >> 24) & 0x0F, (reg >> 12) & 0x03FF)
            };

            // The first long burst uses RTS and Best Effort contention.
            assert!(tx.submit_pending_ampdu(WifiPhyRate::Mcs7Lgi, false));
            assert_eq!(plcp0(tx), crate::regs::TX_PLCP0_RTS);
            assert_eq!(edca(tx), (3, 15));
            assert_eq!(
                tx.lmac.bus().reg(crate::regs::TX_DURATION_REG),
                (48 << 16) | 48
            );
            assert_eq!(tx.ampdu_subframes_tx, 4);
            let (first, _) = tx.sta.tx_ba().first_two_pending_slices().expect("pending");
            assert_eq!(first[1..4], [0x01, 48, 0]);

            // A missing CTS sends the burst again and is not a lost burst.
            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 2);
            tx.poll_ampdu_in_flight();
            assert!(tx.ampdu_in_flight.is_some());
            assert_eq!(tx.tx_adapt.stats().rts_no_cts, 1);
            assert_eq!((tx.ampdu_tx_fail, tx.ampdu_consec_fail), (0, 0));
            assert_eq!((tx.ampdu_burst_retries, tx.ampdu_subframes_tx), (0, 4));
            assert_eq!(edca(tx), (3, 31));
            let (first, _) = tx.sta.tx_ba().first_two_pending_slices().expect("pending");
            assert_eq!(first[1] & 0x08, 0, "hardware never sent these MPDUs");

            // The policy compares with a direct burst. Its loss is a lost burst.
            assert_eq!(plcp0(tx), 0);
            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 5);
            tx.poll_ampdu_in_flight();
            assert!(tx.ampdu_in_flight.is_some());
            assert_eq!(tx.tx_adapt.stats().direct_no_ba, 1);
            assert_eq!((tx.ampdu_tx_fail, tx.ampdu_burst_retries), (1, 1));
            assert_eq!(edca(tx), (3, 63));
            let (first, _) = tx.sta.tx_ba().first_two_pending_slices().expect("pending");
            assert_eq!(first[1] & 0x08, 0x08);

            // An AP that never answers cannot hold the window for ever.
            let mut polls = 0;
            while tx.ampdu_in_flight.is_some() {
                polls += 1;
                assert!(polls < 32, "unbounded burst retries");
                let status = if plcp0(tx) != 0 { 2 } else { 5 };
                crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, status);
                tx.poll_ampdu_in_flight();
            }
            assert_eq!(tx.ampdu_retry_next, Some(10));
            assert_eq!(
                edca(tx).1,
                u32::from(crate::tx_adapt::AcBackoff::MAX_GROWN_CW)
            );

            // A single retry keeps the grown window, and its ACK restores CWmin.
            assert!(tx.try_step_ampdu_retry());
            assert_eq!(plcp0(tx), 0);
            assert_eq!(
                edca(tx),
                (3, u32::from(crate::tx_adapt::AcBackoff::MAX_GROWN_CW))
            );
            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 0);
            tx.advance_pending_tx(false);
            assert_eq!(tx.tx_adapt.cw(&tx.sta.be_edca()), 15);

            tx.lmac.bus_mut().auto_tx_done = true;
            tx.cancel_pending_tx();
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: The test takes back the box that `into_raw` released.
        // SAFETY: `chain` comes from `Box::into_raw`, and nothing refers to it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_burst_policy_selects_the_window_rate_and_the_retry_rate() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x71]))
            .expect("init_pinned");
        // JUSTIFICATION: The test must change fields of the pinned driver.
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x72]);
            // JUSTIFICATION: The driver field needs a `&'static mut` chain.
            // SAFETY: `chain` comes from `Box::into_raw`, and the test frees it only
            // after `tx.ampdu_chain` is cleared.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.sta.set_selected_ht_capable_for_test(true);
            tx.sta.set_ampdu_tx_enabled(true);
            let seq = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq, 8);
            tx.now_ms = 100;

            // The policy, not the single-frame controller, selects the rate of a
            // new window.
            let start = WifiPhyRate::Mcs5Lgi;
            assert_ne!(tx.sta.current_data_rate(), start);
            tx.tx_adapt.begin_window(tx.sta.bssid());
            // The next window is the probe of the next higher rate.
            for _ in 0..12 {
                assert_eq!(tx.tx_adapt.select_rate(start, 0xFF), start);
            }
            let mut eth = [0u8; 200];
            eth[12] = 0x08;
            for _ in 0..2 {
                let idx = tx.wmm_tx_queue.next_free_slot().expect("free slot");
                tx.wmm_tx_queue
                    .push_slice_with_vif(idx, crate::lmac_mmio::VifId::Sta, &eth);
            }
            tx.drain_wmm_tx_queue();
            assert!(tx.ampdu_in_flight.is_some());
            assert_eq!(tx.ampdu_active_rate, WifiPhyRate::Mcs6Lgi);

            // Three retries use the best rate, and the last one a lower rate.
            for expected in [start, start, start, WifiPhyRate::Mcs2Lgi] {
                crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 5);
                tx.poll_ampdu_in_flight();
                assert!(tx.ampdu_in_flight.is_some());
                assert_eq!(tx.ampdu_active_rate, expected);
            }

            tx.lmac.bus_mut().auto_tx_done = true;
            tx.cancel_pending_tx();
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: The test takes back the box that `into_raw` released.
        // SAFETY: `chain` comes from `Box::into_raw`, and nothing refers to it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    /// `smoltcp` sends a frame for each token that it gets, so a token without
    /// a queue place loses that frame without an error.
    #[test]
    fn test_tokens_are_given_only_with_a_free_queue_place() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x73]))
            .expect("init_pinned");
        // JUSTIFICATION: The test must change fields of the pinned driver.
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        {
            // A burst is on the air. The single-frame slot is idle.
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x74]);
            tx.now_ms = 100;
            tx.ampdu_in_flight = Some((8, 100));
        }

        let ts = Instant::from_millis(100);
        let mut sent = 0usize;
        for _ in 0..2 * WMM_TX_QUEUE_CAP {
            if let Some(token) = drv_mut.transmit(ts) {
                token.consume(60, |b| b.fill(0));
                sent += 1;
            }
        }
        assert_eq!(drv_mut.pending_eth_tx_failures(), 0, "a segment was lost");
        assert_eq!(sent, WMM_TX_QUEUE_CAP - TX_REPLY_RESERVE);

        // Replies use the reserve. Then the received frames wait.
        for _ in 0..TX_REPLY_RESERVE + 3 {
            drv_mut.controller.sta_rx_queue.commit_tail(60);
        }
        for _ in 0..TX_REPLY_RESERVE + 3 {
            if let Some((_rx, token)) = drv_mut.receive(ts) {
                token.consume(60, |b| b.fill(0));
            }
        }
        assert_eq!(drv_mut.pending_eth_tx_failures(), 0, "a reply was lost");
        assert_eq!(drv_mut.controller.sta_rx_queue.len(), 3);

        // One free place is sufficient for the next reply, not for new traffic.
        drv_mut.controller.tx_mut().wmm_tx_queue.mark_slot_free(0);
        assert!(drv_mut.transmit(ts).is_none());
        assert!(drv_mut.receive(ts).is_some());

        let tx = drv_mut.controller.tx_mut();
        tx.lmac.bus_mut().auto_tx_done = true;
        tx.ampdu_in_flight = None;
        tx.cancel_pending_tx();
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_mpdu_wmm_ac_reads_the_qos_tid() {
        let mut mpdu = [0u8; 26];
        mpdu[0] = 0x88;
        for (tid, ac) in [
            (0, WmmAc::Be),
            (1, WmmAc::Bk),
            (5, WmmAc::Vi),
            (6, WmmAc::Vo),
        ] {
            mpdu[24] = tid;
            assert_eq!(mpdu_wmm_ac(&mpdu), ac);
        }
        mpdu[0] = 0x08; // Data without a QoS field.
        assert_eq!(mpdu_wmm_ac(&mpdu), WmmAc::Be);
    }

    #[test]
    fn test_ampdu_closed_loop_45pct_no_ba_stays_above_ewma_floor() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(crate::regs::HwTxSlot::AcVo);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x51];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x52];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        drv_mut
            .controller
            .tx_mut()
            .sta
            .force_open_connected_for_test(bssid);

        let initial_rate = drv_mut.controller.tx_mut().sta.current_data_rate();
        #[cfg(miri)]
        let cycles: u16 = 80;
        #[cfg(not(miri))]
        let cycles: u16 = 500;
        let mpdu = [0x88u8; 32];
        let mut seq: u16 = 10;

        {
            let tx = drv_mut.controller.tx_mut();
            let mut rng: u32 = 0x2400_A5A5;
            for _ in 0..cycles {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                let roll = rng % 100;

                tx.sta.tx_ba_mut().activate(0, seq, 8);
                let s0 = seq;
                let s1 = (seq + 1) & 0x0FFF;
                tx.sta.tx_ba_mut().queue_frame(s0, &mpdu).expect("q0");
                tx.sta.tx_ba_mut().queue_frame(s1, &mpdu).expect("q1");
                tx.ampdu_prev_hw_ba = (0, 0, 0, 0);
                tx.ampdu_in_flight = Some((2, 0));
                tx.ampdu_active_rate = initial_rate;

                if roll < 45 {
                    // 45% rate-independent no_ba burst.
                    crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(crate::regs::HwTxSlot::AcVo, 1);
                    tx.poll_ampdu_in_flight();
                } else if roll < 60 {
                    // 15% partial BA (1 of 2 subframes ACKed).
                    tx.lmac.bus_mut().write_reg(
                        crate::regs::tx_ba_tid_ssn_reg(crate::regs::HwTxSlot::AcVo),
                        u32::from(s0),
                    );
                    tx.lmac.bus_mut().write_reg(
                        crate::regs::tx_ba_bitmap_lo_reg(crate::regs::HwTxSlot::AcVo),
                        0x01,
                    );
                    tx.lmac.bus_mut().write_reg(
                        crate::regs::tx_ba_bitmap_hi_reg(crate::regs::HwTxSlot::AcVo),
                        0x00,
                    );
                    crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(crate::regs::HwTxSlot::AcVo, 0);
                    tx.poll_ampdu_in_flight();
                } else {
                    // 40% full BA (both subframes ACKed).
                    tx.lmac.bus_mut().write_reg(
                        crate::regs::tx_ba_tid_ssn_reg(crate::regs::HwTxSlot::AcVo),
                        u32::from(s0),
                    );
                    tx.lmac.bus_mut().write_reg(
                        crate::regs::tx_ba_bitmap_lo_reg(crate::regs::HwTxSlot::AcVo),
                        0x03,
                    );
                    tx.lmac.bus_mut().write_reg(
                        crate::regs::tx_ba_bitmap_hi_reg(crate::regs::HwTxSlot::AcVo),
                        0x00,
                    );
                    crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(crate::regs::HwTxSlot::AcVo, 0);
                    tx.poll_ampdu_in_flight();
                }

                // Clear any pending retry with a single-frame retry step to mirror loop recovery.
                if tx.ampdu_retry_next.is_some() {
                    tx.ampdu_active_rate = WifiPhyRate::Rate36m;
                    tx.now_ms = tx.now_ms.saturating_add(5);
                    let _ = tx.try_step_ampdu_retry();
                }
                seq = (seq + 2) & 0x0FFF;
            }

            assert!(tx.ampdu_tx_ok > 0, "expected full BA successes");
            assert_eq!(tx.ampdu_ack_fail_mask, 1u16 << 1);
            assert_eq!(tx.ampdu_ack_fail_last, 1);
            assert!(tx.ampdu_ok_le4 > 0);
            assert!(tx.ampdu_noba_le4 > 0);
            assert_eq!(tx.ampdu_ok_gt4, 0);
            assert_eq!(tx.ampdu_noba_gt4, 0);
            assert!(
                tx.ampdu_consec_fail < 64,
                "45% no_ba must not trigger 64-fail auto_disable thrash (got {})",
                tx.ampdu_consec_fail
            );
            assert_eq!(tx.sta.data_tx_fallback_ok(), 0);
            assert!(
                tx.sta.rate_controller().ewma_prob(initial_rate)
                    >= crate::rate_ctrl::RateController::PROBE_UP_MIN_EWMA,
                "closed-loop EWMA fell below 750: {}",
                tx.sta.rate_controller().ewma_prob(initial_rate)
            );
        }

        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(crate::regs::HwTxSlot::AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_ampdu_stages_full_burst_and_flushes_solo_frame() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x81]))
            .expect("init_pinned");
        // JUSTIFICATION: The test must change fields of the pinned driver.
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x82]);
            // JUSTIFICATION: The driver field needs a `&'static mut` chain.
            // SAFETY: `chain` comes from `Box::into_raw` and is freed only after clearing.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.sta.set_selected_ht_capable_for_test(true);
            tx.sta.set_ampdu_tx_enabled(true);
            tx.tx_adapt.begin_window(tx.sta.bssid());
            let _ = tx.tx_adapt.select_rate(WifiPhyRate::Mcs7Lgi, 0xFF);
            let seq = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq, 8);

            let mut eth = [0u8; 200];
            eth[12] = 0x08;
            // First 7 HW-CCMP frames stage directly into `tx_ba` (zero WmmTxQueue
            // bounce) without firing a single MPDU.
            for _ in 0..7 {
                tx.submit_staged_eth_for_vif(crate::lmac_mmio::VifId::Sta, &eth);
                assert!(tx.ampdu_in_flight.is_none());
                assert!(!tx.tx_slot.as_tx_slot().is_in_flight());
            }
            assert_eq!(tx.wmm_tx_queue.len(), 0);
            assert_eq!(tx.sta.tx_ba().pending_count(), 7);
            assert!(tx.ampdu_window_pre_staged());
            // Frame 8 reaches `ampdu_max_subframes` and launches a full 8-frame A-MPDU.
            tx.submit_staged_eth_for_vif(crate::lmac_mmio::VifId::Sta, &eth);
            assert_eq!(tx.ampdu_in_flight.map(|(cnt, _)| cnt), Some(8));
            assert_eq!(tx.wmm_tx_queue.len(), 0);
            assert!(!tx.ampdu_window_pre_staged());

            // Clear burst, re-activate TX BA, stage 1 solo frame, and verify `flush_tx_burst` sends it.
            tx.lmac.bus_mut().auto_tx_done = true;
            tx.cancel_pending_tx();
            let seq2 = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq2, 8);
            tx.submit_staged_eth_for_vif(crate::lmac_mmio::VifId::Sta, &eth);
            assert_eq!(tx.wmm_tx_queue.len(), 0);
            assert_eq!(tx.sta.tx_ba().pending_count(), 1);
            assert!(tx.ampdu_window_pre_staged());
            assert_eq!(tx.eth_tx_ok, 0);
        }
        drv_mut.flush_tx_burst();
        {
            let tx = drv_mut.controller.tx_mut();
            assert_eq!(tx.wmm_tx_queue.len(), 0);
            assert_eq!(tx.sta.tx_ba().pending_count(), 0);
            assert!(!tx.ampdu_window_pre_staged());
            assert_eq!(tx.eth_tx_ok, 1);
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: The test takes back the box that `into_raw` released.
        // SAFETY: `chain` comes from `Box::into_raw`, and nothing refers to it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_consume_tx_token_for_vif_zero_bounce_parity_and_tid_mismatch() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x91]))
            .expect("init_pinned");
        // JUSTIFICATION: The test must change fields of the pinned driver.
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        let bssid = [0x02, 0, 0, 0, 0, 0x92];
        let sta_mac = [0x02, 0, 0, 0, 0, 0x91];
        let mut eth = [0u8; 200];
        eth[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        for (i, b) in eth[14..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(5).wrapping_add(1);
        }
        let seq0 = {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta.force_open_connected_for_test(bssid);
            // JUSTIFICATION: The driver field needs a `&'static mut` chain.
            // SAFETY: `chain` comes from `Box::into_raw` and is freed only after clearing.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.sta.set_selected_ht_capable_for_test(true);
            tx.sta.set_ampdu_tx_enabled(true);
            tx.tx_adapt.begin_window(tx.sta.bssid());
            let _ = tx.tx_adapt.select_rate(WifiPhyRate::Mcs7Lgi, 0xFF);
            let seq = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq, 8);
            seq
        };

        // TID-0 frame writes directly into `tx_ba` with byte parity against
        // `eth_to_80211_data_hw_ccmp_tid` and zero `wmm_tx_queue` occupancy.
        let ret = drv_mut.controller.tx_cell().consume_tx_token_for_vif(
            crate::lmac_mmio::VifId::Sta,
            eth.len(),
            |buf| {
                buf.copy_from_slice(&eth);
                42usize
            },
        );
        assert_eq!(ret, 42usize);
        {
            let tx = drv_mut.controller.tx_mut();
            assert_eq!(tx.wmm_tx_queue.len(), 0);
            assert_eq!(tx.sta.tx_ba().pending_count(), 1);
            let mut slices = [&[][..]; 2];
            assert_eq!(tx.sta.tx_ba().pending_slices_into(&mut slices), 1);
            let mut expected = [0u8; crate::ampdu_tx::TX_BA_MAX_MPDU];
            let expected_len = crate::frames_80211::eth_to_80211_data_hw_ccmp_tid(
                &mut expected,
                &eth,
                &bssid,
                &sta_mac,
                seq0,
                0,
                0,
                1,
            )
            .expect("eth_to_80211_data_hw_ccmp_tid");
            assert_eq!(slices[0], &expected[..expected_len]);
        }

        // Non-TID-0 (IPv4 DSCP EF 0xB8 -> TID 6) written at pre-offset bounces
        // cleanly via `on_tid_mismatch` without consuming a BA slot or sequence number.
        let mut vo = [0u8; 64];
        vo[12..14].copy_from_slice(&[0x08, 0x00]);
        vo[14] = 0x45;
        vo[15] = 0xB8;
        assert_eq!(classify_eth_wmm_tid(&vo), 6);
        drv_mut.controller.tx_cell().consume_tx_token_for_vif(
            crate::lmac_mmio::VifId::Sta,
            vo.len(),
            |buf| {
                buf.copy_from_slice(&vo);
            },
        );
        {
            let tx = drv_mut.controller.tx_mut();
            assert_eq!(tx.sta.tx_ba().pending_count(), 1);
            assert!(tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.current_tid_seq_num(0), (seq0 + 1) & 0x0FFF);
            assert_eq!(tx.wmm_tx_queue.len(), 0);
            assert!(tx.tx_slot.as_tx_slot().is_in_flight() || !tx.tx_pending_idle());
            tx.cancel_pending_tx();
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: The test takes back the box that `into_raw` released.
        // SAFETY: `chain` comes from `Box::into_raw`, and nothing refers to it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_ampdu_partial_ba_drains_holes_and_retry_accepts_same_ba_after_status5() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x83]))
            .expect("init_pinned");
        // JUSTIFICATION: The test must change fields of the pinned driver.
        // SAFETY: Test stays pinned inside `drv` and does not move it.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x84]);
            // JUSTIFICATION: The driver field needs a `&'static mut` chain.
            // SAFETY: `chain` comes from `Box::into_raw` and is freed only after clearing.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.sta.set_selected_ht_capable_for_test(true);
            tx.sta.set_ampdu_tx_enabled(true);
            tx.tx_adapt.begin_window(tx.sta.bssid());
            let _ = tx.tx_adapt.select_rate(WifiPhyRate::Mcs7Lgi, 0xFF);
            let seq = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq, 8);

            let mut eth = [0u8; 200];
            eth[12] = 0x08;
            // Submit 10 frames: 8 fire immediately as A-MPDU, 2 wait in `wmm_tx_queue`.
            for _ in 0..10 {
                tx.submit_staged_eth_for_vif(crate::lmac_mmio::VifId::Sta, &eth);
            }
            assert_eq!(tx.ampdu_in_flight.map(|(cnt, _)| cnt), Some(8));
            assert_eq!(tx.wmm_tx_queue.len(), 2);

            // Partial BA acks leading 6 subframes (0x3F), leaving 2 holes (`seq+6, seq+7`).
            tx.lmac
                .bus_mut()
                .write_reg(crate::regs::tx_ba_tid_ssn_reg(AcVo), u32::from(seq));
            tx.lmac
                .bus_mut()
                .write_reg(crate::regs::tx_ba_bitmap_lo_reg(AcVo), 0x3F);
            tx.lmac
                .bus_mut()
                .write_reg(crate::regs::tx_ba_bitmap_hi_reg(AcVo), 0x00);
            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 0);
            tx.poll_ampdu_in_flight();

            // Holes retransmit as a compact 2-subframe burst while queued frames wait.
            assert_eq!(tx.wmm_tx_queue.len(), 2);
            assert_eq!(tx.ampdu_in_flight.map(|(cnt, _)| cnt), Some(2));
            assert_eq!(tx.ampdu_partial_ba, 1);

            // Attempt 1 fails with status 5 while hardware already latches advancing SSN = seq + 8.
            let next_ssn = (seq + 8) & 0x0FFF;
            tx.lmac
                .bus_mut()
                .write_reg(crate::regs::tx_ba_tid_ssn_reg(AcVo), u32::from(next_ssn));
            tx.lmac
                .bus_mut()
                .write_reg(crate::regs::tx_ba_bitmap_lo_reg(AcVo), 0x00);
            tx.lmac
                .bus_mut()
                .write_reg(crate::regs::tx_ba_bitmap_hi_reg(AcVo), 0x00);
            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 5);
            tx.poll_ampdu_in_flight();
            assert_eq!(tx.sta.tx_ba().pending_count(), 2);
            assert_eq!(tx.ampdu_burst_retries, 2);

            // Retry succeeds (status 0) with the exact same hardware latch -> must retire both!
            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 0);
            tx.poll_ampdu_in_flight();
            assert_eq!(tx.sta.tx_ba().pending_count(), 0);
            assert_eq!(tx.ampdu_hw_ba_miss, 0);
            assert_eq!(tx.ampdu_tx_ok, 1);

            tx.lmac.bus_mut().auto_tx_done = true;
            tx.cancel_pending_tx();
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: The test takes back the box that `into_raw` released.
        // SAFETY: `chain` comes from `Box::into_raw`, and nothing refers to it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_is_pure_ipv4_tcp_ack_and_full_wmm_queue_bypass() {
        use smoltcp::phy::Device as _;
        use smoltcp::time::Instant;

        fn build_ipv4_tcp(
            flags: u8,
            tcp_opt_len: usize,
            payload_len: usize,
            pad_to: usize,
        ) -> std::vec::Vec<u8> {
            let tcp_hdr_len = 20 + tcp_opt_len;
            let ip_total_len = 20 + tcp_hdr_len + payload_len;
            let total = (14 + ip_total_len).max(pad_to);
            let mut f = std::vec![0u8; total];
            f[12] = 0x08;
            f[13] = 0x00;
            f[14] = 0x45; // IPv4, IHL = 5 (20 B)
            f[16..18].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
            f[23] = 6; // TCP
            f[14 + 20 + 12] = ((tcp_hdr_len / 4) as u8) << 4;
            f[14 + 20 + 13] = flags;
            f
        }

        // 54-byte unpadded, 60-byte Ethernet-padded, and 66-byte TCP-timestamp ACKs match.
        let ack54 = build_ipv4_tcp(0x10, 0, 0, 54);
        let ack60 = build_ipv4_tcp(0x10, 0, 0, 60);
        let ack_ts = build_ipv4_tcp(0x10, 12, 0, 66);
        assert!(is_pure_ipv4_tcp_ack(&ack54));
        assert!(is_pure_ipv4_tcp_ack(&ack60));
        assert!(is_pure_ipv4_tcp_ack(&ack_ts));

        // SYN, FIN+ACK, PSH+ACK, payload data, ICMP, and ARP must NOT bypass Reply reserve.
        assert!(!is_pure_ipv4_tcp_ack(&build_ipv4_tcp(0x02, 0, 0, 60)));
        assert!(!is_pure_ipv4_tcp_ack(&build_ipv4_tcp(0x11, 0, 0, 60)));
        assert!(!is_pure_ipv4_tcp_ack(&build_ipv4_tcp(0x18, 0, 0, 60)));
        assert!(!is_pure_ipv4_tcp_ack(&build_ipv4_tcp(0x10, 0, 1, 60)));
        let mut icmp = build_ipv4_tcp(0x10, 0, 0, 60);
        icmp[23] = 1;
        assert!(!is_pure_ipv4_tcp_ack(&icmp));
        let mut arp = [0u8; 60];
        arp[12] = 0x08;
        arp[13] = 0x06;
        assert!(!is_pure_ipv4_tcp_ack(&arp));

        // Verify `receive()` pops a pure TCP ACK while `wmm_tx_queue` is 100% full,
        // and still holds back an ICMP frame until a Reply slot frees.
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x85]))
            .expect("init_pinned");
        // JUSTIFICATION: The test mutates pinned driver queues directly.
        // SAFETY: `drv` stays pinned for the entire test lifetime.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x86]);
            tx.ampdu_in_flight = Some((8, 0));
            for _ in 0..WMM_TX_QUEUE_CAP {
                let idx = tx.wmm_tx_queue.next_free_slot().expect("slot");
                tx.wmm_tx_queue
                    .push_slice_with_vif(idx, crate::lmac_mmio::VifId::Sta, &ack60);
            }
            assert!(!tx.has_eth_tx_place(EthTxOrigin::Reply));
        }
        assert!(drv_mut.controller.test_push_sta_rx_eth(&ack60));
        assert!(drv_mut.controller.test_push_sta_rx_eth(&icmp));
        // Head is pure TCP ACK -> MUST pop even while `wmm_tx_queue` is full!
        let (rx_tok, _tx_tok) = drv_mut
            .receive(Instant::from_millis(10))
            .expect("pure TCP ACK must bypass full WMM TX queue");
        smoltcp::phy::RxToken::consume(rx_tok, |buf| assert_eq!(buf.len(), ack60.len()));
        // Next head is ICMP -> MUST hold back while `Reply` reserve is full!
        assert!(drv_mut.receive(Instant::from_millis(10)).is_none());

        drv_mut.controller.tx_mut().lmac.bus_mut().auto_tx_done = true;
        drv_mut.controller.tx_mut().cancel_pending_tx();
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn ampdu_drain_fail_and_crypto_change_clear_prestaged_and_count_drops() {
        use crate::lmac_mmio::TxCrypto;
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x93]))
            .expect("init_pinned");
        // JUSTIFICATION: The test mutates fields of the pinned driver directly.
        // SAFETY: `drv` stays pinned on the heap and is not moved.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x94]);
            // JUSTIFICATION: The driver field requires a `&'static mut` chain pool.
            // SAFETY: `chain` comes from `Box::into_raw` and is freed only after clearing.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.sta.set_selected_ht_capable_for_test(true);
            tx.sta.set_ampdu_tx_enabled(true);
            tx.tx_adapt.begin_window(tx.sta.bssid());
            let _ = tx.tx_adapt.select_rate(WifiPhyRate::Mcs7Lgi, 0xFF);
            let seq = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq, 8);

            let mut eth = [0u8; 200];
            eth[12] = 0x08;
            for _ in 0..2 {
                tx.submit_staged_eth_for_vif(crate::lmac_mmio::VifId::Sta, &eth);
            }
            assert!(tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.tx_ba().pending_count(), 2);

            let fail_before = tx.pending_eth_tx_failures;
            tx.ampdu_tx_crypto = if tx.ampdu_tx_crypto == TxCrypto::SoftwareBypass {
                TxCrypto::None
            } else {
                TxCrypto::SoftwareBypass
            };
            assert!(!tx.try_flush_pre_staged_ampdu());
            assert!(!tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.tx_ba().pending_count(), 0);
            assert_eq!(tx.pending_eth_tx_failures, fail_before + 2);

            let seq2 = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq2, 8);
            for _ in 0..2 {
                tx.submit_staged_eth_for_vif(crate::lmac_mmio::VifId::Sta, &eth);
            }
            assert!(tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.tx_ba().pending_count(), 2);

            let drain_fail_before = tx.pending_eth_tx_failures;
            let drain_cnt_before = tx.ampdu_drain_fail;
            tx.lmac.bus_mut().set_reg(
                crate::regs::MAC_CLK_RST_REG,
                crate::regs::MAC_CLK_RST_BIT_TX_ACTIVE,
            );
            tx.ampdu_in_flight = Some((2, tx.now_ms));
            tx.now_ms = tx.now_ms.saturating_add(tx.ampdu_timeout_ms);
            tx.poll_ampdu_in_flight();

            assert!(!tx.ampdu_window_pre_staged());
            assert_eq!(tx.ampdu_drain_fail, drain_cnt_before + 1);
            assert_eq!(tx.sta.tx_ba().pending_count(), 0);
            assert_eq!(tx.pending_eth_tx_failures, drain_fail_before + 2);

            tx.lmac.bus_mut().set_reg(crate::regs::MAC_CLK_RST_REG, 0);
            tx.lmac.bus_mut().auto_tx_done = true;
            tx.cancel_pending_tx();
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: Reclaim the heap allocation released by `Box::into_raw`.
        // SAFETY: `chain` originated from `Box::into_raw`, and nothing references it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn prestaged_flush_with_busy_tx_slot_does_not_record_tx_drain_failed() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x95]))
            .expect("init_pinned");
        // JUSTIFICATION: The test mutates fields of the pinned driver directly.
        // SAFETY: `drv` stays pinned on the heap and is not moved.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0x96]);
            // JUSTIFICATION: The driver field requires a `&'static mut` chain pool.
            // SAFETY: `chain` comes from `Box::into_raw` and is freed only after clearing.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.sta.set_selected_ht_capable_for_test(true);
            tx.sta.set_ampdu_tx_enabled(true);
            tx.tx_adapt.begin_window(tx.sta.bssid());
            let _ = tx.tx_adapt.select_rate(WifiPhyRate::Mcs7Lgi, 0xFF);
            let seq = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq, 8);

            let mut eth = [0u8; 200];
            eth[12] = 0x08;
            for _ in 0..2 {
                tx.submit_staged_eth_for_vif(crate::lmac_mmio::VifId::Sta, &eth);
            }
            assert!(tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.tx_ba().pending_count(), 2);

            // JUSTIFICATION: Mark `tx_slot` in flight to simulate an active PM0 keepalive.
            // SAFETY: `drv` remains pinned on the heap and no DMA runs in host tests.
            let _ = unsafe { tx.tx_slot.as_tx_slot_mut().tx_prepare(&[0xAAu8; 24]) }
                .expect("tx_prepare");
            assert!(tx.tx_slot.as_tx_slot().is_in_flight());
            tx.last_sta_error = None;

            assert!(!tx.try_flush_pre_staged_ampdu());
            assert_ne!(
                tx.last_sta_error,
                Some(StaError::Hardware(LmacError::TxDrainFailed))
            );
            assert!(tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.tx_ba().pending_count(), 2);

            // JUSTIFICATION: Release the simulated in-flight slot before shutdown.
            // SAFETY: No hardware DMA owns `tx_slot` in host tests.
            unsafe {
                tx.tx_slot.as_tx_slot_mut().mark_completed();
            }
            tx.lmac.bus_mut().auto_tx_done = true;
            tx.cancel_pending_tx();
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: Reclaim the heap allocation released by `Box::into_raw`.
        // SAFETY: `chain` originated from `Box::into_raw`, and nothing references it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn quiesce_spi0_during_ht_burst_returns_immediately_when_tx_done_and_counts_timeout() {
        use crate::hal::{ChipLmacHal, Esp32Chip};
        use crate::regs::HwTxSlot::AcVo;

        const BASELINE_DRIVER_TX_STATE_SIZE: usize = 234_880;
        assert_eq!(
            core::mem::size_of::<DriverTxState<Esp32Chip, MockWifiMmioBus, DynamicWifiDma>>(),
            BASELINE_DRIVER_TX_STATE_SIZE,
            "ampdu_quiesce_timeouts must pack into an existing alignment hole with 0 B growth"
        );

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut drv = alloc_test_driver(bus);
        let _ = drv
            .as_mut()
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0xA1]))
            .expect("init_pinned");
        // JUSTIFICATION: The test mutates fields of the pinned driver directly.
        // SAFETY: `drv` stays pinned on the heap and is not moved.
        let drv_mut = unsafe { drv.as_mut().get_unchecked_mut() };
        let chain = std::boxed::Box::into_raw(std::boxed::Box::new(
            crate::dma_ring::AmpduChainPool::<8>::new(),
        ));
        {
            let tx = drv_mut.controller.tx_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.lmac
                .bus_mut()
                .set_reg(crate::regs::TX_DONE_STATUS_REG, 0);
            tx.lmac.bus_mut().set_reg(crate::regs::TX_ERR_STATUS_REG, 0);
            assert_eq!(tx.ampdu_quiesce_timeouts, 0);

            // Direct quiesce probe on TX_DONE, TX_ERR timeout/collision, IRQ latch, and timeout.
            assert!(!tx.lmac.quiesce_spi0_during_ht_burst(AcVo, 2_350, 240));

            tx.lmac.bus_mut().set_reg(
                crate::regs::TX_DONE_STATUS_REG,
                crate::regs::tx_done_slot_mask(AcVo),
            );
            assert!(tx.lmac.quiesce_spi0_during_ht_burst(AcVo, 2_350, 240));
            tx.lmac
                .bus_mut()
                .set_reg(crate::regs::TX_DONE_STATUS_REG, 0);

            tx.lmac.bus_mut().set_reg(
                crate::regs::TX_ERR_STATUS_REG,
                crate::regs::tx_timeout_slot_mask(AcVo),
            );
            assert!(tx.lmac.quiesce_spi0_during_ht_burst(AcVo, 2_350, 240));

            tx.lmac.bus_mut().set_reg(
                crate::regs::TX_ERR_STATUS_REG,
                crate::regs::tx_coll_slot_mask(AcVo),
            );
            assert!(tx.lmac.quiesce_spi0_during_ht_burst(AcVo, 2_350, 240));
            tx.lmac.bus_mut().set_reg(crate::regs::TX_ERR_STATUS_REG, 0);

            crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(AcVo, 0);
            assert!(tx.lmac.quiesce_spi0_during_ht_burst(AcVo, 2_350, 240));
            let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);

            tx.sta
                .force_open_connected_for_test([0x02, 0, 0, 0, 0, 0xA2]);
            // JUSTIFICATION: The driver field requires a `&'static mut` chain pool.
            // SAFETY: `chain` comes from `Box::into_raw` and is freed only after clearing.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.ampdu_tx_crypto = tx.sta.data_tx_crypto();
            tx.sta.tx_ba_mut().activate(0, 20, 8);
            for seq in 20..22 {
                let mut mpdu = [0x88u8; 256];
                mpdu[1] = 0x01;
                tx.sta.tx_ba_mut().queue_frame(seq, &mpdu).expect("queue");
            }
            tx.now_ms = 200;

            // Legacy (!rate.is_ht()) never increments ampdu_quiesce_timeouts.
            assert!(!tx.submit_pending_ampdu(WifiPhyRate::Rate54m, false));
            assert_eq!(tx.ampdu_quiesce_timeouts, 0);

            // Completed HT burst (auto_tx_done sets TX_DONE_STATUS_REG) stays at 0.
            tx.lmac.bus_mut().auto_tx_done = true;
            assert!(tx.submit_pending_ampdu(WifiPhyRate::Mcs7Lgi, false));
            assert_eq!(tx.ampdu_quiesce_timeouts, 0);

            // Reset TX slot + chain for an uncompleted HT burst.
            let _ = tx.lmac.poll_tx_slot_once(AcVo);
            tx.lmac
                .bus_mut()
                .set_reg(Esp32Chip::REG_MAP.tx_plcp0_trig_slots[AcVo.index()], 0);
            tx.lmac
                .bus_mut()
                .set_reg(crate::regs::TX_DONE_STATUS_REG, 0);
            tx.lmac.bus_mut().set_reg(crate::regs::TX_ERR_STATUS_REG, 0);
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.ampdu_in_flight = None;
            if let Some(ampdu_chain) = tx.ampdu_chain.as_mut() {
                // JUSTIFICATION: Clear host-test in-flight marker before next burst.
                // SAFETY: No hardware DMA owns `ampdu_chain` in host tests.
                unsafe {
                    ampdu_chain.mark_completed();
                }
            }

            // Uncompleted 2-subframe HT burst (< 3 subframes) skips quiesce.
            assert!(tx.submit_pending_ampdu(WifiPhyRate::Mcs7Lgi, false));
            assert_eq!(tx.ampdu_quiesce_timeouts, 0);

            // Reset TX slot + chain and add a 3rd subframe for MCS4 vs MCS7 checks.
            let mut mpdu = [0x88u8; 256];
            mpdu[1] = 0x01;
            tx.sta.tx_ba_mut().queue_frame(22, &mpdu).expect("queue");
            for (rate, expected_timeouts) in [(WifiPhyRate::Mcs4Lgi, 0), (WifiPhyRate::Mcs7Lgi, 1)]
            {
                let _ = tx.lmac.poll_tx_slot_once(AcVo);
                tx.lmac
                    .bus_mut()
                    .set_reg(Esp32Chip::REG_MAP.tx_plcp0_trig_slots[AcVo.index()], 0);
                tx.lmac
                    .bus_mut()
                    .set_reg(crate::regs::TX_DONE_STATUS_REG, 0);
                tx.lmac.bus_mut().set_reg(crate::regs::TX_ERR_STATUS_REG, 0);
                tx.lmac.bus_mut().auto_tx_done = false;
                tx.ampdu_in_flight = None;
                if let Some(ampdu_chain) = tx.ampdu_chain.as_mut() {
                    // JUSTIFICATION: Clear host-test in-flight marker before next burst.
                    // SAFETY: No hardware DMA owns `ampdu_chain` in host tests.
                    unsafe {
                        ampdu_chain.mark_completed();
                    }
                }
                assert!(tx.submit_pending_ampdu(rate, false));
                assert_eq!(tx.ampdu_quiesce_timeouts, expected_timeouts);
            }

            tx.lmac.bus_mut().auto_tx_done = true;
            tx.cancel_pending_tx();
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: Reclaim the heap allocation released by `Box::into_raw`.
        // SAFETY: `chain` originated from `Box::into_raw`, and nothing references it now.
        drop(unsafe { std::boxed::Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();
        drv_mut.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn ht_ampdu_quiesce_wait_us_gates_mcs5_subframes_and_margin() {
        let non_ht = [
            WifiPhyRate::Rate1mL,
            WifiPhyRate::Rate11mS,
            WifiPhyRate::Rate6m,
            WifiPhyRate::Rate54m,
        ];
        for rate in non_ht {
            assert_eq!(ht_ampdu_quiesce_wait_us(rate, 4, 1_530), None);
        }

        let low_ht = [
            WifiPhyRate::Mcs0Lgi,
            WifiPhyRate::Mcs1Lgi,
            WifiPhyRate::Mcs2Lgi,
            WifiPhyRate::Mcs3Lgi,
            WifiPhyRate::Mcs4Lgi,
            WifiPhyRate::Mcs0Sgi,
            WifiPhyRate::Mcs1Sgi,
            WifiPhyRate::Mcs2Sgi,
            WifiPhyRate::Mcs3Sgi,
            WifiPhyRate::Mcs4Sgi,
        ];
        for rate in low_ht {
            for cnt in [0u8, 2, 3, 8] {
                assert_eq!(ht_ampdu_quiesce_wait_us(rate, cnt, 1_530), None);
            }
        }

        let high_ht = [
            WifiPhyRate::Mcs5Lgi,
            WifiPhyRate::Mcs6Lgi,
            WifiPhyRate::Mcs7Lgi,
            WifiPhyRate::Mcs5Sgi,
            WifiPhyRate::Mcs6Sgi,
            WifiPhyRate::Mcs7Sgi,
        ];
        for rate in high_ht {
            for cnt in [0u8, 1, 2] {
                assert_eq!(ht_ampdu_quiesce_wait_us(rate, cnt, 1_530), None);
            }
            for cnt in [3u8, 4, 8] {
                assert_eq!(ht_ampdu_quiesce_wait_us(rate, cnt, 0), Some(450));
                assert_eq!(ht_ampdu_quiesce_wait_us(rate, cnt, 1_530), Some(1_980));
                assert_eq!(ht_ampdu_quiesce_wait_us(rate, cnt, 1_900), Some(2_350));
                assert_eq!(ht_ampdu_quiesce_wait_us(rate, cnt, 2_500), Some(2_350));
            }
        }
    }
}
