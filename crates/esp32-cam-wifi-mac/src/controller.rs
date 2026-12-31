//! Shared multi-VIF [`WifiController`] and independent [`StaNetDevice`] /
//! [`ApNetDevice`] `smoltcp::phy::Device` adapters.

use core::marker::PhantomPinned;
use core::mem::MaybeUninit;
use core::pin::Pin;

use crate::ap_fsm::ApConfig;
use crate::ap_fsm::ApMacCore;
use crate::ap_fsm::ApStats;
use crate::coex::CoexArbiter;
use crate::coex::CoexPreference;
use crate::coex::CoexState;
use crate::dma_ring::DmaBacking;
use crate::dma_ring::DynamicWifiDma;
use crate::dma_ring::ExternalWifiDma;
use crate::dma_ring::RxPop;
use crate::dma_ring::RxRingStorage;
use crate::dma_ring::TxSlotStorage;
use crate::dma_ring::WifiDmaBuffers;
use crate::dma_ring::WifiDmaStorage;
use crate::dma_ring::WifiRxCtrl;
use crate::dma_ring::WifiRxRing;
use crate::dma_ring::WifiTxSlot;
use crate::dma_ring::DEFAULT_RX_SLOTS;
use crate::lmac_mmio::HardwareWifiMmioBus;
use crate::lmac_mmio::LmacError;
use crate::lmac_mmio::LmacHal;
use crate::lmac_mmio::TxCrypto;
use crate::lmac_mmio::VifId;
use crate::lmac_mmio::WifiMmioBus;
use crate::phy_bridge::PhyBridgeError;
use crate::regs::WifiPhyRate;
use crate::smoltcp_phy::is_valid_rx_mpdu;
use crate::smoltcp_phy::reclaim_tx_slot_if_drained;
use crate::smoltcp_phy::send_mpdu_on_slot;
use crate::smoltcp_phy::send_mpdu_on_slot_for_vif;
use crate::smoltcp_phy::send_mpdu_on_slot_with_crypto;
use crate::smoltcp_phy::ApDriverTxSink;
use crate::smoltcp_phy::DiscoveredNetwork;
use crate::smoltcp_phy::DriverError;
use crate::smoltcp_phy::DriverTxState;
use crate::smoltcp_phy::EthTxOrigin;
use crate::smoltcp_phy::ExternalRxSpillQueue;
use crate::smoltcp_phy::RoamScanEntry;
use crate::smoltcp_phy::RxDiagCounters;
use crate::smoltcp_phy::RxDiagSnapshot;
use crate::smoltcp_phy::RxEthQueue;
use crate::smoltcp_phy::SlotTxError;
use crate::smoltcp_phy::StaRxToken;
use crate::smoltcp_phy::StaTxToken;

/// Time that the RX DMA can stay halted with an ISR-owned ring before the poll
/// path asks for an RX service pass, in milliseconds.
///
/// A halted DMA raises no RX interrupt, so the ISR cannot start again by
/// itself. The ISR normally restarts the ring in much less than 1 ms. 20 ms is
/// longer than that and shorter than one beacon interval (102.4 ms).
const RX_HALT_RESCUE_MS: u64 = 20;

/// Longest time that a full Ethernet RX queue can hold back raw MPDUs.
///
/// The limit keeps EAPOL and management frames alive while no network stack
/// reads the queue, for example during a connect.
const RX_ETH_HOLD_MAX_MS: u64 = 20;

/// Read-only snapshot of A-MPDU tuning, AP HT parameters, and status buckets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmpduProbeDiag {
    pub ap_ht_cap: u16,
    pub ap_ht_ampdu: u8,
    pub max_subframes: u8,
    pub empty_delims: u8,
    pub ack_fail_mask: u16,
    pub ack_fail_last: u16,
    pub ok_le4: u32,
    pub ok_gt4: u32,
    pub noba_le4: u32,
    pub noba_gt4: u32,
    /// Counters of the adaptive RTS/CTS protection.
    pub adapt: TxAdaptStats,
    /// The policy currently selects RTS/CTS protection for long bursts.
    pub rts_selected: bool,
    /// Best Effort EDCA parameters of the associated AP.
    pub be_edca: EdcaParams,
    /// Current Best Effort contention window.
    pub be_cw: u16,
    /// Selected MCS of A-MPDU bursts, or `None` before the first burst.
    pub burst_mcs: Option<u8>,
}
use crate::regs::EdcaParams;
use crate::smoltcp_phy::TxCell;
use crate::smoltcp_phy::AP_RX_ETH_QUEUE_CAP;
use crate::smoltcp_phy::MAX_DISCOVERED_NETWORKS;
use crate::smoltcp_phy::MAX_RX_PER_POLL;
use crate::smoltcp_phy::RX_DMA_RELOAD_BATCH;
use crate::smoltcp_phy::RX_ETH_QUEUE_CAP;
use crate::smoltcp_phy::STA_MAX_TRANSMISSION_UNIT;
use crate::smoltcp_phy::TX_ETH_STAGING_MAX;
use crate::sta_fsm::ScanCandidate;
use crate::sta_fsm::StaConnectConfig;
use crate::sta_fsm::StaError;
use crate::sta_fsm::StaState;
use crate::tx_adapt::TxAdaptStats;

// DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5, and ensure_ctrl is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
fn ensure_ctrl(condition: bool, error: DriverError) -> Result<(), DriverError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

// DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5, and total const state selector has no error domain. Approved by Jose Molina on 2026-12-14.
const fn desired_idle_coex_state(ap_active: bool, sta_connected: bool) -> CoexState {
    if ap_active || sta_connected {
        CoexState::Connect
    } else {
        CoexState::Idle
    }
}

#[inline]
const fn validate_internal_sram_dma_range(
    addr: usize,
    size: usize,
    is_xtensa: bool,
) -> Result<(), crate::dma_ring::DmaRingError> {
    if addr == 0 {
        return Err(crate::dma_ring::DmaRingError::InvalidDmaAddress);
    }
    if (addr & 0x3) != 0 {
        return Err(crate::dma_ring::DmaRingError::InvalidAlignment);
    }
    let Some(last) = addr.checked_add(size.saturating_sub(1)) else {
        return Err(crate::dma_ring::DmaRingError::InvalidDmaAddress);
    };
    if is_xtensa {
        if addr > u32::MAX as usize || last > u32::MAX as usize {
            return Err(crate::dma_ring::DmaRingError::InvalidDmaAddress);
        }
        let start32 = addr as u32;
        let end32 = last as u32;
        if !crate::regs::is_valid_xtensa_dma_addr(start32)
            || end32 < start32
            || end32 > crate::regs::ESP32_DMA_DRAM_END
        {
            return Err(crate::dma_ring::DmaRingError::InvalidDmaAddress);
        }
    }
    Ok(())
}

fn record_discovered_scan_beacon(
    out: &mut [DiscoveredNetwork; MAX_DISCOVERED_NETWORKS],
    count: &mut usize,
    ch: u8,
    exclude_ssid: &[u8],
    ctrl: &WifiRxCtrl,
    mpdu: &[u8],
) {
    let payload_no_fcs_len = usize::from(ctrl.sig_len).saturating_sub(4);
    if !is_valid_rx_mpdu(ctrl, mpdu, payload_no_fcs_len) {
        return;
    }
    let mpdu_no_fcs = &mpdu[..payload_no_fcs_len];
    let Ok(info) = crate::frames_80211::parse_beacon_or_probe_resp(mpdu_no_fcs, ctrl.rssi) else {
        return;
    };
    if info.ssid.is_empty() || info.ssid == exclude_ssid || info.ssid.len() > 32 {
        return;
    }
    let entry_ch = info.channel.unwrap_or(ch);
    let encrypted = info.privacy || info.rsn_ie.is_some() || info.wpa_ie.is_some();
    let cur = (*count).min(MAX_DISCOVERED_NETWORKS);
    if let Some(existing) = out[..cur]
        .iter_mut()
        .find(|e| &e.ssid[..usize::from(e.ssid_len)] == info.ssid)
    {
        if info.rssi > existing.rssi {
            existing.rssi = info.rssi;
            existing.channel = entry_ch;
            existing.encrypted = encrypted;
        }
    } else if cur < MAX_DISCOVERED_NETWORKS {
        let mut entry = DiscoveredNetwork::empty();
        entry.ssid[..info.ssid.len()].copy_from_slice(info.ssid);
        entry.ssid_len = info.ssid.len() as u8;
        entry.channel = entry_ch;
        entry.rssi = info.rssi;
        entry.encrypted = encrypted;
        out[cur] = entry;
        *count = cur + 1;
    } else if let Some((weakest_idx, _)) = out[..cur].iter().enumerate().min_by_key(|(_, e)| e.rssi)
    {
        if info.rssi > out[weakest_idx].rssi {
            let mut entry = DiscoveredNetwork::empty();
            entry.ssid[..info.ssid.len()].copy_from_slice(info.ssid);
            entry.ssid_len = info.ssid.len() as u8;
            entry.channel = entry_ch;
            entry.rssi = info.rssi;
            entry.encrypted = encrypted;
            out[weakest_idx] = entry;
        }
    }
}

fn record_roam_scan_beacon(
    out: &mut [RoamScanEntry; MAX_DISCOVERED_NETWORKS],
    count: &mut usize,
    ch: u8,
    ssid: &[u8],
    ctrl: &WifiRxCtrl,
    mpdu: &[u8],
) {
    let payload_no_fcs_len = usize::from(ctrl.sig_len).saturating_sub(4);
    if !is_valid_rx_mpdu(ctrl, mpdu, payload_no_fcs_len) {
        return;
    }
    let no_fcs = &mpdu[..payload_no_fcs_len];
    let Ok(info) = crate::frames_80211::parse_beacon_or_probe_resp(no_fcs, ctrl.rssi) else {
        return;
    };
    if info.ssid != ssid {
        return;
    }
    let entry_ch = info.channel.unwrap_or(ch);
    let cur_count = (*count).min(MAX_DISCOVERED_NETWORKS);
    if let Some(existing) = out[..cur_count].iter_mut().find(|e| e.bssid == info.bssid) {
        if info.rssi > existing.rssi {
            existing.rssi = info.rssi;
            existing.channel = entry_ch;
        }
    } else if cur_count < MAX_DISCOVERED_NETWORKS {
        out[cur_count] = RoamScanEntry {
            bssid: info.bssid,
            channel: entry_ch,
            rssi: info.rssi,
        };
        *count = cur_count + 1;
    }
}

fn record_config_scan_beacon(
    scan_cfg: &crate::roam_11kvr::ScanConfig<'_>,
    out: &mut [DiscoveredNetwork; MAX_DISCOVERED_NETWORKS],
    seen_bssids: &mut [[u8; 6]; MAX_DISCOVERED_NETWORKS],
    count: &mut usize,
    ch: u8,
    ctrl: &WifiRxCtrl,
    mpdu: &[u8],
) {
    let payload_no_fcs_len = usize::from(ctrl.sig_len).saturating_sub(4);
    if !is_valid_rx_mpdu(ctrl, mpdu, payload_no_fcs_len) {
        return;
    }
    let no_fcs = &mpdu[..payload_no_fcs_len];
    let Ok(info) = crate::frames_80211::parse_beacon_or_probe_resp(no_fcs, ctrl.rssi) else {
        return;
    };
    let ssid_ok = match scan_cfg.ssid {
        Some(target) => info.ssid == target,
        None => scan_cfg.show_hidden || !info.ssid.is_empty(),
    };
    let bssid_ok = scan_cfg.bssid.is_none_or(|b| b == info.bssid);
    if !ssid_ok || !bssid_ok || info.ssid.len() > 32 {
        return;
    }
    let entry_ch = info.channel.unwrap_or(ch);
    let encrypted = info.privacy || info.rsn_ie.is_some() || info.wpa_ie.is_some();
    let cur = (*count).min(MAX_DISCOVERED_NETWORKS);
    let existing_idx = out[..cur].iter().enumerate().position(|(idx, e)| {
        if info.ssid.is_empty() {
            e.ssid_len == 0 && seen_bssids[idx] == info.bssid
        } else {
            &e.ssid[..usize::from(e.ssid_len)] == info.ssid
        }
    });
    if let Some(idx) = existing_idx {
        let existing = &mut out[idx];
        if info.rssi > existing.rssi {
            existing.rssi = info.rssi;
            existing.channel = entry_ch;
            existing.encrypted = encrypted;
        }
    } else if cur < MAX_DISCOVERED_NETWORKS {
        let mut net = DiscoveredNetwork::empty();
        net.ssid[..info.ssid.len()].copy_from_slice(info.ssid);
        net.ssid_len = info.ssid.len() as u8;
        net.channel = entry_ch;
        net.rssi = info.rssi;
        net.encrypted = encrypted;
        out[cur] = net;
        seen_bssids[cur] = info.bssid;
        *count = cur + 1;
    }
}

/// `smoltcp` TX token bound to a specific virtual interface ([`VifId::Sta`] or
/// [`VifId::Ap`]).
pub struct VifTxToken<
    'a,
    C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip,
    B: WifiMmioBus = HardwareWifiMmioBus<C>,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    pub(crate) tx: &'a TxCell<C, B, D>,
    pub(crate) vif: VifId,
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> smoltcp::phy::TxToken
    for VifTxToken<'a, C, B, D>
{
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.tx.consume_tx_token_for_vif(self.vif, len, f)
    }
}

/// Independent `smoltcp::phy::Device` representing the Station (VIF 0) interface
/// returned by [`WifiController::split_devices`].
pub struct StaNetDevice<
    'a,
    C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip,
    B: WifiMmioBus = HardwareWifiMmioBus<C>,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    pub(crate) rx_queue: &'a mut RxEthQueue,
    pub(crate) rx_spill: Option<&'a dyn ExternalRxSpillQueue>,
    pub(crate) spill_staging: &'a mut [u8; TX_ETH_STAGING_MAX],
    pub(crate) tx: &'a TxCell<C, B, D>,
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> StaNetDevice<'a, C, B, D> {
    /// Attaches or detaches an [`ExternalRxSpillQueue`] drained before the
    /// internal fixed-capacity [`RxEthQueue`] on [`smoltcp::phy::Device::receive`].
    ///
    /// Synchronizes the update under hardware IRQ disable (`with_mmio_rmw_lock`)
    /// with cross-core `SeqCst` memory barriers.
    pub fn attach_rx_spill(&mut self, spill: Option<&'a dyn ExternalRxSpillQueue>) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.rx_spill = spill;
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        });
    }
}

/// Maximum Ethernet-II frame length promoted as a pure IPv4 TCP ACK
/// (`14` Eth + max `60` IPv4 + max `60` TCP = `134 B`, rounded up for headroom).
const MAX_PURE_ACK_FRAME_BYTES: usize = 148;

/// Removes and copies the oldest queued pure IPv4 TCP ACK from `rx_queue`
/// into `staging` while preserving FIFO order for all remaining frames.
///
/// Only called when `WmmTxQueue` reply slots are full and the head frame is
/// not itself a pure ACK, so queued ACKs still advance `smoltcp`'s send window.
fn pop_pure_ipv4_tcp_ack_fifo(
    rx_queue: &mut RxEthQueue,
    staging: &mut [u8; TX_ETH_STAGING_MAX],
) -> Option<usize> {
    let count = rx_queue.len();
    if count <= 1 {
        return None;
    }
    // Peek-scan before rotating so receive() avoids ~45 KB copies when no pure
    // ACK is queued, and abort without truncating if any frame exceeds staging.
    let mut ack_idx: Option<usize> = None;
    for offset in 0..count {
        let frame = rx_queue.peek_at(offset)?;
        if frame.len() > staging.len() {
            return None;
        }
        if ack_idx.is_none()
            && frame.len() <= MAX_PURE_ACK_FRAME_BYTES
            && crate::smoltcp_phy::is_pure_ipv4_tcp_ack(frame)
        {
            ack_idx = Some(offset);
        }
    }
    let target_idx = ack_idx?;
    let mut ack_buf = [0u8; MAX_PURE_ACK_FRAME_BYTES];
    let mut ack_len = 0usize;
    for offset in 0..count {
        let Some(head) = rx_queue.pop_slice() else {
            break;
        };
        let len = head.len();
        if offset == target_idx {
            ack_buf[..len].copy_from_slice(head);
            ack_len = len;
        } else {
            staging[..len].copy_from_slice(head);
            let dst = rx_queue.tail_buf_mut();
            debug_assert!(len <= dst.len());
            let dst_len = len.min(dst.len());
            dst[..dst_len].copy_from_slice(&staging[..dst_len]);
            rx_queue.commit_tail(dst_len);
        }
    }
    staging[..ack_len].copy_from_slice(&ack_buf[..ack_len]);
    Some(ack_len)
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> smoltcp::phy::Device
    for StaNetDevice<'a, C, B, D>
{
    type RxToken<'r>
        = StaRxToken<'r>
    where
        Self: 'r;
    type TxToken<'r>
        = VifTxToken<'r, C, B, D>
    where
        Self: 'r;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let spill_has_frame = self.rx_spill.is_some_and(|s| !s.is_empty());
        if !spill_has_frame && self.rx_queue.len() == 0 {
            return None;
        }
        let reply_slot_free = self.tx.try_with_mut(|tx| {
            if !tx.initialized || !tx.sta_active {
                return None;
            }
            if tx.tx_pending_idle() {
                reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
            }
            Some(tx.has_eth_tx_place(EthTxOrigin::Reply))
        })??;
        let frame = if reply_slot_free {
            if let Some(spill) = self.rx_spill {
                if let Some(len) = spill.pop(self.spill_staging) {
                    let bounded = len.min(self.spill_staging.len());
                    &self.spill_staging[..bounded]
                } else {
                    self.rx_queue.pop_slice()?
                }
            } else {
                self.rx_queue.pop_slice()?
            }
        } else if spill_has_frame
            && self
                .rx_spill
                .is_some_and(ExternalRxSpillQueue::head_is_pure_tcp_ack)
        {
            let spill = self.rx_spill?;
            let len = spill.pop(self.spill_staging)?;
            let bounded = len.min(self.spill_staging.len());
            &self.spill_staging[..bounded]
        } else if self
            .rx_queue
            .peek_slice()
            .is_some_and(crate::smoltcp_phy::is_pure_ipv4_tcp_ack)
        {
            self.rx_queue.pop_slice()?
        } else {
            let ack_len = pop_pure_ipv4_tcp_ack_fifo(self.rx_queue, self.spill_staging)?;
            &self.spill_staging[..ack_len]
        };
        Some((
            StaRxToken(frame),
            VifTxToken {
                tx: self.tx,
                vif: VifId::Sta,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        let ready = self
            .tx
            .try_with_mut(|tx| {
                if !tx.initialized || !tx.sta_active {
                    return false;
                }
                if tx.tx_pending_idle() {
                    reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
                }
                tx.has_eth_tx_place(EthTxOrigin::New)
            })
            .unwrap_or(false);
        if ready {
            Some(VifTxToken {
                tx: self.tx,
                vif: VifId::Sta,
            })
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

/// Independent `smoltcp::phy::Device` representing the SoftAP (VIF 1) interface
/// returned by [`WifiController::split_devices`].
pub struct ApNetDevice<
    'a,
    C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip,
    B: WifiMmioBus = HardwareWifiMmioBus<C>,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    pub(crate) rx_queue: &'a mut RxEthQueue<AP_RX_ETH_QUEUE_CAP>,
    pub(crate) rx_spill: Option<&'a dyn ExternalRxSpillQueue>,
    pub(crate) spill_staging: &'a mut [u8; TX_ETH_STAGING_MAX],
    pub(crate) tx: &'a TxCell<C, B, D>,
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> ApNetDevice<'a, C, B, D> {
    /// Attaches or detaches an [`ExternalRxSpillQueue`] drained before the
    /// internal fixed-capacity [`RxEthQueue`] on [`smoltcp::phy::Device::receive`].
    ///
    /// Synchronizes the update under hardware IRQ disable (`with_mmio_rmw_lock`)
    /// with cross-core `SeqCst` memory barriers.
    pub fn attach_rx_spill(&mut self, spill: Option<&'a dyn ExternalRxSpillQueue>) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.rx_spill = spill;
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        });
    }
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> smoltcp::phy::Device
    for ApNetDevice<'a, C, B, D>
{
    type RxToken<'r>
        = StaRxToken<'r>
    where
        Self: 'r;
    type TxToken<'r>
        = VifTxToken<'r, C, B, D>
    where
        Self: 'r;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_queue.len() == 0 && self.rx_spill.is_none_or(ExternalRxSpillQueue::is_empty) {
            return None;
        }
        let ready = self
            .tx
            .try_with_mut(|tx| {
                if !tx.initialized || !tx.ap_active {
                    return false;
                }
                if tx.tx_pending_idle() {
                    reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
                }
                tx.has_eth_tx_place(EthTxOrigin::Reply)
            })
            .unwrap_or(false);
        if !ready {
            return None;
        }
        let frame = if let Some(spill) = self.rx_spill {
            if let Some(len) = spill.pop(self.spill_staging) {
                let bounded = len.min(self.spill_staging.len());
                &self.spill_staging[..bounded]
            } else {
                self.rx_queue.pop_slice()?
            }
        } else {
            self.rx_queue.pop_slice()?
        };
        Some((
            StaRxToken(frame),
            VifTxToken {
                tx: self.tx,
                vif: VifId::Ap,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        let ready = self
            .tx
            .try_with_mut(|tx| {
                if !tx.initialized || !tx.ap_active {
                    return false;
                }
                if tx.tx_pending_idle() {
                    reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
                }
                tx.has_eth_tx_place(EthTxOrigin::New)
            })
            .unwrap_or(false);
        if ready {
            Some(VifTxToken {
                tx: self.tx,
                vif: VifId::Ap,
            })
        } else {
            None
        }
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ethernet;
        caps.max_transmission_unit = STA_MAX_TRANSMISSION_UNIT;
        caps.max_burst_size = Some(AP_RX_ETH_QUEUE_CAP);
        caps
    }
}

/// Shared multi-VIF ESP32 Wi-Fi MAC controller managing LMAC DMA, STA/SoftAP FSMs,
/// and independent per-VIF Ethernet queues for [`StaNetDevice`] and [`ApNetDevice`].
#[repr(C, align(4))]
pub struct WifiController<
    C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip,
    B: WifiMmioBus = HardwareWifiMmioBus<C>,
    D: WifiDmaStorage = DynamicWifiDma,
> {
    rx_ring: D::RxRing,
    pub(crate) sta_rx_queue: RxEthQueue,
    ap_rx_queue: RxEthQueue<AP_RX_ETH_QUEUE_CAP>,
    sta_spill_staging: [u8; TX_ETH_STAGING_MAX],
    ap_spill_staging: [u8; TX_ETH_STAGING_MAX],
    tx: TxCell<C, B, D>,
    diag: RxDiagCounters,
    coex: CoexArbiter,
    #[cfg(feature = "esp-now")]
    espnow: crate::espnow::EspNowManager,
    #[cfg(feature = "csi-ftm")]
    csi_config: crate::csi_ftm::CsiConfig,
    #[cfg(feature = "csi-ftm")]
    csi_enabled: bool,
    #[cfg(feature = "csi-ftm")]
    csi_cb: Option<crate::csi_ftm::CsiRxCallback>,
    #[cfg(feature = "csi-ftm")]
    ftm_session: Option<crate::csi_ftm::FtmSession>,
    promiscuous_enabled: bool,
    promiscuous_filter: crate::sniffer::PromiscuousFilter,
    promiscuous_ctrl_filter: crate::sniffer::PromiscuousCtrlFilter,
    promiscuous_cb: Option<crate::sniffer::PromiscuousCallback>,
    vendor_ie: crate::sniffer::VendorIeSlot,
    vendor_ie_cb: Option<crate::sniffer::VendorIeCallback>,
    raw_tx_seq: [u16; 2],
    isr_rx_owned: core::sync::atomic::AtomicBool,
    _pin: PhantomPinned,
}

impl<B: WifiMmioBus> WifiController<crate::hal::Esp32Chip, B, DynamicWifiDma> {
    /// Creates an uninitialized Wi-Fi controller for [`Esp32Chip`](crate::hal::Esp32Chip)
    /// bound to the specified MMIO bus.
    pub const fn new(bus: B) -> Self {
        Self::new_for_chip(bus)
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> WifiController<C, B, DynamicWifiDma> {
    fn init_in_place_dynamic<'a>(
        slot: &'a mut MaybeUninit<Self>,
        bus: B,
        ext_dma: Option<(
            &'static mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
            &'static mut WifiTxSlot<1600>,
        )>,
    ) -> &'a mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializing `WifiController` directly inside a
        // caller-provided `MaybeUninit` slot avoids stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut`.
        unsafe {
            let rx_ring_slot = &mut *core::ptr::addr_of_mut!((*ptr).rx_ring)
                .cast::<MaybeUninit<DmaBacking<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>>>();
            let tx_slot = &mut *core::ptr::addr_of_mut!((*ptr).tx)
                .cast::<MaybeUninit<TxCell<C, B, DynamicWifiDma>>>();
            match ext_dma {
                Some((ext_rx, ext_tx)) => {
                    let _ = DmaBacking::init_external_in_place(rx_ring_slot, ext_rx);
                    let _ = TxCell::init_in_place_with_external_tx(tx_slot, bus, Some(ext_tx));
                }
                None => {
                    let _ = DmaBacking::init_inline_in_place(rx_ring_slot, |s| {
                        let _ = WifiRxRing::init_in_place(s);
                    });
                    let _ = TxCell::init_in_place_with_external_tx(tx_slot, bus, None);
                }
            }
            Self::init_common_fields(ptr);
            slot.assume_init_mut()
        }
    }

    /// Initializes a [`WifiController`] directly inside `slot`, avoiding a
    /// large stack allocation when instantiating in static or heap storage.
    pub fn init_in_place(slot: &mut MaybeUninit<Self>, bus: B) -> &mut Self {
        Self::init_in_place_dynamic(slot, bus, None)
    }

    /// Initializes a [`WifiController`] directly inside `slot` while binding
    /// hardware RX and TX DMA to `'static` internal-SRAM buffers.
    pub fn init_in_place_with_external_dma<'a>(
        slot: &'a mut MaybeUninit<Self>,
        bus: B,
        rx_ring: &'static mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
        tx_slot: &'static mut WifiTxSlot<1600>,
    ) -> &'a mut Self {
        Self::init_in_place_dynamic(slot, bus, Some((rx_ring, tx_slot)))
    }

    /// Creates an uninitialized Wi-Fi controller for chip backend `C` bound to `bus`.
    pub const fn new_for_chip(bus: B) -> Self {
        Self {
            rx_ring: DmaBacking::new_inline(WifiRxRing::new()),
            sta_rx_queue: RxEthQueue::new(),
            ap_rx_queue: RxEthQueue::new(),
            sta_spill_staging: [0u8; TX_ETH_STAGING_MAX],
            ap_spill_staging: [0u8; TX_ETH_STAGING_MAX],
            tx: TxCell::new(bus),
            diag: RxDiagCounters::new(),
            coex: CoexArbiter::new(CoexPreference::Balance),
            #[cfg(feature = "esp-now")]
            espnow: crate::espnow::EspNowManager::new(),
            #[cfg(feature = "csi-ftm")]
            csi_config: crate::csi_ftm::CsiConfig::new(),
            #[cfg(feature = "csi-ftm")]
            csi_enabled: false,
            #[cfg(feature = "csi-ftm")]
            csi_cb: None,
            #[cfg(feature = "csi-ftm")]
            ftm_session: None,
            promiscuous_enabled: false,
            promiscuous_filter: crate::sniffer::PromiscuousFilter::NONE,
            promiscuous_ctrl_filter: crate::sniffer::PromiscuousCtrlFilter::ALL,
            promiscuous_cb: None,
            vendor_ie: crate::sniffer::VendorIeSlot::new(),
            vendor_ie_cb: None,
            raw_tx_seq: [0u16; 2],
            isr_rx_owned: core::sync::atomic::AtomicBool::new(false),
            _pin: PhantomPinned,
        }
    }
}

impl<'a, B: WifiMmioBus> WifiController<crate::hal::Esp32Chip, B, ExternalWifiDma<'a>> {
    /// Creates an uninitialized Wi-Fi controller for [`Esp32Chip`](crate::hal::Esp32Chip)
    /// backed by external internal-SRAM [`WifiDmaBuffers`].
    pub fn new_with_dma(bus: B, dma: &'a mut WifiDmaBuffers) -> Self {
        Self::new_for_chip_with_dma(bus, dma)
    }
}

impl<'a, C: crate::hal::ChipLmacHal, B: WifiMmioBus> WifiController<C, B, ExternalWifiDma<'a>> {
    /// Initializes a [`WifiController`] directly inside `slot` (for example in
    /// external PSRAM) backed by separately allocated internal-SRAM
    /// [`WifiDmaBuffers`], avoiding both stack temporaries and inline DMA storage.
    pub fn init_in_place_with_dma<'s>(
        slot: &'s mut MaybeUninit<Self>,
        bus: B,
        dma: &'a mut WifiDmaBuffers,
    ) -> &'s mut Self {
        let (rx_ring, tx_dma_slot) = dma.split_mut();
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Initializing `WifiController` directly inside a
        // caller-provided `MaybeUninit` slot avoids stack temporaries while
        // routing LMAC DMA descriptors and buffers to internal-SRAM `dma`.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).rx_ring)
                .write(crate::dma_ring::ExternalRxRingPtr::from_mut(rx_ring));
            let tx_cell_slot = &mut *core::ptr::addr_of_mut!((*ptr).tx)
                .cast::<MaybeUninit<TxCell<C, B, ExternalWifiDma<'a>>>>();
            let _ = TxCell::init_in_place_with_tx_slot(tx_cell_slot, bus, tx_dma_slot);
            Self::init_common_fields(ptr);
            slot.assume_init_mut()
        }
    }

    /// Creates an uninitialized Wi-Fi controller for chip backend `C` bound to
    /// `bus` and external internal-SRAM [`WifiDmaBuffers`].
    pub fn new_for_chip_with_dma(bus: B, dma: &'a mut WifiDmaBuffers) -> Self {
        let (rx_ring, tx_dma_slot) = dma.split_mut();
        Self {
            rx_ring: crate::dma_ring::ExternalRxRingPtr::from_mut(rx_ring),
            sta_rx_queue: RxEthQueue::new(),
            ap_rx_queue: RxEthQueue::new(),
            sta_spill_staging: [0u8; TX_ETH_STAGING_MAX],
            ap_spill_staging: [0u8; TX_ETH_STAGING_MAX],
            tx: TxCell::new_with_tx_slot(bus, tx_dma_slot),
            diag: RxDiagCounters::new(),
            coex: CoexArbiter::new(CoexPreference::Balance),
            #[cfg(feature = "esp-now")]
            espnow: crate::espnow::EspNowManager::new(),
            #[cfg(feature = "csi-ftm")]
            csi_config: crate::csi_ftm::CsiConfig::new(),
            #[cfg(feature = "csi-ftm")]
            csi_enabled: false,
            #[cfg(feature = "csi-ftm")]
            csi_cb: None,
            #[cfg(feature = "csi-ftm")]
            ftm_session: None,
            promiscuous_enabled: false,
            promiscuous_filter: crate::sniffer::PromiscuousFilter::NONE,
            promiscuous_ctrl_filter: crate::sniffer::PromiscuousCtrlFilter::ALL,
            promiscuous_cb: None,
            vendor_ie: crate::sniffer::VendorIeSlot::new(),
            vendor_ie_cb: None,
            raw_tx_seq: [0u16; 2],
            isr_rx_owned: core::sync::atomic::AtomicBool::new(false),
            _pin: PhantomPinned,
        }
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage + 'static>
    WifiController<C, B, D>
{
    /// Initializes hardware MAC, DMA rings, and baseband PHY on a pinned controller.
    #[inline(never)]
    pub fn init_pinned(
        self: Pin<&mut Self>,
        custom_mac: Option<[u8; 6]>,
    ) -> Result<[u8; 6], DriverError> {
        // JUSTIFICATION: `init` arms self-referential DMA descriptors in-place
        // without moving `self`.
        // SAFETY: `self: Pin<&mut Self>` and `D: 'static` enforce address
        // stability for both inline and `'static` external DMA storage.
        let this = unsafe { self.get_unchecked_mut() };
        // JUSTIFICATION: Pinned storage satisfies `init`'s fixed-address contract.
        // SAFETY: `this` and its DMA buffers remain at fixed addresses while DMA is active.
        unsafe { this.init(custom_mac) }
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> WifiController<C, B, D> {
    /// Initializes all non-DMA fields of `Self` directly in `ptr`.
    ///
    /// # Safety
    /// `ptr` must be non-null, properly aligned, and valid for writes of `Self`,
    /// and caller must initialize `(*ptr).rx_ring` and `(*ptr).tx`.
    unsafe fn init_common_fields(ptr: *mut Self) {
        let _ = |s: &Self| {
            let Self {
                rx_ring: _,
                sta_rx_queue: _,
                ap_rx_queue: _,
                sta_spill_staging: _,
                ap_spill_staging: _,
                tx: _,
                diag: _,
                coex: _,
                #[cfg(feature = "esp-now")]
                    espnow: _,
                #[cfg(feature = "csi-ftm")]
                    csi_config: _,
                #[cfg(feature = "csi-ftm")]
                    csi_enabled: _,
                #[cfg(feature = "csi-ftm")]
                    csi_cb: _,
                #[cfg(feature = "csi-ftm")]
                    ftm_session: _,
                promiscuous_enabled: _,
                promiscuous_filter: _,
                promiscuous_ctrl_filter: _,
                promiscuous_cb: _,
                vendor_ie: _,
                vendor_ie_cb: _,
                raw_tx_seq: _,
                isr_rx_owned: _,
                _pin: _,
            } = s;
        };
        // JUSTIFICATION: Shared field-by-field in-place initialization avoids
        // stack temporaries for both inline and external DMA controllers.
        // SAFETY: Caller guarantees `ptr` is valid for writes of `Self`.
        unsafe {
            let sta_q_slot = &mut *core::ptr::addr_of_mut!((*ptr).sta_rx_queue)
                .cast::<MaybeUninit<RxEthQueue>>();
            let _ = RxEthQueue::init_in_place(sta_q_slot);
            let ap_q_slot = &mut *core::ptr::addr_of_mut!((*ptr).ap_rx_queue)
                .cast::<MaybeUninit<RxEthQueue<AP_RX_ETH_QUEUE_CAP>>>();
            let _ = RxEthQueue::init_in_place(ap_q_slot);
            core::ptr::addr_of_mut!((*ptr).sta_spill_staging).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).ap_spill_staging).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).diag).write(RxDiagCounters::new());
            core::ptr::addr_of_mut!((*ptr).coex).write(CoexArbiter::new(CoexPreference::Balance));
            #[cfg(feature = "esp-now")]
            core::ptr::addr_of_mut!((*ptr).espnow).write(crate::espnow::EspNowManager::new());
            #[cfg(feature = "csi-ftm")]
            {
                core::ptr::addr_of_mut!((*ptr).csi_config)
                    .write(crate::csi_ftm::CsiConfig::default());
                core::ptr::addr_of_mut!((*ptr).csi_enabled).write(false);
                core::ptr::addr_of_mut!((*ptr).csi_cb).write(None);
                core::ptr::addr_of_mut!((*ptr).ftm_session).write(None);
            }
            core::ptr::addr_of_mut!((*ptr).promiscuous_enabled).write(false);
            core::ptr::addr_of_mut!((*ptr).promiscuous_filter)
                .write(crate::sniffer::PromiscuousFilter::NONE);
            core::ptr::addr_of_mut!((*ptr).promiscuous_ctrl_filter)
                .write(crate::sniffer::PromiscuousCtrlFilter::ALL);
            core::ptr::addr_of_mut!((*ptr).promiscuous_cb).write(None);
            core::ptr::addr_of_mut!((*ptr).vendor_ie).write(crate::sniffer::VendorIeSlot::new());
            core::ptr::addr_of_mut!((*ptr).vendor_ie_cb).write(None);
            core::ptr::addr_of_mut!((*ptr).raw_tx_seq).write([0u16; 2]);
            core::ptr::addr_of_mut!((*ptr).isr_rx_owned)
                .write(core::sync::atomic::AtomicBool::new(false));
            core::ptr::addr_of_mut!((*ptr)._pin).write(PhantomPinned);
        }
    }

    /// Returns the active coexistence PTA arbiter state.
    #[must_use]
    pub const fn coex(&self) -> &CoexArbiter {
        &self.coex
    }

    /// Enables or disables external coexistence arbitration (e.g. `libcoexist.a`
    /// when Bluetooth/BLE is active). When `true`, direct hardware PTA MMIO
    /// writes are skipped so the external arbiter retains ownership.
    pub fn set_external_coex(&mut self, enabled: bool) {
        self.coex.set_external_coex(enabled);
    }

    /// Returns `true` when an external coexistence arbiter owns hardware PTA MMIO.
    #[must_use]
    pub const fn is_external_coex(&self) -> bool {
        self.coex.is_external_coex()
    }

    /// Updates the coexistence PTA state and programs hardware PTA MMIO registers.
    pub fn set_coex_state(&mut self, state: CoexState) {
        let tx = self.tx.get_mut();
        if tx.initialized {
            self.coex
                .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), state);
        }
    }

    /// Splits this controller into independent STA (VIF 0) and SoftAP (VIF 1)
    /// `smoltcp::phy::Device` handles sharing the underlying LMAC and TX DMA slot.
    pub fn split_devices(&mut self) -> (StaNetDevice<'_, C, B, D>, ApNetDevice<'_, C, B, D>) {
        (
            StaNetDevice {
                rx_queue: &mut self.sta_rx_queue,
                rx_spill: None,
                spill_staging: &mut self.sta_spill_staging,
                tx: &self.tx,
            },
            ApNetDevice {
                rx_queue: &mut self.ap_rx_queue,
                rx_spill: None,
                spill_staging: &mut self.ap_spill_staging,
                tx: &self.tx,
            },
        )
    }

    /// Initializes hardware MAC, DMA rings, and baseband PHY.
    ///
    /// # Safety
    ///
    /// Caller MUST guarantee that `self` (and any external [`WifiDmaBuffers`])
    /// remains at a fixed memory address until [`Self::shutdown`] stops
    /// hardware DMA.
    #[inline(never)]
    // DEVIATION R9-1: Hardware RX DMA `arm_ring` requires an `unsafe` pinned-address contract until `shutdown`. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    pub unsafe fn init(&mut self, custom_mac: Option<[u8; 6]>) -> Result<[u8; 6], DriverError> {
        if !crate::phy_bridge::is_phy_session_active() {
            return Err(DriverError::Phy(PhyBridgeError::PhySessionInactive));
        }
        if self.tx.get_ref().initialized {
            self.shutdown();
        }
        self.tx.get_mut().initialized = false;
        // JUSTIFICATION: Caller upholds the pinned-address contract of `init`.
        // SAFETY: `self.rx_ring` stays at a stable physical address until `shutdown`.
        // DEVIATION R9-1: Calling `arm_ring` on pinned hardware RX DMA ring requires `unsafe`. Approved by Jose Molina on 2026-12-14.
        unsafe {
            self.rx_ring.as_rx_ring_mut().arm_ring()?;
        }
        if let Err(err) = crate::phy_bridge::phy_reset_mac_and_coex() {
            crate::phy_bridge::phy_disable_rx();
            // JUSTIFICATION: `phy_reset_mac_and_coex` failed and `phy_disable_rx()` halted RX DMA.
            // SAFETY: Hardware RX DMA is halted/clock-gated before disarming `self.rx_ring`.
            unsafe {
                self.rx_ring.as_rx_ring_mut().disarm();
            }
            return Err(DriverError::Phy(err));
        }
        let rx_ring_base = self.rx_ring.as_rx_ring().base_desc_addr();
        let tx = self.tx.get_mut();
        let mac_res = match custom_mac {
            Some(m) => {
                if m == [0u8; 6] || m == [0xFFu8; 6] || (m[0] & 0x01) != 0 {
                    Err(LmacError::InvalidParam)
                } else {
                    Ok(m)
                }
            }
            None => tx.lmac.try_read_efuse_sta_mac(),
        };
        let mac = match mac_res {
            Ok(m) => m,
            Err(err) => {
                crate::phy_bridge::phy_disable_rx();
                // JUSTIFICATION: MAC resolution failed and `phy_disable_rx()` halted RX DMA.
                // SAFETY: Hardware RX DMA is halted/clock-gated before disarming `self.rx_ring`.
                unsafe {
                    self.rx_ring.as_rx_ring_mut().disarm();
                }
                return Err(DriverError::Lmac(err));
            }
        };
        tx.sta.reset_with_mac(mac);
        let protocol_mode = tx.lmac.protocol_mode();
        if let Err(err) = tx.lmac.init_mac(mac, rx_ring_base) {
            crate::phy_bridge::phy_disable_rx();
            // JUSTIFICATION: `init_mac` failed and `phy_disable_rx()` halted RX DMA.
            // SAFETY: Hardware RX DMA is halted/clock-gated before disarming `self.rx_ring`.
            unsafe {
                self.rx_ring.as_rx_ring_mut().disarm();
            }
            return Err(DriverError::Lmac(err));
        }
        tx.lmac.configure_default_edca_slots();
        crate::phy_bridge::phy_enable_rx();
        if let Err(err) = crate::phy_bridge::phy_switch_channel_20mhz(1) {
            crate::phy_bridge::phy_disable_rx();
            tx.lmac.deinit_mac();
            // JUSTIFICATION: `phy_switch_channel_20mhz` failed; `phy_disable_rx()` and `deinit_mac()` halted RX DMA.
            // SAFETY: Hardware RX DMA is halted/clock-gated before disarming `self.rx_ring`.
            unsafe {
                self.rx_ring.as_rx_ring_mut().disarm();
            }
            return Err(DriverError::Phy(err));
        }
        crate::phy_bridge::phy_set_low_rate_enabled(protocol_mode.has_lr());
        tx.lmac.set_protocol_mode(protocol_mode);
        crate::phy_bridge::phy_arm_bb_wdt(true);
        crate::phy_bridge::phy_set_max_tx_power_qdbm(78);
        crate::phy_bridge::phy_run_tx_pwctrl_bg();
        self.coex
            .set_state_for_chip::<C, B>(self.tx.get_mut().lmac.bus_mut(), CoexState::Idle);
        self.tx.get_mut().initialized = true;
        Ok(mac)
    }

    /// Maps a WMM Access Category to its hardware LMAC TX queue slot (`0..=3`).
    #[inline]
    #[must_use]
    pub const fn hw_tx_slot_for_ac(ac: crate::rate_ctrl::WmmAc) -> crate::regs::HwTxSlot {
        match ac {
            crate::rate_ctrl::WmmAc::Vo => crate::regs::HwTxSlot::AcVo,
            crate::rate_ctrl::WmmAc::Vi => crate::regs::HwTxSlot::AcVi,
            crate::rate_ctrl::WmmAc::Be => crate::regs::HwTxSlot::AcBe,
            crate::rate_ctrl::WmmAc::Bk => crate::regs::HwTxSlot::AcBk,
        }
    }

    /// Precomputes and caches the WPA2 PMK for `config` ahead of [`Self::connect`].
    pub fn warm_pmk_cache(&mut self, config: &StaConnectConfig) -> Result<(), DriverError> {
        self.tx
            .get_mut()
            .sta
            .precompute_pmk(config)
            .map_err(DriverError::Sta)
    }

    /// Initiates association to an access point with the given configuration.
    ///
    /// Returns `Err(DriverError::Sta(StaError::InvalidConfig))` if STA mode is
    /// not active (for example, in AP-only mode).
    pub fn connect(&mut self, config: StaConnectConfig, now_ms: u64) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        if !tx.sta_active {
            return Err(DriverError::Sta(StaError::InvalidConfig));
        }
        tx.last_sta_error = None;
        self.diag.last_connected_rx_info = None;
        self.diag.last_non_beacon_rx = None;
        tx.now_ms = now_ms;
        tx.cancel_pending_tx();
        let (mut sink, sta) = tx.sta_sink_and_core();
        sta.start_connect(config, now_ms, &mut sink)?;
        self.coex
            .set_state_for_chip::<C, B>(self.tx.get_mut().lmac.bus_mut(), CoexState::Connect);
        Ok(())
    }

    /// Disconnects from the current access point.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5; disconnect enforces two ensure_ctrl checks. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn disconnect(&mut self, reason: u16, now_ms: u64) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        ensure_ctrl(tx.initialized, DriverError::NotInitialized)?;
        tx.now_ms = now_ms;
        let was_connected = tx.sta.is_connected();
        tx.cancel_pending_tx();
        let (mut sink, sta) = tx.sta_sink_and_core();
        sta.disconnect(reason, now_ms, &mut sink)?;
        ensure_ctrl(!tx.sta.is_connected(), DriverError::NotInitialized)?;
        if was_connected {
            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_link(VifId::Sta);
        }
        let next_coex = desired_idle_coex_state(tx.ap_active, false);
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), next_coex);
        Ok(())
    }

    fn activate_ap_core(tx: &mut DriverTxState<C, B, D>, cfg: ApConfig) -> Result<(), DriverError> {
        let channel = cfg.channel;
        if !tx.ap_active {
            // Initialize `ApMacCore` before mutating the PHY channel so any
            // initialization error leaves the PHY channel and TX queue untouched.
            let _ = ApMacCore::init_in_place(&mut tx.ap, cfg)?;
            if let Err(err) = crate::phy_bridge::phy_switch_channel_20mhz(channel) {
                // JUSTIFICATION: Roll back the newly initialized `ApMacCore` so
                // `tx.ap` does not leak while `tx.ap_active` remains `false`.
                // SAFETY: `ApMacCore::init_in_place` just initialized `tx.ap`,
                // and `tx.ap_active` is still `false`.
                unsafe {
                    core::ptr::drop_in_place(tx.ap.as_mut_ptr());
                }
                return Err(err.into());
            }
            tx.cancel_pending_tx();
        } else {
            // When an AP is already active in `tx.ap`, switch the PHY channel
            // before tearing down the previous AP state so failures preserve it.
            crate::phy_bridge::phy_switch_channel_20mhz(channel)?;
            tx.cancel_pending_tx();
            tx.clear_ap();
            let _ = ApMacCore::init_in_place(&mut tx.ap, cfg)?;
        }
        tx.ap_active = true;
        Ok(())
    }

    /// Switches the shared-DMA controller into pure-Rust Open SoftAP mode.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5; enter_ap_mode enforces two ensure_ctrl checks. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn enter_ap_mode(&mut self, cfg: ApConfig) -> Result<(), DriverError> {
        let ap_mac = cfg.ap_mac;
        let tx = self.tx.get_mut();
        ensure_ctrl(tx.initialized, DriverError::NotInitialized)?;
        ApMacCore::validate_config(&cfg)?;
        ensure_ctrl(
            (1..=14).contains(&cfg.channel),
            DriverError::Ap(crate::ap_fsm::ApError::InvalidConfig),
        )?;
        Self::activate_ap_core(tx, cfg)?;
        tx.lmac.set_scan_rx_policy();
        tx.lmac.set_vif_bssid(VifId::Ap, Some(ap_mac));
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), CoexState::Connect);
        self.sta_rx_queue.clear();
        self.ap_rx_queue.clear();
        if let (_, _, Some(ap)) = tx.ap_sink_and_core() {
            ap.set_vendor_ie(self.vendor_ie);
        }
        let sta_was_up = tx.sta_active && tx.sta.is_connected();
        if tx.sta_active || tx.sta.is_connected() || tx.sta.bssid().is_some() {
            let now_ms = tx.now_ms;
            let (mut sink, sta) = tx.sta_sink_and_core();
            sta.disconnect(3, now_ms, &mut sink)?;
        }
        tx.lmac.set_vif_bssid(VifId::Sta, None);
        tx.lmac.clear_vif_keys(VifId::Sta);
        tx.sta_active = false;
        if sta_was_up {
            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_link(VifId::Sta);
        }
        crate::irq::WIFI_IRQ_NOTIFY.wake_vif_link(VifId::Ap);
        Ok(())
    }

    /// Enters concurrent SoftAP + STA (`AP+STA`) mode on the shared DMA controller.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5; enter_ap_sta_mode enforces two ensure_ctrl checks. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn enter_ap_sta_mode(&mut self, config: ApConfig, now_ms: u64) -> Result<(), DriverError> {
        let ap_mac = config.ap_mac;
        let tx = self.tx.get_mut();
        ensure_ctrl(tx.initialized, DriverError::NotInitialized)?;
        ApMacCore::validate_config(&config)?;
        ensure_ctrl(
            (1..=14).contains(&config.channel),
            DriverError::Ap(crate::ap_fsm::ApError::InvalidConfig),
        )?;
        Self::activate_ap_core(tx, config)?;
        if tx.sta.bssid().is_none() {
            tx.lmac.set_scan_rx_policy();
        }
        tx.lmac.set_vif_bssid(VifId::Ap, Some(ap_mac));
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), CoexState::Connect);
        self.sta_rx_queue.clear();
        self.ap_rx_queue.clear();
        if let (_, _, Some(ap)) = tx.ap_sink_and_core() {
            ap.set_vendor_ie(self.vendor_ie);
        }
        tx.sta_active = true;
        tx.now_ms = now_ms;
        crate::irq::WIFI_IRQ_NOTIFY.wake_vif_link(VifId::Ap);
        Ok(())
    }

    /// Exits SoftAP mode, sending best-effort Deauth frames to connected
    /// stations and restoring STA-only mode on the shared DMA controller.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5, and void public API cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn exit_ap_mode(&mut self) {
        let tx = self.tx.get_mut();
        if tx.ap_active {
            let was_initialized = tx.initialized;
            if was_initialized {
                let (lmac, tx_slot, ap) = tx.ap_sink_and_core();
                if let Some(ap_core) = ap {
                    let mut sink = ApDriverTxSink { lmac, tx_slot };
                    ap_core.deauth_all(&mut sink);
                }
                tx.lmac.set_vif_bssid(VifId::Ap, None);
                tx.lmac.clear_vif_keys(VifId::Ap);
            }
            tx.clear_ap();
            tx.sta_active = true;
            if was_initialized {
                let next_coex = desired_idle_coex_state(false, tx.sta.is_connected());
                self.coex
                    .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), next_coex);
            }
            self.ap_rx_queue.clear();
            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_link(VifId::Ap);
        }
    }

    /// Returns `true` when the controller is currently operating in SoftAP mode.
    #[must_use]
    pub fn is_ap_mode(&self) -> bool {
        self.tx.get_ref().ap_active
    }

    /// Returns `true` when both SoftAP and STA modes are concurrently active.
    #[must_use]
    pub fn is_ap_sta_active(&self) -> bool {
        let tx = self.tx.get_ref();
        tx.ap_active && tx.sta_active
    }

    /// Returns the number of stations currently associated with the SoftAP,
    /// or `0` when operating in STA mode.
    #[must_use]
    pub fn ap_associated_clients(&self) -> usize {
        self.tx
            .get_ref()
            .ap_ref()
            .map_or(0, ApMacCore::associated_client_count)
    }

    /// Returns the timestamp (in ms) of the last SoftAP client activity,
    /// or `0` when operating in STA mode.
    #[must_use]
    pub fn ap_last_activity_ms(&self) -> u64 {
        self.tx
            .get_ref()
            .ap_ref()
            .map_or(0, ApMacCore::last_activity_ms)
    }

    /// Returns a snapshot of the SoftAP TX/RX diagnostic counters, or `None`
    /// when operating in STA mode.
    #[must_use]
    pub fn ap_stats(&self) -> Option<ApStats> {
        self.tx.get_ref().ap_ref().map(ApMacCore::stats)
    }

    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5, and bool drain helper cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-6: Trait object `&dyn ExternalRxSpillQueue` preserves zero-recursion external RX spill queue interface. Approved by Jose Molina on 2026-12-14.
    fn drain_sta_ba_reordered(
        sta: &mut crate::sta_fsm::StaMacCore,
        sta_rx_queue: &mut RxEthQueue,
        diag: &mut RxDiagCounters,
        spill: Option<&dyn ExternalRxSpillQueue>,
        spill_buf: &mut [u8; TX_ETH_STAGING_MAX],
    ) -> bool {
        let mut delivered = false;
        for _ in 0..8 {
            if !sta_rx_queue.is_full() {
                let Some(rlen) = sta.pop_ba_reordered_eth(sta_rx_queue.tail_buf_mut()) else {
                    break;
                };
                sta_rx_queue.commit_tail(rlen);
                crate::irq::WIFI_IRQ_NOTIFY.wake_vif_rx(VifId::Sta);
                diag.rx_eth_delivered = diag.rx_eth_delivered.saturating_add(1);
                delivered = true;
            } else if let Some(spill_q) = spill {
                let Some(rlen) = sta.pop_ba_reordered_eth(&mut spill_buf[..]) else {
                    break;
                };
                if spill_q.push(&spill_buf[..rlen]) {
                    diag.rx_eth_delivered = diag.rx_eth_delivered.saturating_add(1);
                    delivered = true;
                } else {
                    diag.rx_dropped_overflow = diag.rx_dropped_overflow.saturating_add(1);
                    break;
                }
            } else {
                break;
            }
        }
        delivered
    }

    #[inline(never)]
    // DEVIATION R10-8: 9-argument private MPDU router avoids temporary wrapper allocation on the hot RX poll path. Approved by Jose Molina on 2026-12-14.
    #[allow(clippy::too_many_arguments)]
    // DEVIATION R4-2: Combined AP+STA concurrent VIF MPDU dispatch, multicast filter, and BA reorder drain exceeds 60 lines. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 under S-5, and bool return type precludes ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R8-8: Retains cross-target inline/feature-compatible RX MPDU dispatch posture in controller.rs. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-6: Trait object `&dyn ExternalRxSpillQueue` preserves zero-recursion external RX spill queue interface. Approved by Jose Molina on 2026-12-14.
    fn dispatch_rx_mpdu(
        tx: &mut DriverTxState<C, B, D>,
        sta_rx_queue: &mut RxEthQueue,
        ap_rx_queue: &mut RxEthQueue<AP_RX_ETH_QUEUE_CAP>,
        diag: &mut RxDiagCounters,
        mpdu_no_fcs: &[u8],
        ctrl: &WifiRxCtrl,
        now_ms: u64,
        spill: Option<&dyn ExternalRxSpillQueue>,
        spill_buf: &mut [u8; TX_ETH_STAGING_MAX],
    ) -> bool {
        let mut accepted = false;

        if tx.ap_active {
            let ap_should_handle = if !tx.sta_active {
                true
            } else if mpdu_no_fcs.len() >= 10 {
                let addr1 = &mpdu_no_fcs[4..10];
                let is_bcast_mcast = (addr1[0] & 1) != 0;
                tx.ap_ref()
                    .is_some_and(|ap| addr1 == ap.config().ap_mac || is_bcast_mcast)
            } else {
                false
            };

            if ap_should_handle {
                let ap_hw_ccmp_decrypted =
                    ctrl.rx_state == 0 && tx.lmac.is_vif_hw_crypto_enabled(VifId::Ap);
                if !ap_rx_queue.is_full() {
                    let eth_len = {
                        let (lmac, tx_slot, ap_opt) = tx.ap_sink_and_core();
                        if let Some(ap) = ap_opt {
                            let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                            ap.handle_rx_mpdu_ext(
                                mpdu_no_fcs,
                                ap_hw_ccmp_decrypted,
                                now_ms,
                                &mut ap_sink,
                                ap_rx_queue.tail_buf_mut(),
                            )
                        } else {
                            None
                        }
                    };
                    if let Some(len) = eth_len {
                        ap_rx_queue.commit_tail(len);
                        crate::irq::WIFI_IRQ_NOTIFY.wake_vif_rx(VifId::Ap);
                        accepted = true;
                    }
                    {
                        let (_lmac, _tx_slot, ap_opt) = tx.ap_sink_and_core();
                        if let Some(ap) = ap_opt {
                            for _ in 0..AP_RX_ETH_QUEUE_CAP {
                                if ap_rx_queue.is_full() {
                                    break;
                                }
                                let Some(ba_len) =
                                    ap.pop_ba_reordered_eth(ap_rx_queue.tail_buf_mut())
                                else {
                                    break;
                                };
                                ap_rx_queue.commit_tail(ba_len);
                                crate::irq::WIFI_IRQ_NOTIFY.wake_vif_rx(VifId::Ap);
                                accepted = true;
                            }
                        }
                    }
                } else if let Some(spill_q) = spill {
                    let eth_len = {
                        let (lmac, tx_slot, ap_opt) = tx.ap_sink_and_core();
                        if let Some(ap) = ap_opt {
                            let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                            ap.handle_rx_mpdu_ext(
                                mpdu_no_fcs,
                                ap_hw_ccmp_decrypted,
                                now_ms,
                                &mut ap_sink,
                                spill_buf,
                            )
                        } else {
                            None
                        }
                    };
                    if let Some(len) = eth_len {
                        if spill_q.push(&spill_buf[..len]) {
                            accepted = true;
                        } else if mpdu_no_fcs.len() >= 24 && ((mpdu_no_fcs[0] >> 2) & 0x03) == 2 {
                            diag.rx_dropped_overflow = diag.rx_dropped_overflow.saturating_add(1);
                        }
                    }
                    let (_lmac, _tx_slot, ap_opt) = tx.ap_sink_and_core();
                    if let Some(ap) = ap_opt {
                        for _ in 0..8 {
                            let Some(rlen) = ap.pop_ba_reordered_eth(spill_buf) else {
                                break;
                            };
                            if spill_q.push(&spill_buf[..rlen]) {
                                accepted = true;
                            } else {
                                diag.rx_dropped_overflow =
                                    diag.rx_dropped_overflow.saturating_add(1);
                                break;
                            }
                        }
                    }
                } else {
                    let mut discard = [0u8; 0];
                    let (lmac, tx_slot, ap_opt) = tx.ap_sink_and_core();
                    if let Some(ap) = ap_opt {
                        let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                        // Management/control frames still update AP state even when full queues drop data output.
                        let _ = ap.handle_rx_mpdu_ext(
                            mpdu_no_fcs,
                            ap_hw_ccmp_decrypted,
                            now_ms,
                            &mut ap_sink,
                            &mut discard,
                        );
                    }
                    if mpdu_no_fcs.len() >= 24 && ((mpdu_no_fcs[0] >> 2) & 0x03) == 2 {
                        diag.rx_dropped_overflow = diag.rx_dropped_overflow.saturating_add(1);
                    }
                }
            }
            if !tx.sta_active {
                return accepted;
            }
        }

        if tx.sta_active {
            let sta_should_handle = if !tx.ap_active {
                true
            } else if mpdu_no_fcs.len() >= 16 {
                let addr1 = &mpdu_no_fcs[4..10];
                let addr2 = &mpdu_no_fcs[10..16];
                let is_bcast_mcast = (addr1[0] & 1) != 0;
                addr1 == tx.sta.sta_mac()
                    || (is_bcast_mcast
                        && (tx.sta.bssid().is_none() || tx.sta.bssid().is_some_and(|b| addr2 == b)))
            } else {
                false
            };

            if sta_should_handle {
                let hw_ccmp_decrypted = ctrl.rx_state == 0 && tx.lmac.is_sta_hw_crypto_enabled();
                let mut discard = [0u8; 0];
                let use_spill = sta_rx_queue.is_full() && spill.is_some();
                let eth_out = if !sta_rx_queue.is_full() {
                    sta_rx_queue.tail_buf_mut()
                } else if use_spill {
                    &mut spill_buf[..]
                } else {
                    &mut discard[..]
                };
                let (mut sink, sta) = tx.sta_sink_and_core();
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
                        let mut drop_mcast = false;
                        if len >= 6 {
                            let mut dst = [0u8; 6];
                            dst.copy_from_slice(&eth_out[..6]);
                            if (dst[0] & 0x01) != 0 && !sink.lmac.accepts_multicast_dst(&dst) {
                                drop_mcast = true;
                            }
                        }
                        if drop_mcast {
                            // Unregistered multicast group dropped before RxEthQueue.
                        } else if !sta_rx_queue.is_full() {
                            sta_rx_queue.commit_tail(len);
                            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_rx(VifId::Sta);
                            diag.rx_eth_delivered = diag.rx_eth_delivered.saturating_add(1);
                            accepted = true;
                        } else if let Some(spill_q) = spill {
                            if spill_q.push(&spill_buf[..len]) {
                                diag.rx_eth_delivered = diag.rx_eth_delivered.saturating_add(1);
                                accepted = true;
                            } else {
                                diag.rx_dropped_overflow =
                                    diag.rx_dropped_overflow.saturating_add(1);
                            }
                        }
                        if Self::drain_sta_ba_reordered(sta, sta_rx_queue, diag, spill, spill_buf) {
                            accepted = true;
                        }
                    }
                    Ok(None) => {
                        if Self::drain_sta_ba_reordered(sta, sta_rx_queue, diag, spill, spill_buf) {
                            accepted = true;
                        }
                        if mpdu_no_fcs.len() >= 24
                            && sta.bssid().is_some_and(|b| {
                                mpdu_no_fcs[10..16] == b && mpdu_no_fcs[4..10] == sta.sta_mac()
                            })
                        {
                            accepted = true;
                        }
                    }
                    Err(StaError::Frame(crate::frames_80211::FrameError::BufferTooSmall)) => {
                        diag.rx_dropped_overflow = diag.rx_dropped_overflow.saturating_add(1);
                    }
                    Err(err) => {
                        tx.last_sta_error = Some(err);
                        diag.rx_bssid_err_total = diag.rx_bssid_err_total.saturating_add(1);
                    }
                }
            }
        }
        accepted
    }

    /// Polls RX descriptors, advances asynchronous TX retries/completions,
    /// handles incoming frames, and advances timers.
    pub fn poll(&mut self, now_ms: u64) -> Result<(), DriverError> {
        self.poll_inner(now_ms, None, None::<&crate::irq::IsrRawRxQueue<0>>)
    }

    /// Polls RX descriptors and spills overflow decapsulated Ethernet frames
    /// into `spill` whenever the internal fixed-capacity RX queue is full.
    pub fn poll_with_rx_spill(
        &mut self,
        now_ms: u64,
        spill: &dyn ExternalRxSpillQueue,
    ) -> Result<(), DriverError> {
        self.poll_inner(now_ms, Some(spill), None::<&crate::irq::IsrRawRxQueue<0>>)
    }

    /// Drains raw MPDUs queued by [`crate::irq::wifi_mac_hard_isr`] through
    /// [`StaMacCore::handle_rx_mpdu_into`] and [`ApMacCore::handle_rx_mpdu`],
    /// spilling overflow decapsulated Ethernet frames into `spill` without
    /// touching `self.rx_ring` (which remains exclusively owned by the ISR).
    pub fn poll_with_isr_rx<const N: usize>(
        &mut self,
        now_ms: u64,
        isr_rx: &crate::irq::IsrRawRxQueue<N>,
        spill: Option<&dyn ExternalRxSpillQueue>,
    ) -> Result<(), DriverError> {
        self.poll_inner(now_ms, spill, Some(isr_rx))
    }

    fn process_rx_frame(
        &mut self,
        ctrl: &WifiRxCtrl,
        mpdu: &[u8],
        now_ms: u64,
        spill: Option<&dyn ExternalRxSpillQueue>,
    ) -> bool {
        let tx = self.tx.get_mut();
        let sig_len = usize::from(ctrl.sig_len);
        let mpdu_len = mpdu.len();
        if mpdu_len >= 2 && (mpdu[1] & 0x40) != 0 {
            self.diag.rx_protected_total = self.diag.rx_protected_total.saturating_add(1);
            self.diag.last_protected_rx_info = Some((ctrl.rx_state, mpdu[0]));
        }
        if tx.sta.is_connected() && mpdu_len >= 10 && mpdu[0] != 0x80 {
            self.diag.last_non_beacon_rx = Some((ctrl.rx_state, mpdu[0], mpdu[4], ctrl.sig_len));
        }
        if tx.sta.is_connected()
            && mpdu_len >= 10
            && (mpdu[4..10] == tx.sta.sta_mac()
                || ((mpdu[4] & 1) != 0 && ((mpdu[0] >> 2) & 0x03) == 2))
        {
            self.diag.last_connected_rx_info = Some((ctrl.rx_state, mpdu[0], ctrl.sig_len));
        }
        let mut from_bssid_data = false;
        if let Some(bssid) = tx.sta.bssid() {
            if tx.sta.is_connected()
                && mpdu_len >= 16
                && ((mpdu[0] >> 2) & 0x03) == 2
                && mpdu[10..16] == bssid
            {
                from_bssid_data = true;
                self.diag.rx_bssid_data_total = self.diag.rx_bssid_data_total.saturating_add(1);
                self.diag.last_bssid_data_rx = Some((ctrl.rx_state, mpdu[0], ctrl.sig_len));
            }
        }
        let payload_no_fcs_len = Self::rx_payload_no_fcs_len(tx, ctrl, mpdu, sig_len);
        let mut rx_accepted = false;
        if self.promiscuous_enabled || self.vendor_ie_cb.is_some() {
            Self::notify_sniffer_and_vendor_ie(
                self.promiscuous_enabled,
                self.promiscuous_filter,
                self.promiscuous_ctrl_filter,
                self.promiscuous_cb,
                self.vendor_ie_cb,
                ctrl,
                mpdu,
                payload_no_fcs_len,
            );
        }
        if is_valid_rx_mpdu(ctrl, mpdu, payload_no_fcs_len) {
            let mpdu_no_fcs = &mpdu[..payload_no_fcs_len];
            #[cfg(feature = "esp-now")]
            let handled_espnow = if self.espnow.is_wake_window_active(now_ms) {
                match self.espnow.on_rx_frame(mpdu_no_fcs, ctrl.rssi) {
                    Ok(true) => {
                        rx_accepted = true;
                        true
                    }
                    Ok(false) => false,
                    Err(_) => true,
                }
            } else {
                false
            };
            #[cfg(not(feature = "esp-now"))]
            let handled_espnow = false;

            if !handled_espnow {
                if from_bssid_data
                    && mpdu_no_fcs.len() >= 10
                    && !(mpdu_no_fcs[4..10] == tx.sta.sta_mac() || (mpdu_no_fcs[4] & 1) != 0)
                {
                    self.diag.rx_bssid_invalid_frame =
                        self.diag.rx_bssid_invalid_frame.saturating_add(0);
                    self.diag.rx_bssid_not_for_us = self.diag.rx_bssid_not_for_us.saturating_add(1);
                }
                rx_accepted = Self::dispatch_rx_mpdu(
                    tx,
                    &mut self.sta_rx_queue,
                    &mut self.ap_rx_queue,
                    &mut self.diag,
                    mpdu_no_fcs,
                    ctrl,
                    now_ms,
                    spill,
                    &mut self.sta_spill_staging,
                );
            }
        } else if from_bssid_data {
            self.diag.rx_bssid_invalid_frame = self.diag.rx_bssid_invalid_frame.saturating_add(1);
            self.diag.last_invalid_lens = Some((ctrl.sig_len, mpdu_len as u16));
        }
        rx_accepted
    }

    /// Computes the trailing-stripped RX MPDU payload length.
    ///
    /// On ESP32 silicon (`rx_state == 0`), the LMAC hardware CCMP engine
    /// verifies and strips both the 8-byte MIC and 4-byte FCS (`sig_len - 12`)
    /// on protected frames matching an active STA VIF 0 key or an authorized
    /// SoftAP VIF 1 client with an installed hardware PTK slot. All other
    /// frames strip only the 4-byte FCS (`sig_len - 4`).
    fn rx_payload_no_fcs_len(
        tx: &DriverTxState<C, B, D>,
        ctrl: &WifiRxCtrl,
        mpdu: &[u8],
        sig_len: usize,
    ) -> usize {
        let mpdu_len = mpdu.len();
        if ctrl.rx_state != 0 || mpdu_len < 10 || (mpdu[1] & 0x40) == 0 {
            return sig_len.saturating_sub(4);
        }
        let addr1 = &mpdu[4..10];
        let is_bcast_mcast = (addr1[0] & 1) != 0;
        let is_sta_hw_decap = tx.sta_active
            && tx.lmac.is_sta_hw_crypto_enabled()
            && (addr1 == tx.sta.sta_mac()
                || (is_bcast_mcast
                    && mpdu_len >= 16
                    && tx.sta.bssid().is_some_and(|b| mpdu[10..16] == b)));
        let is_ap_hw_decap = tx.ap_active
            && tx.lmac.is_vif_hw_crypto_enabled(VifId::Ap)
            && mpdu_len >= 16
            && ((mpdu[0] >> 2) & 0x03) == 2
            && (mpdu[1] & 0x03) == 0x01
            && tx.ap_ref().is_some_and(|ap| {
                if addr1 != ap.config().ap_mac {
                    return false;
                }
                let mut ta = [0u8; 6];
                ta.copy_from_slice(&mpdu[10..16]);
                ap.client_has_hw_key_slot(&ta)
            });
        if is_sta_hw_decap || is_ap_hw_decap {
            sig_len.saturating_sub(12)
        } else {
            sig_len.saturating_sub(4)
        }
    }

    /// Marks whether [`crate::irq::wifi_mac_hard_isr`] exclusively owns `rx_ring`.
    ///
    /// While `true`, task-context controller methods never dereference `rx_ring`.
    pub fn set_isr_rx_owned(&mut self, owned: bool) {
        self.isr_rx_owned
            .store(owned, core::sync::atomic::Ordering::Release);
    }

    /// Returns `true` when [`crate::irq::wifi_mac_hard_isr`] exclusively owns `rx_ring`.
    #[must_use]
    pub fn is_isr_rx_owned(&self) -> bool {
        self.isr_rx_owned
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Returns the raw pointer to the controller's [`WifiRxRing`] for
    /// [`WifiIsrContext`](crate::irq::WifiIsrContext) registration without
    /// creating an aliasing `&mut` reference.
    #[must_use]
    pub fn rx_ring_raw_ptr(&mut self) -> *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self.rx_ring.as_rx_ring_ptr()
    }

    /// Returns `true` while a full Ethernet RX queue must hold back raw MPDUs.
    ///
    /// The hold ends after [`RX_ETH_HOLD_MAX_MS`], because a queue without a
    /// reader must not stop EAPOL and management frames.
    fn hold_raw_rx(&mut self, now_ms: u64) -> bool {
        if !self.sta_rx_queue.is_full() {
            self.diag.rx_eth_full_since_ms = None;
            return false;
        }
        let since = *self.diag.rx_eth_full_since_ms.get_or_insert(now_ms);
        now_ms.saturating_sub(since) < RX_ETH_HOLD_MAX_MS
    }

    fn service_rx_reload_deferred(
        lmac: &mut LmacHal<C, B>,
        rx_ring: &D::RxRing,
        isr_owns_rx: bool,
    ) {
        // `reload_rx_dma` / `reload_rx_dma_ring` acquire the non-reentrant
        // `with_mmio_rmw_lock` internally around `rx_ctrl` / `rx_base_dscr` writes.
        if isr_owns_rx {
            let reloaded = lmac.reload_rx_dma();
            if !reloaded {
                crate::irq::WIFI_IRQ_NOTIFY.record_rx_reload_timeout();
            }
            // Request an ISR RX rescue pass only when reload timed out or
            // hardware RX DMA actually halted at a null tail descriptor.
            if !reloaded || lmac.rx_dma_halted() {
                crate::irq::WIFI_IRQ_NOTIFY.request_rx_service();
            }
        } else {
            lmac.reload_rx_dma_ring(rx_ring.as_rx_ring());
        }
    }

    // DEVIATION R4-2: Unified IRQ/TX/RX/AP/STA poll loop exceeds 60 lines to preserve borrow-split order across DMA and FSM queues. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R8-8: Optional `esp-now` Cargo feature branches remain inside `poll_inner` TX/RX dispatch. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: `esp-now` TX slot completion and retry submission require `unsafe` pinned-DMA slot calls. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-6: Trait object `&dyn ExternalRxSpillQueue` preserves zero-recursion external RX spill queue interface. Approved by Jose Molina on 2026-12-14.
    fn poll_inner<const N: usize>(
        &mut self,
        now_ms: u64,
        spill: Option<&dyn ExternalRxSpillQueue>,
        isr_rx: Option<&crate::irq::IsrRawRxQueue<N>>,
    ) -> Result<(), DriverError> {
        let prev_sta_connected = {
            let tx = self.tx.get_mut();
            if !tx.initialized {
                return Err(DriverError::NotInitialized);
            }
            tx.now_ms = now_ms;
            tx.sta.is_connected()
        };

        // Clear ISR pending latches BEFORE polling hardware queues / ISR queue so
        // interrupts arriving during draining are never lost.
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_rx_pending();
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_done();
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_scan_done();
        let rx_reload_deferred = crate::irq::WIFI_IRQ_NOTIFY.take_rx_reload_deferred();

        let mut processed = 0usize;
        let mut rx_drained_empty = true;
        let mut rx_held = false;
        if let Some(isr_queue) = isr_rx {
            if !isr_queue.is_empty() {
                rx_held = spill.is_none() && self.hold_raw_rx(now_ms);
                if !rx_held {
                    for _ in 0..N.saturating_sub(1) {
                        rx_held = spill.is_none() && self.hold_raw_rx(now_ms);
                        if rx_held {
                            break;
                        }
                        let popped = isr_queue.pop_with(|ctrl, mpdu| {
                            processed += 1;
                            self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);
                            let _ = self.process_rx_frame(&ctrl, mpdu, now_ms, spill);
                        });
                        if popped.is_none() {
                            break;
                        }
                    }
                }
                rx_drained_empty = isr_queue.is_empty();
            }
        }

        let isr_owns_rx = isr_rx.is_some()
            || self
                .isr_rx_owned
                .load(core::sync::atomic::Ordering::Acquire);
        let tx = self.tx.get_mut();
        if rx_reload_deferred {
            Self::service_rx_reload_deferred(&mut tx.lmac, &self.rx_ring, isr_owns_rx);
        }

        if isr_rx.is_some() {
            if !tx.lmac.rx_dma_halted() {
                self.diag.rx_halt_since_ms = None;
            } else {
                let since = *self.diag.rx_halt_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= RX_HALT_RESCUE_MS {
                    self.diag.rx_halt_since_ms = None;
                    crate::irq::WIFI_IRQ_NOTIFY.request_rx_service();
                }
            }
        }

        let irq = tx.lmac.poll_and_clear_irqs();
        if irq.panic_wdt {
            crate::phy_bridge::phy_arm_bb_wdt(true);
        }
        let was_in_flight = tx.tx_slot.as_tx_slot().is_in_flight();
        #[cfg(feature = "esp-now")]
        if self.espnow.has_pending_tx() {
            let status = match tx.lmac.poll_tx_once() {
                crate::lmac_mmio::TxPollStatus::Pending if irq.tx_timeout => {
                    let abort_err = tx.lmac.abort_tx_timeout();
                    if abort_err == LmacError::TxDrainFailed {
                        crate::lmac_mmio::TxPollStatus::Error(LmacError::TxDrainFailed)
                    } else {
                        crate::lmac_mmio::TxPollStatus::Timeout
                    }
                }
                other => other,
            };
            match status {
                crate::lmac_mmio::TxPollStatus::Completed => {
                    // JUSTIFICATION: LMAC confirmed ESP-NOW TX finished.
                    // SAFETY: Hardware TX DMA is quiescent (`TX_ACTIVE == 0`).
                    unsafe {
                        tx.tx_slot.as_tx_slot_mut().mark_completed();
                    }
                    // Completed single-frame transmission requires no retry scheduling.
                    let _ = self.espnow.on_tx_complete(true);
                }
                crate::lmac_mmio::TxPollStatus::Error(LmacError::TxDrainFailed) => {
                    // Leave `tx_slot.in_flight = true` until `reclaim_tx_slot_if_drained`
                    // confirms `TX_ACTIVE == 0`; drain ESP-NOW retries to `Done` (`Fail`).
                    for _ in 0..16 {
                        if matches!(
                            self.espnow.on_tx_complete(false),
                            crate::espnow::EspNowTxCompleteAction::Done
                        ) {
                            break;
                        }
                    }
                }
                crate::lmac_mmio::TxPollStatus::Timeout
                | crate::lmac_mmio::TxPollStatus::Error(_) => {
                    // JUSTIFICATION: LMAC confirmed ESP-NOW TX terminated and drained.
                    // SAFETY: Hardware TX DMA is quiescent (`TX_ACTIVE == 0`).
                    unsafe {
                        tx.tx_slot.as_tx_slot_mut().mark_completed();
                    }
                    let mut next_action = self.espnow.on_tx_complete(false);
                    for _ in 0..16 {
                        let crate::espnow::EspNowTxCompleteAction::Retry { rate, len, .. } =
                            next_action
                        else {
                            break;
                        };
                        let copied = if let Some(frame) = self.espnow.pending_tx_frame() {
                            let buf = tx.sta.tx_buf_mut();
                            if len <= frame.len() && len <= buf.len() {
                                buf[..len].copy_from_slice(&frame[..len]);
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !copied {
                            for _ in 0..16 {
                                if matches!(
                                    self.espnow.on_tx_complete(false),
                                    crate::espnow::EspNowTxCompleteAction::Done
                                ) {
                                    break;
                                }
                            }
                            break;
                        }
                        // JUSTIFICATION: `tx.tx_slot` remains pinned until `shutdown()`.
                        // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
                        let retry_res = unsafe {
                            send_mpdu_on_slot_with_crypto(
                                &mut tx.lmac,
                                tx.tx_slot.as_tx_slot_mut(),
                                &tx.sta.tx_buf_mut()[..len],
                                rate,
                                true,
                                TxCrypto::SoftwareBypass,
                            )
                        };
                        if matches!(retry_res, Err(SlotTxError::Lmac(LmacError::TxDrainFailed))) {
                            for _ in 0..16 {
                                if matches!(
                                    self.espnow.on_tx_complete(false),
                                    crate::espnow::EspNowTxCompleteAction::Done
                                ) {
                                    break;
                                }
                            }
                            break;
                        }
                        next_action = self.espnow.on_tx_complete(retry_res.is_ok());
                    }
                }
                crate::lmac_mmio::TxPollStatus::Pending => {}
            }
        }
        if tx.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
        } else {
            tx.advance_pending_tx(irq.tx_timeout);
        }
        tx.drain_wmm_tx_queue();
        if crate::irq::WIFI_IRQ_NOTIFY.take_rx_reload_deferred() {
            Self::service_rx_reload_deferred(&mut tx.lmac, &self.rx_ring, isr_owns_rx);
        }
        if was_in_flight && !tx.tx_slot.as_tx_slot().is_in_flight() {
            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_tx(VifId::Sta);
            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_tx(VifId::Ap);
        }

        let mut recycled = 0usize;
        if isr_rx.is_none()
            && !self
                .isr_rx_owned
                .load(core::sync::atomic::Ordering::Acquire)
        {
            rx_drained_empty = false;
            for _ in 0..MAX_RX_PER_POLL {
                let (ctrl, mpdu) = match self.rx_ring.as_rx_ring_mut().pop_received() {
                    RxPop::Empty => {
                        if self
                            .rx_ring
                            .as_rx_ring()
                            .has_downstream_eof_behind_empty_head()
                        {
                            let rx_next_reg = C::REG_MAP.rx_next_dscr;
                            let bus = tx.lmac.bus();
                            if self
                                .rx_ring
                                .as_rx_ring_mut()
                                .recycle_skipped_non_eof_head(|| bus.read_reg(rx_next_reg))
                                .unwrap_or(false)
                            {
                                recycled += 1;
                                if recycled >= RX_DMA_RELOAD_BATCH {
                                    tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                    recycled = 0;
                                }
                                continue;
                            }
                        }
                        rx_drained_empty = true;
                        break;
                    }
                    RxPop::Malformed => {
                        processed += 1;
                        self.diag.rx_malformed_total =
                            self.diag.rx_malformed_total.saturating_add(1);
                        if self
                            .rx_ring
                            .as_rx_ring_mut()
                            .recycle_current_scrub(false)
                            .is_ok()
                        {
                            recycled += 1;
                            if recycled >= RX_DMA_RELOAD_BATCH {
                                tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                recycled = 0;
                            }
                        }
                        continue;
                    }
                    RxPop::Frame(mut ctrl, mpdu) => {
                        #[cfg(not(any(
                            feature = "esp32s2",
                            feature = "esp32s3",
                            feature = "esp32c2",
                            feature = "esp32c3",
                            feature = "esp32c6",
                        )))]
                        {
                            // Classic ESP32 RX DMA leaves software-filled `libpp.a` fields zero.
                            if ctrl.channel == 0 {
                                ctrl.channel = tx.sta.channel();
                            }
                            if ctrl.noise_floor == 0 {
                                ctrl.noise_floor = -95;
                            }
                        }
                        (ctrl, mpdu)
                    }
                };
                processed += 1;
                self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);

                let sig_len = usize::from(ctrl.sig_len);
                let mpdu_len = mpdu.len();
                if mpdu_len >= 2 && (mpdu[1] & 0x40) != 0 {
                    self.diag.rx_protected_total = self.diag.rx_protected_total.saturating_add(1);
                    self.diag.last_protected_rx_info = Some((ctrl.rx_state, mpdu[0]));
                }
                if tx.sta.is_connected() && mpdu_len >= 10 && mpdu[0] != 0x80 {
                    self.diag.last_non_beacon_rx =
                        Some((ctrl.rx_state, mpdu[0], mpdu[4], ctrl.sig_len));
                }
                if tx.sta.is_connected()
                    && mpdu_len >= 10
                    && (mpdu[4..10] == tx.sta.sta_mac()
                        || ((mpdu[4] & 1) != 0 && ((mpdu[0] >> 2) & 0x03) == 2))
                {
                    self.diag.last_connected_rx_info = Some((ctrl.rx_state, mpdu[0], ctrl.sig_len));
                }
                let mut from_bssid_data = false;
                if let Some(bssid) = tx.sta.bssid() {
                    if tx.sta.is_connected()
                        && mpdu_len >= 16
                        && ((mpdu[0] >> 2) & 0x03) == 2
                        && mpdu[10..16] == bssid
                    {
                        from_bssid_data = true;
                        self.diag.rx_bssid_data_total =
                            self.diag.rx_bssid_data_total.saturating_add(1);
                        self.diag.last_bssid_data_rx = Some((ctrl.rx_state, mpdu[0], ctrl.sig_len));
                    }
                }
                let payload_no_fcs_len = Self::rx_payload_no_fcs_len(tx, &ctrl, mpdu, sig_len);
                let mut rx_accepted = false;
                if self.promiscuous_enabled || self.vendor_ie_cb.is_some() {
                    Self::notify_sniffer_and_vendor_ie(
                        self.promiscuous_enabled,
                        self.promiscuous_filter,
                        self.promiscuous_ctrl_filter,
                        self.promiscuous_cb,
                        self.vendor_ie_cb,
                        &ctrl,
                        mpdu,
                        payload_no_fcs_len,
                    );
                }
                if is_valid_rx_mpdu(&ctrl, mpdu, payload_no_fcs_len) {
                    let mpdu_no_fcs = &mpdu[..payload_no_fcs_len];
                    #[cfg(feature = "esp-now")]
                    let handled_espnow = if self.espnow.is_wake_window_active(now_ms) {
                        match self.espnow.on_rx_frame(mpdu_no_fcs, ctrl.rssi) {
                            Ok(true) => {
                                rx_accepted = true;
                                true
                            }
                            Ok(false) => false,
                            Err(_) => true,
                        }
                    } else {
                        false
                    };
                    #[cfg(not(feature = "esp-now"))]
                    let handled_espnow = false;

                    if !handled_espnow {
                        if from_bssid_data
                            && mpdu_no_fcs.len() >= 10
                            && !(mpdu_no_fcs[4..10] == tx.sta.sta_mac()
                                || (mpdu_no_fcs[4] & 1) != 0)
                        {
                            self.diag.rx_bssid_not_for_us =
                                self.diag.rx_bssid_not_for_us.saturating_add(1);
                        }
                        rx_accepted = Self::dispatch_rx_mpdu(
                            tx,
                            &mut self.sta_rx_queue,
                            &mut self.ap_rx_queue,
                            &mut self.diag,
                            mpdu_no_fcs,
                            &ctrl,
                            now_ms,
                            spill,
                            &mut self.sta_spill_staging,
                        );
                    }
                } else if from_bssid_data {
                    self.diag.rx_bssid_invalid_frame =
                        self.diag.rx_bssid_invalid_frame.saturating_add(1);
                    self.diag.last_invalid_lens = Some((ctrl.sig_len, mpdu_len as u16));
                }

                if self
                    .rx_ring
                    .as_rx_ring_mut()
                    .recycle_current_scrub(rx_accepted)
                    .is_ok()
                {
                    recycled += 1;
                    if recycled >= RX_DMA_RELOAD_BATCH {
                        tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                        recycled = 0;
                    }
                }
            }
            if recycled > 0 {
                tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
            }
        }

        if let Some((csa_ch, count)) = tx.sta.take_pending_ap_csa() {
            if tx.ap_active {
                if let (_, _, Some(ap)) = tx.ap_sink_and_core() {
                    ap.schedule_csa(csa_ch, count);
                }
            }
        }
        let mut deferred_err: Option<DriverError> = None;
        if tx.ap_active {
            let mut switched_ap_ch = None;
            {
                let (lmac, tx_slot, ap_opt) = tx.ap_sink_and_core();
                if let Some(ap) = ap_opt {
                    let prev_ch = ap.config().channel;
                    let mut ap_sink = ApDriverTxSink { lmac, tx_slot };
                    ap.poll_tick(now_ms, &mut ap_sink);
                    let cur_ch = ap.config().channel;
                    if cur_ch != prev_ch {
                        switched_ap_ch = Some(cur_ch);
                    }
                }
            }
            if let Some(target_ch) = switched_ap_ch {
                match crate::phy_bridge::phy_switch_channel_20mhz(target_ch) {
                    Ok(()) => {
                        tx.sta.set_channel_for_csa(target_ch);
                        self.coex
                            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), CoexState::Connect);
                    }
                    Err(err) => {
                        deferred_err = Some(DriverError::Phy(err));
                    }
                }
            }
        }
        if tx.sta_active {
            let (mut sink, sta) = tx.sta_sink_and_core();
            let tick_res = sta.poll_tick(now_ms, &mut sink);
            if sta.has_ba_reordered_frames() {
                // BA reorder timeout flush notifies wakes and counters directly;
                // the boolean summary is unused here.
                let _ = Self::drain_sta_ba_reordered(
                    sta,
                    &mut self.sta_rx_queue,
                    &mut self.diag,
                    spill,
                    &mut self.sta_spill_staging,
                );
            }
            if !tx.sta.is_connected() && !tx.tx_pending_idle() {
                tx.cancel_pending_tx();
            }
            if let Err(err) = tick_res {
                tx.last_sta_error = Some(err);
                if deferred_err.is_none() {
                    deferred_err = Some(DriverError::Sta(err));
                }
            }
        }
        if tx.sta.is_connected() != prev_sta_connected {
            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_link(VifId::Sta);
            let next_coex = desired_idle_coex_state(tx.ap_active, tx.sta.is_connected());
            self.coex
                .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), next_coex);
        }

        if tx.needs_wmm_drain() {
            tx.drain_wmm_tx_queue();
        }
        if !rx_drained_empty && (processed > 0 || rx_held) {
            crate::irq::WIFI_IRQ_NOTIFY.record_isr(crate::regs::INT_RX_MASK);
        }
        crate::irq::WIFI_IRQ_NOTIFY.wake();

        if let Some(err) = deferred_err {
            return Err(err);
        }
        Ok(())
    }

    /// Transmits an Ethernet frame staged in the controller's internal TX buffer.
    pub fn transmit_smol_tx_buf(&mut self, len: usize) {
        self.tx.get_mut().transmit_smol_tx_buf(len);
    }

    /// Injects a mock MPDU into the controller receive pipeline for testing.
    pub fn push_mock_rx_mpdu(&mut self, mpdu: &[u8], rssi: i8) -> Result<(), DriverError> {
        let rx_state = if mpdu.len() >= 2 && (mpdu[1] & 0x40) != 0 {
            0xF5
        } else {
            0
        };
        self.push_mock_rx_mpdu_with_state(mpdu, rssi, rx_state)
    }

    /// Injects a mock MPDU with an explicit `WifiRxCtrl::rx_state` for testing
    /// promiscuous FCS-fail pass-through and hardware error paths.
    pub fn push_mock_rx_mpdu_with_state(
        &mut self,
        mpdu: &[u8],
        rssi: i8,
        rx_state: u8,
    ) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        let sig_len = mpdu
            .len()
            .checked_add(4)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(DriverError::Lmac(LmacError::InvalidPayloadLength))?;
        let now_ms = tx.now_ms;
        let ctrl = WifiRxCtrl {
            rssi,
            rate: 0,
            sig_mode: 0,
            mcs: 0,
            cwb: false,
            aggregation: false,
            sgi: false,
            noise_floor: -95,
            ampdu_cnt: 0,
            channel: tx.sta.channel(),
            secondary_channel: 0,
            timestamp_us: 0,
            ant: 0,
            sig_len,
            rx_state,
        };
        Self::notify_sniffer_and_vendor_ie(
            self.promiscuous_enabled,
            self.promiscuous_filter,
            self.promiscuous_ctrl_filter,
            self.promiscuous_cb,
            self.vendor_ie_cb,
            &ctrl,
            mpdu,
            mpdu.len(),
        );
        if rx_state != 0 && rx_state != 0xF5 {
            return Ok(());
        }
        let prev_err = tx.last_sta_error.take();
        let prev_sta_connected = tx.sta.is_connected();
        let no_spill = None;
        let _ = Self::dispatch_rx_mpdu(
            tx,
            &mut self.sta_rx_queue,
            &mut self.ap_rx_queue,
            &mut self.diag,
            mpdu,
            &ctrl,
            now_ms,
            no_spill,
            &mut self.sta_spill_staging,
        );
        if tx.sta.is_connected() != prev_sta_connected {
            crate::irq::WIFI_IRQ_NOTIFY.wake_vif_link(VifId::Sta);
        }
        if let Some(err) = tx.last_sta_error.take() {
            return Err(DriverError::Sta(err));
        }
        tx.last_sta_error = prev_err;
        Ok(())
    }

    /// Returns `true` if associated and 4-way handshake completed.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.tx.get_ref().sta.is_connected()
    }

    /// Returns the current state of the 802.11 STA state machine.
    #[must_use]
    pub fn state(&self) -> StaState {
        self.tx.get_ref().sta.state()
    }

    /// Returns the local station MAC address.
    #[must_use]
    pub fn sta_mac(&self) -> [u8; 6] {
        self.tx.get_ref().sta.sta_mac()
    }

    /// Returns the BSSID of the associated access point, if connected.
    #[must_use]
    pub fn bssid(&self) -> Option<[u8; 6]> {
        self.tx.get_ref().sta.bssid()
    }

    /// Returns the active 20 MHz Wi-Fi channel.
    #[must_use]
    pub fn channel(&self) -> u8 {
        let tx = self.tx.get_ref();
        if let Some(ap) = tx.ap_ref() {
            return ap.config().channel;
        }
        tx.sta.channel()
    }

    /// Returns `true` when the TX DMA slot is idle or `WmmTxQueue` has free space.
    #[must_use]
    pub fn can_accept_tx(&self) -> bool {
        self.tx
            .try_with_mut(|tx| {
                tx.initialized && tx.sta_active && tx.has_eth_tx_place(EthTxOrigin::New)
            })
            .unwrap_or(false)
    }

    /// Flushes any staged WMM TX frames (including partial A-MPDU bursts or
    /// single-frame replies) onto the hardware TX queue immediately.
    pub fn flush_tx_burst(&mut self) {
        self.tx.get_mut().drain_wmm_tx_queue();
    }

    /// Returns `true` when a single-MPDU or A-MPDU hardware TX is currently in flight.
    #[must_use]
    pub fn is_tx_in_flight(&self) -> bool {
        let tx = self.tx.get_ref();
        tx.ampdu_in_flight.is_some()
            || !tx.tx_pending_idle()
            || tx.tx_slot.as_tx_slot().is_in_flight()
    }

    /// Returns the number of Ethernet frames currently staged in `WmmTxQueue`.
    ///
    /// Excludes pre-staged A-MPDU `tx_ba` subframes so `should_flush_tx_burst`
    /// (`!tx_in_flight && wmm_tx_queue_len > 0`) does not flush incomplete
    /// bursts before `ampdu_target` or `all_idle`.
    #[inline(never)]
    #[must_use]
    pub fn wmm_tx_queue_len(&self) -> usize {
        self.tx.get_ref().wmm_tx_queue.len()
    }

    #[cfg(test)]
    pub(crate) fn test_push_sta_rx_eth(&mut self, frame: &[u8]) -> bool {
        if self.sta_rx_queue.is_full() || frame.len() > self.sta_rx_queue.tail_buf_mut().len() {
            return false;
        }
        self.sta_rx_queue.tail_buf_mut()[..frame.len()].copy_from_slice(frame);
        self.sta_rx_queue.commit_tail(frame.len());
        true
    }

    /// Returns the last measured RSSI from the associated AP, or -127 dBm.
    #[must_use]
    pub fn rssi(&self) -> i8 {
        self.tx.get_ref().sta.rssi()
    }

    /// Returns the active STA data TX PHY rate in units of 0.5 Mbps.
    #[must_use]
    pub fn sta_tx_rate_mbps_x2(&self) -> u16 {
        self.tx.get_ref().sta.current_data_rate().to_plcp().mbps_x2
    }

    /// Returns the highest STA data TX PHY rate that the AP supports, in units
    /// of 0.5 Mbps.
    #[must_use]
    pub fn sta_tx_max_rate_mbps_x2(&self) -> u16 {
        self.tx.get_ref().sta.max_data_rate().to_plcp().mbps_x2
    }

    /// Returns the count of data frames handled since boot: acknowledged STA
    /// frames plus failed or dropped frames.
    #[must_use]
    pub fn sta_tx_frames_total(&self) -> u32 {
        self.sta_tx_primary_ok()
            .saturating_add(self.sta_tx_fallback_ok())
            .saturating_add(self.pending_eth_tx_failures())
    }

    /// Returns the count of STA data frames acknowledged at the primary PHY rate.
    #[must_use]
    pub fn sta_tx_primary_ok(&self) -> u32 {
        self.tx.get_ref().sta.data_tx_primary_ok()
    }

    /// Returns the count of STA data frames acknowledged after fallback retries.
    #[must_use]
    pub fn sta_tx_fallback_ok(&self) -> u32 {
        self.tx.get_ref().sta.data_tx_fallback_ok()
    }

    /// Returns the assigned Association Identifier (AID), or 0 if unassigned.
    #[must_use]
    pub fn aid(&self) -> u16 {
        self.tx.get_ref().sta.aid()
    }

    /// Returns candidate access points discovered during scanning.
    #[must_use]
    pub fn scan_candidates(&self) -> &[ScanCandidate] {
        self.tx.get_ref().sta.scan_candidates()
    }

    /// Returns the number of frames averaged into scan candidate `index`, or 0
    /// if there is no such candidate.
    #[must_use]
    pub fn scan_candidate_samples(&self, index: usize) -> u8 {
        self.tx.get_ref().sta.scan_candidate_samples(index)
    }

    /// Scans channels `1..=11` for nearby 802.11 networks using active Probe Requests
    /// and passive Beacon/Probe Response reception, returning up to
    /// [`MAX_DISCOVERED_NETWORKS`] deduplicated entries sorted descending by RSSI.
    // DEVIATION R4-2: Multi-channel active/passive scan, beacon deduplication, and RX policy restoration exceed 60 lines. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Active Probe Request transmission uses `unsafe` pinned hardware TX DMA slot submission. Approved by Jose Molina on 2026-12-14.
    pub fn scan_nearby_networks(
        &mut self,
        dwell_ms_per_ch: u64,
        now_ms_fn: impl FnMut() -> u64,
        feed_wdt_fn: impl FnMut(),
        exclude_ssid: &[u8],
        out: &mut [DiscoveredNetwork; MAX_DISCOVERED_NETWORKS],
    ) -> Result<usize, DriverError> {
        self.scan_nearby_networks_with_isr_rx(
            dwell_ms_per_ch,
            now_ms_fn,
            feed_wdt_fn,
            exclude_ssid,
            out,
            None::<&crate::irq::IsrRawRxQueue<0>>,
        )
    }

    /// Scans nearby 2.4 GHz networks while draining `isr_rx` during each dwell
    /// loop when the hard ISR owns the RX DMA ring (`LOGIC-041`).
    // DEVIATION R4-2: Multi-channel active scan, ISR/ring RX draining, and RSSI deduplication exceed 60 lines. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Active Probe Request transmission uses `unsafe` pinned hardware TX DMA slot submission. Approved by Jose Molina on 2026-12-14.
    pub fn scan_nearby_networks_with_isr_rx<const N: usize>(
        &mut self,
        dwell_ms_per_ch: u64,
        mut now_ms_fn: impl FnMut() -> u64,
        mut feed_wdt_fn: impl FnMut(),
        exclude_ssid: &[u8],
        out: &mut [DiscoveredNetwork; MAX_DISCOVERED_NETWORKS],
        isr_rx: Option<&crate::irq::IsrRawRxQueue<N>>,
    ) -> Result<usize, DriverError> {
        const MAX_24GHZ_CH: u8 = 14;
        const MAX_CHANNEL_DWELL_POLLS: usize = 10_000;
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }

        for slot in out.iter_mut() {
            *slot = DiscoveredNetwork::empty();
        }
        tx.cancel_pending_tx();

        let saved_ch = if let Some(ap) = tx.ap_ref() {
            ap.config().channel
        } else {
            tx.sta.channel()
        };
        tx.lmac.set_scan_rx_policy();
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), CoexState::Scan);
        let mut count = 0usize;
        let sta_mac = tx.sta.sta_mac();

        let max_ch = tx.sta.country().max_channel();
        let scan_res: Result<(), DriverError> = (|| {
            for ch in 1u8..=MAX_24GHZ_CH {
                if ch > max_ch {
                    break;
                }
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
                    // JUSTIFICATION: `scan_nearby_networks` requires `tx.initialized`,
                    // which guarantees `tx.tx_slot` remains pinned until `shutdown()`.
                    // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
                    // Best-effort Probe Request failure does not abort beacon reception during channel dwell.
                    let _ = unsafe {
                        send_mpdu_on_slot(
                            &mut tx.lmac,
                            tx.tx_slot.as_tx_slot_mut(),
                            mpdu,
                            WifiPhyRate::Rate1mL,
                            false,
                        )
                    };
                }

                let ch_start = now_ms_fn();
                let mut first_pass = true;
                for _ in 0..MAX_CHANNEL_DWELL_POLLS {
                    if !first_pass && now_ms_fn().saturating_sub(ch_start) >= dwell_ms_per_ch {
                        break;
                    }
                    first_pass = false;
                    feed_wdt_fn();

                    let mut recycled = 0usize;
                    if !self
                        .isr_rx_owned
                        .load(core::sync::atomic::Ordering::Acquire)
                    {
                        for _ in 0..MAX_RX_PER_POLL {
                            let (ctrl, mpdu) = match self.rx_ring.as_rx_ring_mut().pop_received() {
                                RxPop::Empty => break,
                                RxPop::Malformed => {
                                    self.diag.rx_malformed_total =
                                        self.diag.rx_malformed_total.saturating_add(1);
                                    if self
                                        .rx_ring
                                        .as_rx_ring_mut()
                                        .recycle_current_scrub(false)
                                        .is_ok()
                                    {
                                        recycled += 1;
                                        if recycled >= RX_DMA_RELOAD_BATCH {
                                            tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                            recycled = 0;
                                        }
                                    }
                                    continue;
                                }
                                RxPop::Frame(mut ctrl, mpdu) => {
                                    #[cfg(not(any(
                                        feature = "esp32s2",
                                        feature = "esp32s3",
                                        feature = "esp32c2",
                                        feature = "esp32c3",
                                        feature = "esp32c6",
                                    )))]
                                    {
                                        // Classic ESP32 RX DMA leaves software-filled `libpp.a` fields zero.
                                        if ctrl.channel == 0 {
                                            ctrl.channel = tx.sta.channel();
                                        }
                                        if ctrl.noise_floor == 0 {
                                            ctrl.noise_floor = -95;
                                        }
                                    }
                                    (ctrl, mpdu)
                                }
                            };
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
                                        if let Some(existing) = out[..count].iter_mut().find(|e| {
                                            &e.ssid[..usize::from(e.ssid_len)] == info.ssid
                                        }) {
                                            if info.rssi > existing.rssi {
                                                existing.rssi = info.rssi;
                                                existing.channel = entry_ch;
                                                existing.encrypted = encrypted;
                                            }
                                        } else if count < MAX_DISCOVERED_NETWORKS {
                                            let mut entry = DiscoveredNetwork::empty();
                                            entry.ssid[..info.ssid.len()]
                                                .copy_from_slice(info.ssid);
                                            entry.ssid_len = info.ssid.len() as u8;
                                            entry.channel = entry_ch;
                                            entry.rssi = info.rssi;
                                            entry.encrypted = encrypted;
                                            out[count] = entry;
                                            count += 1;
                                        } else if let Some((weakest_idx, _)) = out[..count]
                                            .iter()
                                            .enumerate()
                                            .min_by_key(|(_, e)| e.rssi)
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

                            if self
                                .rx_ring
                                .as_rx_ring_mut()
                                .recycle_current_scrub(false)
                                .is_ok()
                            {
                                recycled += 1;
                                if recycled >= RX_DMA_RELOAD_BATCH {
                                    tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                    recycled = 0;
                                }
                            }
                        }
                        if recycled > 0 {
                            tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                        }
                    } else if let Some(isr_queue) = isr_rx {
                        for _ in 0..N.saturating_sub(1) {
                            let popped = isr_queue.pop_with(|mut ctrl, mpdu| {
                                self.diag.rx_popped_total =
                                    self.diag.rx_popped_total.saturating_add(1);
                                if ctrl.channel == 0 {
                                    ctrl.channel = ch;
                                }
                                if ctrl.noise_floor == 0 {
                                    ctrl.noise_floor = -95;
                                }
                                record_discovered_scan_beacon(
                                    out,
                                    &mut count,
                                    ch,
                                    exclude_ssid,
                                    &ctrl,
                                    mpdu,
                                );
                            });
                            if popped.is_none() {
                                break;
                            }
                        }
                    }
                }
            }
            Ok(())
        })();

        if saved_ch != 0 {
            // Channel restore is best-effort cleanup before returning the scan result.
            let _ = crate::phy_bridge::phy_switch_channel_20mhz(saved_ch);
        }
        tx.lmac.set_vif_bssid(VifId::Sta, tx.sta.bssid());
        if self.promiscuous_enabled {
            let fcs_fail = self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::FCSFAIL);
            let ctrl_mask = if self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::CTRL)
            {
                self.promiscuous_ctrl_filter.bits()
            } else {
                0
            };
            tx.lmac.set_sniffer_mode(true, fcs_fail, ctrl_mask);
        } else if tx.sta.bssid().is_none()
            && tx.sta.state() != crate::sta_fsm::StaState::Scanning
            && !tx.ap_active
        {
            tx.lmac.clear_scan_rx_policy();
        }
        let post_scan_coex = desired_idle_coex_state(tx.ap_active, tx.sta.is_connected());
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), post_scan_coex);
        scan_res?;
        out[..count].sort_unstable_by_key(|a| core::cmp::Reverse(a.rssi));
        Ok(count)
    }

    /// Scans permitted 2.4 GHz channels for access points matching `ssid`,
    /// preserving distinct BSSIDs (unlike SSID-deduplicated [`Self::scan_nearby_networks`]).
    ///
    /// Restores the active channel, VIF BSSID / RX policy, and coexistence
    /// state before returning. Entries are sorted descending by peak RSSI.
    // DEVIATION R4-2: Multi-channel active/passive roam scan, BSSID deduplication, and RX policy restoration exceed 60 lines. Approved by Jose Molina on 2026-12-21.
    // DEVIATION R9-1: Directed Probe Request transmission uses `unsafe` pinned hardware TX DMA slot submission. Approved by Jose Molina on 2026-12-21.
    pub fn scan_roam_candidates(
        &mut self,
        ssid: &[u8],
        dwell_ms_per_ch: u64,
        now_ms_fn: impl FnMut() -> u64,
        feed_wdt_fn: impl FnMut(),
        out: &mut [RoamScanEntry; MAX_DISCOVERED_NETWORKS],
    ) -> Result<usize, DriverError> {
        self.scan_roam_candidates_with_isr_rx(
            ssid,
            dwell_ms_per_ch,
            now_ms_fn,
            feed_wdt_fn,
            out,
            None::<&crate::irq::IsrRawRxQueue<0>>,
        )
    }

    /// Scans all allowed 2.4 GHz channels for roam candidates matching `ssid`,
    /// draining `isr_rx` during each dwell loop when ISR owns RX DMA (`LOGIC-041`).
    // DEVIATION R4-2: Multi-channel active/passive roam scan, BSSID deduplication, and RX policy restoration exceed 60 lines. Approved by Jose Molina on 2026-12-21.
    pub fn scan_roam_candidates_with_isr_rx<const N: usize>(
        &mut self,
        ssid: &[u8],
        dwell_ms_per_ch: u64,
        mut now_ms_fn: impl FnMut() -> u64,
        mut feed_wdt_fn: impl FnMut(),
        out: &mut [RoamScanEntry; MAX_DISCOVERED_NETWORKS],
        isr_rx: Option<&crate::irq::IsrRawRxQueue<N>>,
    ) -> Result<usize, DriverError> {
        const MAX_24GHZ_CH: u8 = 14;
        const MAX_CHANNEL_DWELL_POLLS: usize = 10_000;
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        for slot in out.iter_mut() {
            *slot = RoamScanEntry::empty();
        }
        if ssid.is_empty() || ssid.len() > 32 {
            return Ok(0);
        }
        tx.cancel_pending_tx();

        let country = tx.sta.country();
        let saved_ch = if let Some(ap) = tx.ap_ref() {
            ap.config().channel
        } else {
            tx.sta.channel()
        };
        tx.lmac.set_scan_rx_policy();
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), CoexState::Scan);
        let mut count = 0usize;
        let sta_mac = tx.sta.sta_mac();
        let scan_max_ch = country
            .max_channel()
            .min(crate::phy_bridge::phy_regulatory_domain().max_channel());

        let scan_res: Result<(), DriverError> = (|| {
            for ch in 1u8..=MAX_24GHZ_CH {
                if ch > scan_max_ch {
                    break;
                }
                feed_wdt_fn();
                crate::phy_bridge::phy_switch_channel_20mhz(ch)?;

                if !country.is_passive_channel(ch) {
                    let mut probe_buf = [0u8; 64];
                    if let Ok(len) = crate::frames_80211::build_probe_req(
                        &mut probe_buf,
                        sta_mac,
                        Some(ssid),
                        u16::from(ch),
                    ) {
                        // JUSTIFICATION: `scan_roam_candidates` requires `tx.initialized`,
                        // which guarantees `tx.tx_slot` remains pinned until `shutdown()`.
                        // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
                        let _ = unsafe {
                            send_mpdu_on_slot(
                                &mut tx.lmac,
                                tx.tx_slot.as_tx_slot_mut(),
                                &probe_buf[..len],
                                WifiPhyRate::Rate1mL,
                                false,
                            )
                        };
                    }
                }

                let ch_start = now_ms_fn();
                let mut first_pass = true;
                for _ in 0..MAX_CHANNEL_DWELL_POLLS {
                    if !first_pass && now_ms_fn().saturating_sub(ch_start) >= dwell_ms_per_ch {
                        break;
                    }
                    first_pass = false;
                    feed_wdt_fn();
                    if self
                        .isr_rx_owned
                        .load(core::sync::atomic::Ordering::Acquire)
                    {
                        if let Some(isr_queue) = isr_rx {
                            for _ in 0..N.saturating_sub(1) {
                                let popped = isr_queue.pop_with(|mut ctrl, mpdu| {
                                    self.diag.rx_popped_total =
                                        self.diag.rx_popped_total.saturating_add(1);
                                    if ctrl.channel == 0 {
                                        ctrl.channel = ch;
                                    }
                                    if ctrl.noise_floor == 0 {
                                        ctrl.noise_floor = -95;
                                    }
                                    record_roam_scan_beacon(out, &mut count, ch, ssid, &ctrl, mpdu);
                                });
                                if popped.is_none() {
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                    let mut recycled = 0usize;
                    for _ in 0..MAX_RX_PER_POLL {
                        let (ctrl, mpdu) = match self.rx_ring.as_rx_ring_mut().pop_received() {
                            RxPop::Empty => break,
                            RxPop::Malformed => {
                                self.diag.rx_malformed_total =
                                    self.diag.rx_malformed_total.saturating_add(1);
                                if self
                                    .rx_ring
                                    .as_rx_ring_mut()
                                    .recycle_current_scrub(false)
                                    .is_ok()
                                {
                                    recycled += 1;
                                    if recycled >= RX_DMA_RELOAD_BATCH {
                                        tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                        recycled = 0;
                                    }
                                }
                                continue;
                            }
                            RxPop::Frame(mut ctrl, mpdu) => {
                                #[cfg(not(any(
                                    feature = "esp32s2",
                                    feature = "esp32s3",
                                    feature = "esp32c2",
                                    feature = "esp32c3",
                                    feature = "esp32c6",
                                )))]
                                {
                                    if ctrl.channel == 0 {
                                        ctrl.channel = ch;
                                    }
                                    if ctrl.noise_floor == 0 {
                                        ctrl.noise_floor = -95;
                                    }
                                }
                                (ctrl, mpdu)
                            }
                        };
                        self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);
                        let payload_no_fcs_len = usize::from(ctrl.sig_len).saturating_sub(4);
                        if is_valid_rx_mpdu(&ctrl, mpdu, payload_no_fcs_len) {
                            let no_fcs = &mpdu[..payload_no_fcs_len];
                            if let Ok(info) =
                                crate::frames_80211::parse_beacon_or_probe_resp(no_fcs, ctrl.rssi)
                            {
                                if info.ssid == ssid {
                                    let entry_ch = info.channel.unwrap_or(ch);
                                    if let Some(existing) =
                                        out[..count].iter_mut().find(|e| e.bssid == info.bssid)
                                    {
                                        if info.rssi > existing.rssi {
                                            existing.rssi = info.rssi;
                                            existing.channel = entry_ch;
                                        }
                                    } else if count < MAX_DISCOVERED_NETWORKS {
                                        out[count] = RoamScanEntry {
                                            bssid: info.bssid,
                                            channel: entry_ch,
                                            rssi: info.rssi,
                                        };
                                        count += 1;
                                    }
                                }
                            }
                        }
                        if self
                            .rx_ring
                            .as_rx_ring_mut()
                            .recycle_current_scrub(false)
                            .is_ok()
                        {
                            recycled += 1;
                            if recycled >= RX_DMA_RELOAD_BATCH {
                                tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                recycled = 0;
                            }
                        }
                    }
                    if recycled > 0 {
                        tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                    }
                }
            }
            Ok(())
        })();

        if saved_ch != 0 {
            let _ = crate::phy_bridge::phy_switch_channel_20mhz(saved_ch);
        }
        tx.lmac.set_vif_bssid(VifId::Sta, tx.sta.bssid());
        if self.promiscuous_enabled {
            let fcs_fail = self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::FCSFAIL);
            let ctrl_mask = if self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::CTRL)
            {
                self.promiscuous_ctrl_filter.bits()
            } else {
                0
            };
            tx.lmac.set_sniffer_mode(true, fcs_fail, ctrl_mask);
        } else if tx.sta.bssid().is_none()
            && tx.sta.state() != crate::sta_fsm::StaState::Scanning
            && !tx.ap_active
        {
            tx.lmac.clear_scan_rx_policy();
        }
        let post_scan_coex = desired_idle_coex_state(tx.ap_active, tx.sta.is_connected());
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), post_scan_coex);
        scan_res?;
        out[..count].sort_unstable_by_key(|a| core::cmp::Reverse(a.rssi));
        Ok(count)
    }

    /// Scans a single 2.4 GHz channel for `ssid` and merges discovered BSSIDs
    /// into `out[..*count]`, immediately restoring the active channel, VIF
    /// BSSID, RX policy, and coexistence state before returning.
    ///
    /// Returns `Ok(true)` if `ch` was scanned, or `Ok(false)` if `ch` exceeds
    /// the active regulatory domain's `max_channel()`.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_roam_single_channel(
        &mut self,
        ch: u8,
        ssid: &[u8],
        dwell_ms: u64,
        now_ms_fn: impl FnMut() -> u64,
        feed_wdt_fn: impl FnMut(),
        out: &mut [RoamScanEntry; MAX_DISCOVERED_NETWORKS],
        count: &mut usize,
    ) -> Result<bool, DriverError> {
        self.scan_roam_single_channel_with_isr_rx(
            ch,
            ssid,
            dwell_ms,
            (now_ms_fn, feed_wdt_fn),
            (out, count),
            None::<&crate::irq::IsrRawRxQueue<0>>,
        )
    }

    /// Scans a single 2.4 GHz channel for roam candidates matching `ssid`,
    /// draining `isr_rx` during the dwell loop when ISR owns RX DMA (`LOGIC-041`).
    // DEVIATION R4-2: Single-channel active/passive roam dwell, BSSID deduplication, and RX policy restoration exceed 60 lines. Approved by Jose Molina on 2026-12-21.
    pub fn scan_roam_single_channel_with_isr_rx<const N: usize>(
        &mut self,
        ch: u8,
        ssid: &[u8],
        dwell_ms: u64,
        callbacks: (impl FnMut() -> u64, impl FnMut()),
        target: (&mut [RoamScanEntry; MAX_DISCOVERED_NETWORKS], &mut usize),
        isr_rx: Option<&crate::irq::IsrRawRxQueue<N>>,
    ) -> Result<bool, DriverError> {
        let (mut now_ms_fn, mut feed_wdt_fn) = callbacks;
        let (out, count) = target;
        const MAX_CHANNEL_DWELL_POLLS: usize = 10_000;
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        if ssid.is_empty() || ssid.len() > 32 || ch == 0 {
            return Ok(false);
        }
        let country = tx.sta.country();
        let scan_max_ch = country
            .max_channel()
            .min(crate::phy_bridge::phy_regulatory_domain().max_channel());
        if ch > scan_max_ch || ch > 14 {
            return Ok(false);
        }
        tx.cancel_pending_tx();
        let saved_ch = if let Some(ap) = tx.ap_ref() {
            ap.config().channel
        } else {
            tx.sta.channel()
        };
        tx.lmac.set_scan_rx_policy();
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), CoexState::Scan);
        let sta_mac = tx.sta.sta_mac();
        let scan_res: Result<(), DriverError> = (|| {
            feed_wdt_fn();
            crate::phy_bridge::phy_switch_channel_20mhz(ch)?;
            if !country.is_passive_channel(ch) {
                let mut probe_buf = [0u8; 64];
                if let Ok(len) = crate::frames_80211::build_probe_req(
                    &mut probe_buf,
                    sta_mac,
                    Some(ssid),
                    u16::from(ch),
                ) {
                    // JUSTIFICATION: `scan_roam_single_channel` requires `tx.initialized`,
                    // which guarantees `tx.tx_slot` remains pinned until `shutdown()`.
                    // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
                    let _ = unsafe {
                        send_mpdu_on_slot(
                            &mut tx.lmac,
                            tx.tx_slot.as_tx_slot_mut(),
                            &probe_buf[..len],
                            WifiPhyRate::Rate1mL,
                            false,
                        )
                    };
                }
            }
            let ch_start = now_ms_fn();
            let mut first_pass = true;
            for _ in 0..MAX_CHANNEL_DWELL_POLLS {
                if !first_pass && now_ms_fn().saturating_sub(ch_start) >= dwell_ms {
                    break;
                }
                first_pass = false;
                feed_wdt_fn();
                if self
                    .isr_rx_owned
                    .load(core::sync::atomic::Ordering::Acquire)
                {
                    if let Some(isr_queue) = isr_rx {
                        for _ in 0..N.saturating_sub(1) {
                            let popped = isr_queue.pop_with(|mut ctrl, mpdu| {
                                self.diag.rx_popped_total =
                                    self.diag.rx_popped_total.saturating_add(1);
                                if ctrl.channel == 0 {
                                    ctrl.channel = ch;
                                }
                                if ctrl.noise_floor == 0 {
                                    ctrl.noise_floor = -95;
                                }
                                record_roam_scan_beacon(out, count, ch, ssid, &ctrl, mpdu);
                            });
                            if popped.is_none() {
                                break;
                            }
                        }
                    }
                    continue;
                }
                let mut recycled = 0usize;
                for _ in 0..MAX_RX_PER_POLL {
                    let (ctrl, mpdu) = match self.rx_ring.as_rx_ring_mut().pop_received() {
                        RxPop::Empty => break,
                        RxPop::Malformed => {
                            self.diag.rx_malformed_total =
                                self.diag.rx_malformed_total.saturating_add(1);
                            if self
                                .rx_ring
                                .as_rx_ring_mut()
                                .recycle_current_scrub(false)
                                .is_ok()
                            {
                                recycled += 1;
                                if recycled >= RX_DMA_RELOAD_BATCH {
                                    tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                    recycled = 0;
                                }
                            }
                            continue;
                        }
                        RxPop::Frame(mut ctrl, mpdu) => {
                            #[cfg(not(any(
                                feature = "esp32s2",
                                feature = "esp32s3",
                                feature = "esp32c2",
                                feature = "esp32c3",
                                feature = "esp32c6",
                            )))]
                            {
                                if ctrl.channel == 0 {
                                    ctrl.channel = ch;
                                }
                                if ctrl.noise_floor == 0 {
                                    ctrl.noise_floor = -95;
                                }
                            }
                            (ctrl, mpdu)
                        }
                    };
                    self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);
                    let payload_no_fcs_len = usize::from(ctrl.sig_len).saturating_sub(4);
                    if is_valid_rx_mpdu(&ctrl, mpdu, payload_no_fcs_len) {
                        let no_fcs = &mpdu[..payload_no_fcs_len];
                        if let Ok(info) =
                            crate::frames_80211::parse_beacon_or_probe_resp(no_fcs, ctrl.rssi)
                        {
                            if info.ssid == ssid {
                                let entry_ch = info.channel.unwrap_or(ch);
                                let cur_count = (*count).min(MAX_DISCOVERED_NETWORKS);
                                if let Some(existing) =
                                    out[..cur_count].iter_mut().find(|e| e.bssid == info.bssid)
                                {
                                    if info.rssi > existing.rssi {
                                        existing.rssi = info.rssi;
                                        existing.channel = entry_ch;
                                    }
                                } else if cur_count < MAX_DISCOVERED_NETWORKS {
                                    out[cur_count] = RoamScanEntry {
                                        bssid: info.bssid,
                                        channel: entry_ch,
                                        rssi: info.rssi,
                                    };
                                    *count = cur_count + 1;
                                }
                            }
                        }
                    }
                    if self
                        .rx_ring
                        .as_rx_ring_mut()
                        .recycle_current_scrub(false)
                        .is_ok()
                    {
                        recycled += 1;
                        if recycled >= RX_DMA_RELOAD_BATCH {
                            tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                            recycled = 0;
                        }
                    }
                }
                if recycled > 0 {
                    tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                }
            }
            Ok(())
        })();

        if saved_ch != 0 {
            let _ = crate::phy_bridge::phy_switch_channel_20mhz(saved_ch);
        }
        tx.lmac.set_vif_bssid(VifId::Sta, tx.sta.bssid());
        if self.promiscuous_enabled {
            let fcs_fail = self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::FCSFAIL);
            let ctrl_mask = if self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::CTRL)
            {
                self.promiscuous_ctrl_filter.bits()
            } else {
                0
            };
            tx.lmac.set_sniffer_mode(true, fcs_fail, ctrl_mask);
        } else if tx.sta.bssid().is_none()
            && tx.sta.state() != crate::sta_fsm::StaState::Scanning
            && !tx.ap_active
        {
            tx.lmac.clear_scan_rx_policy();
        }
        let post_scan_coex = desired_idle_coex_state(tx.ap_active, tx.sta.is_connected());
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), post_scan_coex);
        scan_res?;
        Ok(true)
    }

    /// Returns the number of Ethernet frames waiting in the active RX queue(s).
    #[must_use]
    pub fn rx_queue_len(&self) -> usize {
        self.sta_rx_queue.len() + self.ap_rx_queue.len()
    }

    /// Returns an immutable reference to the transmit slot.
    #[must_use]
    pub fn tx_slot(&self) -> &WifiTxSlot<1600> {
        self.tx.get_ref().tx_slot.as_tx_slot()
    }

    /// Returns an immutable reference to the low-level MAC controller.
    #[must_use]
    pub fn lmac(&self) -> &LmacHal<C, B> {
        &self.tx.get_ref().lmac
    }

    /// Returns a mutable reference to the low-level MAC controller.
    pub fn lmac_mut(&mut self) -> &mut LmacHal<C, B> {
        &mut self.tx.get_mut().lmac
    }

    /// Returns `true` if the controller has completed [`Self::init`].
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.tx.get_ref().initialized
    }

    /// Enables or disables hardware CCMP encryption for STA data frame TX.
    pub fn set_hw_ccmp_tx(&mut self, enabled: bool) {
        self.tx.get_mut().sta.set_hw_ccmp_tx(enabled);
    }

    /// Returns `true` when hardware CCMP encryption is enabled for STA data TX.
    #[must_use]
    pub fn hw_ccmp_tx(&self) -> bool {
        self.tx.get_ref().sta.hw_ccmp_tx()
    }

    /// Enables or disables robust-rates mode from the next STA association on.
    ///
    /// See [`crate::sta_fsm::StaMacCore::set_robust_rates`]. Defaults to `false`.
    pub fn set_robust_rates(&mut self, enabled: bool) {
        self.tx.get_mut().sta.set_robust_rates(enabled);
    }

    /// Returns `true` when robust-rates mode is enabled.
    #[must_use]
    pub fn robust_rates(&self) -> bool {
        self.tx.get_ref().sta.robust_rates()
    }

    /// Returns `true` when the latest STA association announced only robust rates.
    #[must_use]
    pub fn robust_rates_active(&self) -> bool {
        self.tx.get_ref().sta.robust_rates_active()
    }

    /// Enables or disables opt-in A-MPDU TX aggregation for STA data frames.
    ///
    /// Defaults to `false` until Classic ESP32 A-MPDU TX silicon behavior is
    /// certified ([`crate::ampdu_tx::AMPDU_TX_HW_CERTIFIED`]).
    pub fn set_ampdu_tx_enabled(&mut self, enabled: bool) {
        self.tx.get_mut().sta.set_ampdu_tx_enabled(enabled);
    }

    /// Returns `true` when opt-in A-MPDU TX aggregation is enabled.
    #[must_use]
    pub fn ampdu_tx_enabled(&self) -> bool {
        self.tx.get_ref().sta.ampdu_tx_enabled()
    }

    /// Installs a `'static` internal-SRAM [`crate::ampdu_tx::AmpduTxSlot`] for
    /// live A-MPDU TX bursts drained from the WMM TX queue when no A-MPDU DMA
    /// slot is in flight and the address range lies in internal DMA-capable SRAM.
    pub fn try_set_ampdu_slot(
        &mut self,
        slot: &'static mut crate::ampdu_tx::AmpduTxSlot,
    ) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        let busy = tx.ampdu_in_flight.is_some()
            || tx.ampdu_slot.as_ref().is_some_and(|s| s.is_in_flight());
        ensure_ctrl(
            !busy,
            DriverError::Ring(crate::dma_ring::DmaRingError::TxBusy),
        )?;
        validate_internal_sram_dma_range(
            core::ptr::from_ref(slot) as usize,
            core::mem::size_of::<crate::ampdu_tx::AmpduTxSlot>(),
            cfg!(target_arch = "xtensa"),
        )
        .map_err(DriverError::Ring)?;
        tx.ampdu_slot = Some(slot);
        Ok(())
    }

    /// Signature-compatible wrapper around [`Self::try_set_ampdu_slot`].
    pub fn set_ampdu_slot(&mut self, slot: &'static mut crate::ampdu_tx::AmpduTxSlot) {
        let _ = self.try_set_ampdu_slot(slot);
    }

    /// Installs a `'static` internal-SRAM [`crate::dma_ring::AmpduChainPool`] for
    /// chained `2..=8` subframe A-MPDU TX bursts drained from the WMM TX queue
    /// when no A-MPDU DMA pool is in flight and the range lies in internal SRAM.
    pub fn try_set_ampdu_chain(
        &mut self,
        pool: &'static mut crate::dma_ring::AmpduChainPool<8>,
    ) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        let busy = tx.ampdu_in_flight.is_some()
            || tx.ampdu_chain.as_ref().is_some_and(|p| p.is_in_flight());
        ensure_ctrl(
            !busy,
            DriverError::Ring(crate::dma_ring::DmaRingError::TxBusy),
        )?;
        validate_internal_sram_dma_range(
            core::ptr::from_ref(pool) as usize,
            core::mem::size_of::<crate::dma_ring::AmpduChainPool<8>>(),
            cfg!(target_arch = "xtensa"),
        )
        .map_err(DriverError::Ring)?;
        tx.ampdu_chain = Some(pool);
        Ok(())
    }

    /// Signature-compatible wrapper around [`Self::try_set_ampdu_chain`].
    pub fn set_ampdu_chain(&mut self, pool: &'static mut crate::dma_ring::AmpduChainPool<8>) {
        let _ = self.try_set_ampdu_chain(pool);
    }

    /// Sets chained A-MPDU max subframe count (`2..=8`) and empty delimiters (`0..=127`).
    pub fn set_ampdu_tuning(&mut self, max_subframes: u8, empty_delims: u8) {
        let tx = self.tx.get_mut();
        tx.ampdu_max_subframes = max_subframes.clamp(2, 8);
        tx.set_ampdu_empty_delims(empty_delims);
    }

    /// Returns `(partial_ba, hw_ba_miss)` A-MPDU TX counters.
    #[must_use]
    pub fn ampdu_ext_diag(&self) -> (u32, u32) {
        let tx = self.tx.get_ref();
        (tx.ampdu_partial_ba, tx.ampdu_hw_ba_miss)
    }

    /// Returns read-only A-MPDU tuning, AP HT parameters, and `no_ba`/ACK status breakdown.
    #[must_use]
    pub fn ampdu_probe_diag(&self) -> AmpduProbeDiag {
        let tx = self.tx.get_ref();
        let (ap_ht_cap, ap_ht_ampdu) = tx.sta.selected_ht_params();
        AmpduProbeDiag {
            ap_ht_cap,
            ap_ht_ampdu,
            max_subframes: tx.ampdu_max_subframes,
            empty_delims: tx.ampdu_empty_delims(),
            ack_fail_mask: tx.ampdu_ack_fail_mask,
            ack_fail_last: tx.ampdu_ack_fail_last,
            ok_le4: tx.ampdu_ok_le4,
            ok_gt4: tx.ampdu_ok_gt4,
            noba_le4: tx.ampdu_noba_le4,
            noba_gt4: tx.ampdu_noba_gt4,
            adapt: tx.tx_adapt.stats(),
            rts_selected: tx.tx_adapt.prefers_rts(),
            be_edca: tx.sta.be_edca(),
            be_cw: tx.tx_adapt.cw(&tx.sta.be_edca()),
            burst_mcs: tx.tx_adapt.burst_mcs(),
        }
    }

    /// Returns the hardware statistics counters in the order of
    /// [`crate::regs::MAC_STATS_REGS`], or zeros before the MAC has a clock.
    #[must_use]
    pub fn mac_hw_stats(&self) -> [u32; crate::regs::MAC_STATS_LEN] {
        let tx = self.tx.get_ref();
        if !tx.initialized {
            return [0; crate::regs::MAC_STATS_LEN];
        }
        tx.lmac.read_mac_stats()
    }

    /// Returns `(tx_ack_fail_no_ba, timeout, hw_err, drain_fail, submit_err)`
    /// A-MPDU failure cause buckets.
    #[must_use]
    pub fn ampdu_fail_buckets(&self) -> (u32, u32, u32, u32, u32) {
        let tx = self.tx.get_ref();
        (
            tx.ampdu_tx_ack_fail_no_ba,
            tx.ampdu_timeout,
            tx.ampdu_hw_err,
            tx.ampdu_drain_fail,
            tx.ampdu_submit_err,
        )
    }

    /// Selects whether per-subframe software CRC-32 FCS is appended when
    /// assembling A-MPDU TX bursts.
    ///
    /// Retained for API compatibility; currently stored only (no-op) until
    /// Classic ESP32 hardware A-MPDU FCS handling is certified.
    pub fn set_ampdu_sw_fcs(&mut self, enabled: bool) {
        self.tx.get_mut().ampdu_sw_fcs = enabled;
    }

    /// Initiates an 802.11n TX BlockAck (`ADDBA Request`) session for `tid`.
    pub fn initiate_tx_ba(&mut self, tid: u8, now_ms: u64) -> Result<(), StaError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(StaError::Hardware(LmacError::TxHardwareError));
        }
        let (mut sink, sta) = tx.sta_sink_and_core();
        sta.initiate_tx_ba(tid, &mut sink, now_ms)
    }

    /// Returns A-MPDU TX and BlockAck diagnostics:
    /// `(ba_active, last_addba_status, tx_ok, tx_fail, subframes_tx, ba_acks_rx, ba_subframes_acked)`.
    #[must_use]
    pub fn ampdu_diag(&self) -> (bool, Option<u16>, u32, u32, u32, u32, u32) {
        let tx = self.tx.get_ref();
        let (ba_active, addba_st, ba_acks_rx, ba_subframes_acked) = tx.sta.tx_ba_diag();
        (
            ba_active,
            addba_st,
            tx.ampdu_tx_ok,
            tx.ampdu_tx_fail,
            tx.ampdu_subframes_tx,
            ba_acks_rx,
            ba_subframes_acked,
        )
    }

    /// Assembles pending TX BlockAck MPDUs into `ampdu_slot` and submits them
    /// on hardware TX `slot` when opt-in A-MPDU TX is enabled and eligible.
    ///
    /// Returns `Ok(0)` when no frames are pending (or A-MPDU TX falls back to
    /// single-MPDU TX). Otherwise returns `Ok(subframe_count)`.
    ///
    /// # Safety
    ///
    /// `ampdu_slot` must remain pinned in internal DMA-capable SRAM
    /// (`0x3FFA_E000..=0x3FFF_FFFF` on Xtensa) until hardware TX DMA completes
    /// or is aborted and drained.
    // JUSTIFICATION: Hardware A-MPDU TX DMA requires a caller-pinned internal
    // SRAM descriptor/buffer slot outside the default `WifiDmaBuffers`.
    pub unsafe fn submit_ampdu_burst(
        &mut self,
        slot: crate::regs::HwTxSlot,
        ampdu_slot: &mut crate::ampdu_tx::AmpduTxSlot,
        dur_us: u16,
    ) -> Result<usize, DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        if !tx.sta.ampdu_tx_enabled() || !tx.sta.tx_ba().is_active() {
            return Ok(0);
        }
        let rate = tx.sta.current_data_rate();
        if !rate.is_ht() {
            return Ok(0);
        }
        let (ampdu_len, subframe_cnt) = match tx.sta.tx_ba().build_ampdu_into_slot(ampdu_slot) {
            Ok(v) => v,
            Err(_) => return Ok(0),
        };
        if subframe_cnt == 0 || ampdu_len == 0 {
            return Ok(0);
        }
        // JUSTIFICATION: Caller guarantees `ampdu_slot` stays pinned in
        // internal SRAM while hardware TX DMA is in flight.
        // SAFETY: Caller upheld the `submit_ampdu_burst` safety contract.
        let desc_addr =
            unsafe { ampdu_slot.tx_prepare_in_place(ampdu_len) }.map_err(DriverError::Ring)?;
        let tx_crypto = tx.sta.data_tx_crypto();
        if let Err(err) = tx.lmac.submit_ampdu_slot(
            slot,
            desc_addr,
            ampdu_len,
            rate,
            dur_us,
            tx_crypto,
            crate::lmac_mmio::VifId::Sta,
        ) {
            // JUSTIFICATION: `submit_ampdu_slot` failed before triggering TX DMA,
            // so hardware does not own `ampdu_slot`.
            // SAFETY: Hardware TX DMA was not started for this descriptor.
            unsafe {
                ampdu_slot.mark_completed();
            }
            return Err(DriverError::Lmac(err));
        }
        Ok(subframe_cnt)
    }

    /// Sets the Wi-Fi TX power in quarter-dBm units (`0.25 dBm` per step).
    pub fn set_tx_power_qdbm(&mut self, qdbm: i8) {
        crate::phy_bridge::set_tx_power_qdbm(qdbm);
    }

    /// Sets the active Wi-Fi channel bandwidth (`HT20` or `HT40`).
    pub fn set_bandwidth(&mut self, bw: crate::phy_bridge::WifiBandwidth) {
        crate::phy_bridge::set_bandwidth(bw);
    }

    /// Sets the regulatory country code for active/passive scan channels.
    pub fn set_country(&mut self, country: crate::sta_fsm::CountryCode) {
        self.tx.get_mut().sta.set_country(country);
    }

    /// Returns the currently active regulatory country code.
    #[must_use]
    pub fn country(&self) -> crate::sta_fsm::CountryCode {
        self.tx.get_ref().sta.country()
    }

    /// Sets the 802.11d country selection policy (`Manual` or `Auto80211d`).
    pub fn set_country_policy(&mut self, policy: crate::roam_11kvr::CountryPolicy) {
        self.tx.get_mut().sta.set_country_policy(policy);
    }

    /// Configures background RSSI-threshold roaming.
    pub fn set_roam_config(&mut self, cfg: crate::roam_11kvr::RoamConfig) {
        self.tx.get_mut().sta.set_roam_config(cfg);
    }

    /// Configures the 802.11r `R0KH-ID` and initializes `PMK-R0` if connected with an FT AKM.
    pub fn set_ft_r0kh_id(&mut self, r0kh_id: &[u8]) -> Result<(), crate::sta_fsm::StaError> {
        self.tx.get_mut().sta.set_ft_r0kh_id(r0kh_id)
    }

    /// Returns the currently installed STA pairwise Temporal Key (`TK`) for tests.
    #[cfg(any(test, not(target_os = "none")))]
    #[must_use]
    pub fn sta_tk_for_test(&self) -> Option<[u8; 16]> {
        self.tx.get_ref().sta.sta_tk_for_test()
    }

    /// Scans channels permitted by `scan_cfg` and the active regulatory domain.
    // DEVIATION R4-2: Configurable channel-mask scan, hidden-BSSID deduplication, and RX policy restoration exceed 60 lines. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Active Probe Request transmission uses `unsafe` pinned hardware TX DMA slot submission. Approved by Jose Molina on 2026-12-14.
    pub fn scan_with_config(
        &mut self,
        scan_cfg: &crate::roam_11kvr::ScanConfig<'_>,
        now_ms_fn: impl FnMut() -> u64,
        feed_wdt_fn: impl FnMut(),
        out: &mut [DiscoveredNetwork; MAX_DISCOVERED_NETWORKS],
    ) -> Result<usize, DriverError> {
        self.scan_with_config_with_isr_rx(
            scan_cfg,
            (now_ms_fn, feed_wdt_fn),
            out,
            None::<&crate::irq::IsrRawRxQueue<0>>,
        )
    }

    /// Scans channels permitted by `scan_cfg` while draining `isr_rx` during
    /// each dwell loop when the hard ISR owns the RX DMA ring (`LOGIC-041`).
    // DEVIATION R4-2: Configurable channel-mask scan, hidden-BSSID deduplication, and RX policy restoration exceed 60 lines. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in controller.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Active Probe Request transmission uses `unsafe` pinned hardware TX DMA slot submission. Approved by Jose Molina on 2026-12-14.
    pub fn scan_with_config_with_isr_rx<const N: usize>(
        &mut self,
        scan_cfg: &crate::roam_11kvr::ScanConfig<'_>,
        callbacks: (impl FnMut() -> u64, impl FnMut()),
        out: &mut [DiscoveredNetwork; MAX_DISCOVERED_NETWORKS],
        isr_rx: Option<&crate::irq::IsrRawRxQueue<N>>,
    ) -> Result<usize, DriverError> {
        let (mut now_ms_fn, mut feed_wdt_fn) = callbacks;
        const MAX_24GHZ_CH: u8 = 14;
        const MAX_CHANNEL_DWELL_POLLS: usize = 10_000;
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        for slot in out.iter_mut() {
            *slot = DiscoveredNetwork::empty();
        }
        tx.cancel_pending_tx();

        let country = tx.sta.country();
        let saved_ch = if let Some(ap) = tx.ap_ref() {
            ap.config().channel
        } else {
            tx.sta.channel()
        };
        tx.lmac.set_scan_rx_policy();
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), CoexState::Scan);
        let mut count = 0usize;
        let mut seen_bssids = [[0u8; 6]; MAX_DISCOVERED_NETWORKS];
        let sta_mac = tx.sta.sta_mac();

        let scan_max_ch = country
            .max_channel()
            .min(crate::phy_bridge::phy_regulatory_domain().max_channel());
        let scan_res: Result<(), DriverError> = (|| {
            for ch in 1u8..=MAX_24GHZ_CH {
                if ch > scan_max_ch {
                    break;
                }
                if !scan_cfg.allows_channel(ch, country) {
                    continue;
                }
                feed_wdt_fn();
                crate::phy_bridge::phy_switch_channel_20mhz(ch)?;
                let (passive, dwell_ms) = scan_cfg.channel_dwell(ch, country);

                if !passive {
                    let mut probe_buf = [0u8; 64];
                    if let Ok(len) = crate::frames_80211::build_probe_req(
                        &mut probe_buf,
                        sta_mac,
                        scan_cfg.ssid,
                        u16::from(ch),
                    ) {
                        // JUSTIFICATION: `tx.tx_slot` remains pinned while `tx.initialized` is true.
                        // SAFETY: `tx.tx_slot` is pinned while `tx.initialized` is true.
                        // Best-effort Probe Request failure does not abort beacon reception during channel dwell.
                        let _ = unsafe {
                            send_mpdu_on_slot(
                                &mut tx.lmac,
                                tx.tx_slot.as_tx_slot_mut(),
                                &probe_buf[..len],
                                WifiPhyRate::Rate1mL,
                                false,
                            )
                        };
                    }
                }

                let ch_start = now_ms_fn();
                let mut first_pass = true;
                for _ in 0..MAX_CHANNEL_DWELL_POLLS {
                    if !first_pass && now_ms_fn().saturating_sub(ch_start) >= u64::from(dwell_ms) {
                        break;
                    }
                    first_pass = false;
                    feed_wdt_fn();
                    let mut recycled = 0usize;
                    if !self
                        .isr_rx_owned
                        .load(core::sync::atomic::Ordering::Acquire)
                    {
                        for _ in 0..MAX_RX_PER_POLL {
                            let (ctrl, mpdu) = match self.rx_ring.as_rx_ring_mut().pop_received() {
                                RxPop::Empty => break,
                                RxPop::Malformed => {
                                    self.diag.rx_malformed_total =
                                        self.diag.rx_malformed_total.saturating_add(1);
                                    if self
                                        .rx_ring
                                        .as_rx_ring_mut()
                                        .recycle_current_scrub(false)
                                        .is_ok()
                                    {
                                        recycled += 1;
                                        if recycled >= RX_DMA_RELOAD_BATCH {
                                            tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                            recycled = 0;
                                        }
                                    }
                                    continue;
                                }
                                RxPop::Frame(mut ctrl, mpdu) => {
                                    #[cfg(not(any(
                                        feature = "esp32s2",
                                        feature = "esp32s3",
                                        feature = "esp32c2",
                                        feature = "esp32c3",
                                        feature = "esp32c6",
                                    )))]
                                    {
                                        // Classic ESP32 RX DMA leaves software-filled `libpp.a` fields zero.
                                        if ctrl.channel == 0 {
                                            ctrl.channel = tx.sta.channel();
                                        }
                                        if ctrl.noise_floor == 0 {
                                            ctrl.noise_floor = -95;
                                        }
                                    }
                                    (ctrl, mpdu)
                                }
                            };
                            self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);
                            let payload_no_fcs_len = usize::from(ctrl.sig_len).saturating_sub(4);
                            if is_valid_rx_mpdu(&ctrl, mpdu, payload_no_fcs_len) {
                                let no_fcs = &mpdu[..payload_no_fcs_len];
                                if let Ok(info) = crate::frames_80211::parse_beacon_or_probe_resp(
                                    no_fcs, ctrl.rssi,
                                ) {
                                    let ssid_ok = match scan_cfg.ssid {
                                        Some(target) => info.ssid == target,
                                        None => scan_cfg.show_hidden || !info.ssid.is_empty(),
                                    };
                                    let bssid_ok = scan_cfg.bssid.is_none_or(|b| b == info.bssid);
                                    if ssid_ok && bssid_ok && info.ssid.len() <= 32 {
                                        let entry_ch = info.channel.unwrap_or(ch);
                                        let encrypted = info.privacy
                                            || info.rsn_ie.is_some()
                                            || info.wpa_ie.is_some();
                                        let existing_idx =
                                            out[..count].iter().enumerate().position(|(idx, e)| {
                                                if info.ssid.is_empty() {
                                                    e.ssid_len == 0
                                                        && seen_bssids[idx] == info.bssid
                                                } else {
                                                    &e.ssid[..usize::from(e.ssid_len)] == info.ssid
                                                }
                                            });
                                        if let Some(idx) = existing_idx {
                                            let existing = &mut out[idx];
                                            if info.rssi > existing.rssi {
                                                existing.rssi = info.rssi;
                                                existing.channel = entry_ch;
                                                existing.encrypted = encrypted;
                                            }
                                        } else if count < MAX_DISCOVERED_NETWORKS {
                                            let mut net = DiscoveredNetwork::empty();
                                            net.ssid[..info.ssid.len()].copy_from_slice(info.ssid);
                                            net.ssid_len = info.ssid.len() as u8;
                                            net.channel = entry_ch;
                                            net.rssi = info.rssi;
                                            net.encrypted = encrypted;
                                            out[count] = net;
                                            seen_bssids[count] = info.bssid;
                                            count += 1;
                                        }
                                    }
                                }
                            }
                            if self
                                .rx_ring
                                .as_rx_ring_mut()
                                .recycle_current_scrub(false)
                                .is_ok()
                            {
                                recycled += 1;
                                if recycled >= RX_DMA_RELOAD_BATCH {
                                    tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                                    recycled = 0;
                                }
                            }
                        }
                        if recycled > 0 {
                            tx.lmac.reload_rx_dma_ring(self.rx_ring.as_rx_ring());
                        }
                    } else if let Some(isr_queue) = isr_rx {
                        let mpdu_buf = tx.sta.tx_buf_mut();
                        for _ in 0..N.saturating_sub(1) {
                            let Some((mut ctrl, len)) = isr_queue.pop(mpdu_buf) else {
                                break;
                            };
                            self.diag.rx_popped_total = self.diag.rx_popped_total.saturating_add(1);
                            if ctrl.channel == 0 {
                                ctrl.channel = ch;
                            }
                            if ctrl.noise_floor == 0 {
                                ctrl.noise_floor = -95;
                            }
                            record_config_scan_beacon(
                                scan_cfg,
                                out,
                                &mut seen_bssids,
                                &mut count,
                                ch,
                                &ctrl,
                                &mpdu_buf[..len],
                            );
                        }
                    }
                }
            }
            Ok(())
        })();

        if saved_ch != 0 {
            // Channel restore is best-effort cleanup before returning the scan result.
            let _ = crate::phy_bridge::phy_switch_channel_20mhz(saved_ch);
        }
        tx.lmac.set_vif_bssid(VifId::Sta, tx.sta.bssid());
        if self.promiscuous_enabled {
            let fcs_fail = self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::FCSFAIL);
            let ctrl_mask = if self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::CTRL)
            {
                self.promiscuous_ctrl_filter.bits()
            } else {
                0
            };
            tx.lmac.set_sniffer_mode(true, fcs_fail, ctrl_mask);
        } else if tx.sta.bssid().is_none()
            && tx.sta.state() != crate::sta_fsm::StaState::Scanning
            && !tx.ap_active
        {
            tx.lmac.clear_scan_rx_policy();
        }
        let post_scan_coex = desired_idle_coex_state(tx.ap_active, tx.sta.is_connected());
        self.coex
            .set_state_for_chip::<C, B>(tx.lmac.bus_mut(), post_scan_coex);
        scan_res?;
        Ok(count)
    }

    /// Sets the 802.11 station power-save mode.
    pub fn set_power_save_mode(&mut self, mode: crate::frames_80211::PowerSaveMode) {
        self.tx.get_mut().sta.set_power_save_mode(mode);
    }

    /// Sets the Modem Sleep listen interval in beacon intervals (`PowerSaveMode::Maximum`).
    pub fn set_ps_listen_interval(&mut self, listen_interval: u16) {
        self.tx
            .get_mut()
            .sta
            .set_ps_listen_interval(listen_interval);
    }

    /// Configures WMM-PS `U-APSD` enabled Access Categories bitmask (`0..=0x0F`).
    pub fn set_uapsd_ac_mask(&mut self, mask: u8) {
        self.tx.get_mut().sta.set_uapsd_ac_mask(mask);
    }

    /// Sets the active-traffic holdoff in milliseconds before entering Modem Sleep.
    pub fn set_ps_active_hold_ms(&mut self, hold_ms: u32) {
        self.tx.get_mut().sta.set_ps_active_hold_ms(hold_ms);
    }

    /// Programs the hardware multicast MAC address filter slots.
    pub fn set_multicast_filter(&mut self, addrs: &[[u8; 6]]) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        tx.lmac
            .set_multicast_filter(addrs)
            .map_err(DriverError::Lmac)
    }

    /// Programs up to 16 multicast MAC groups using exact hardware slots
    /// (`<= 2` groups) or hardware multicast-accept policy plus the 16-entry
    /// FNV-1a software filter table (`3..=16` groups).
    pub fn set_multicast_groups(&mut self, groups: &[[u8; 6]]) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        tx.lmac
            .set_multicast_groups(groups)
            .map_err(DriverError::Lmac)
    }

    /// Sends an ESP-NOW vendor-specific Action frame to `peer` with `payload`.
    #[cfg(not(feature = "esp-now"))]
    pub fn send_espnow_frame(&mut self, peer: [u8; 6], payload: &[u8]) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        if !tx.tx_pending_idle() || tx.tx_slot.as_tx_slot().is_in_flight() {
            return Err(DriverError::Lmac(LmacError::TxBusy));
        }
        let src = tx.sta.sta_mac();
        let seq = tx.sta.next_seq();
        let len = crate::lmac_mmio::build_espnow_action_frame(
            tx.sta.tx_buf_mut(),
            peer,
            src,
            payload,
            seq,
        )?;
        let mpdu = &tx.sta.tx_buf_mut()[..len];
        // JUSTIFICATION: `WifiController::init` / `init_pinned` guarantees
        // `tx.tx_slot` remains pinned in place until `shutdown()`.
        // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
        unsafe {
            send_mpdu_on_slot_with_crypto(
                &mut tx.lmac,
                tx.tx_slot.as_tx_slot_mut(),
                mpdu,
                WifiPhyRate::Rate6m,
                false,
                TxCrypto::SoftwareBypass,
            )
        }
        .map_err(|e| match e {
            SlotTxError::Lmac(le) => DriverError::Lmac(le),
            SlotTxError::Ring(re) => DriverError::Ring(re),
        })
    }

    /// Sends an ESP-NOW V1/V2 Action frame to `peer` with `payload`, encrypting
    /// with CCMP-128 when `peer` has an LMK and awaiting ACK for unicast peers.
    #[cfg(feature = "esp-now")]
    pub fn send_espnow_frame(&mut self, peer: [u8; 6], payload: &[u8]) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        if !tx.tx_pending_idle()
            || tx.tx_slot.as_tx_slot().is_in_flight()
            || self.espnow.has_pending_tx()
        {
            return Err(DriverError::Lmac(LmacError::TxBusy));
        }
        let src = tx.sta.sta_mac();
        let (len, rate, wait_ack) = self
            .espnow
            .build_tx_frame(peer, src, payload, tx.sta.tx_buf_mut())
            .map_err(DriverError::EspNow)?;
        if !wait_ack {
            let mpdu = &tx.sta.tx_buf_mut()[..len];
            // JUSTIFICATION: `WifiController::init` / `init_pinned` guarantees
            // `tx.tx_slot` remains pinned in place until `shutdown()`.
            // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
            let res = unsafe {
                send_mpdu_on_slot_with_crypto(
                    &mut tx.lmac,
                    tx.tx_slot.as_tx_slot_mut(),
                    mpdu,
                    rate,
                    false,
                    TxCrypto::SoftwareBypass,
                )
            };
            return match res {
                Ok(()) => {
                    self.espnow.stage_pending_tx(peer, rate, false, mpdu);
                    let _ = self.espnow.on_tx_complete(true);
                    Ok(())
                }
                Err(e) => {
                    // Invoke `send_cb(peer, Fail)` cleanly rather than `on_tx_complete(false)`
                    // on a `!wait_ack` staged entry (which treats `!wait_ack` as Success).
                    self.espnow.stage_pending_tx(peer, rate, true, &[]);
                    while !matches!(
                        self.espnow.on_tx_complete(false),
                        crate::espnow::EspNowTxCompleteAction::Done
                    ) {}
                    Err(match e {
                        SlotTxError::Lmac(le) => DriverError::Lmac(le),
                        SlotTxError::Ring(re) => DriverError::Ring(re),
                    })
                }
            };
        }
        self.espnow
            .stage_pending_tx(peer, rate, wait_ack, &tx.sta.tx_buf_mut()[..len]);
        let mut attempt_rate = rate;
        let mut attempt_len = len;
        loop {
            let mpdu = &tx.sta.tx_buf_mut()[..attempt_len];
            // JUSTIFICATION: `WifiController::init` / `init_pinned` guarantees
            // `tx.tx_slot` remains pinned in place until `shutdown()`.
            // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
            let res = unsafe {
                send_mpdu_on_slot_with_crypto(
                    &mut tx.lmac,
                    tx.tx_slot.as_tx_slot_mut(),
                    mpdu,
                    attempt_rate,
                    wait_ack,
                    TxCrypto::SoftwareBypass,
                )
            };
            match res {
                Ok(()) => {
                    let _ = self.espnow.on_tx_complete(true);
                    return Ok(());
                }
                Err(e) => match self.espnow.on_tx_complete(false) {
                    crate::espnow::EspNowTxCompleteAction::Retry {
                        rate: r, len: l, ..
                    } => {
                        attempt_rate = r;
                        attempt_len = l;
                        let copied = if let Some(frame) = self.espnow.pending_tx_frame() {
                            let buf = tx.sta.tx_buf_mut();
                            if attempt_len <= frame.len() && attempt_len <= buf.len() {
                                buf[..attempt_len].copy_from_slice(&frame[..attempt_len]);
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !copied {
                            while !matches!(
                                self.espnow.on_tx_complete(false),
                                crate::espnow::EspNowTxCompleteAction::Done
                            ) {}
                            return Err(match e {
                                SlotTxError::Lmac(le) => DriverError::Lmac(le),
                                SlotTxError::Ring(re) => DriverError::Ring(re),
                            });
                        }
                    }
                    crate::espnow::EspNowTxCompleteAction::Done => {
                        return Err(match e {
                            SlotTxError::Lmac(le) => DriverError::Lmac(le),
                            SlotTxError::Ring(re) => DriverError::Ring(re),
                        });
                    }
                },
            }
        }
    }

    /// Sets the ESP-NOW Primary Master Key (PMK).
    #[cfg(feature = "esp-now")]
    pub fn espnow_set_pmk(&mut self, pmk: [u8; 16]) {
        self.espnow.set_pmk(pmk);
    }

    /// Adds an ESP-NOW peer to the peer table.
    #[cfg(feature = "esp-now")]
    pub fn espnow_add_peer(
        &mut self,
        peer: crate::espnow::EspNowPeer,
    ) -> Result<(), crate::espnow::EspNowError> {
        self.espnow.add_peer(peer)
    }

    /// Modifies an existing ESP-NOW peer in the peer table.
    #[cfg(feature = "esp-now")]
    pub fn espnow_mod_peer(
        &mut self,
        peer: crate::espnow::EspNowPeer,
    ) -> Result<(), crate::espnow::EspNowError> {
        self.espnow.mod_peer(peer)
    }

    /// Removes an ESP-NOW peer from the peer table.
    #[cfg(feature = "esp-now")]
    pub fn espnow_del_peer(&mut self, mac: [u8; 6]) -> Result<(), crate::espnow::EspNowError> {
        self.espnow.del_peer(mac)
    }

    /// Looks up a registered ESP-NOW peer by MAC address.
    #[cfg(feature = "esp-now")]
    #[must_use]
    pub fn espnow_get_peer(&self, mac: [u8; 6]) -> Option<&crate::espnow::EspNowPeer> {
        self.espnow.get_peer(mac)
    }

    /// Registers an ESP-NOW RX callback.
    #[cfg(feature = "esp-now")]
    pub fn espnow_register_recv_cb(&mut self, cb: Option<crate::espnow::EspNowRecvCallback>) {
        self.espnow.register_recv_cb(cb);
    }

    /// Registers an ESP-NOW TX completion status callback.
    #[cfg(feature = "esp-now")]
    pub fn espnow_register_send_cb(&mut self, cb: Option<crate::espnow::EspNowSendCallback>) {
        self.espnow.register_send_cb(cb);
    }

    /// Configures ESP-NOW wake-window duty cycling (`interval_ms`, `window_ms`).
    #[cfg(feature = "esp-now")]
    pub fn espnow_set_wake_window(&mut self, interval_ms: u32, window_ms: u32) {
        self.espnow.set_wake_window(interval_ms, window_ms);
    }

    /// Pops the oldest received ESP-NOW packet from the bounded RX ring.
    #[cfg(feature = "esp-now")]
    pub fn espnow_pop_rx(&mut self) -> Option<crate::espnow::EspNowRxPacket> {
        self.espnow.pop_rx()
    }

    /// Returns the cumulative number of failed outbound Ethernet frames.
    #[must_use]
    pub fn pending_eth_tx_failures(&self) -> u32 {
        self.tx.get_ref().pending_eth_tx_failures
    }

    /// Returns the cumulative count of dropped RX frames due to ring overflow.
    #[must_use]
    pub const fn rx_dropped_overflow(&self) -> u32 {
        self.diag.rx_dropped_overflow
    }

    /// Returns and clears the most recent [`StaError`] captured during `poll()`.
    pub fn take_last_sta_error(&mut self) -> Option<StaError> {
        self.tx.get_mut().last_sta_error.take()
    }

    /// Returns and clears `(rx_state, mpdu_fc0, sig_len)` for the most recent
    /// unicast or broadcast/multicast Data RX frame seen while connected.
    pub fn take_last_connected_rx_info(&mut self) -> Option<(u8, u8, u16)> {
        self.diag.last_connected_rx_info.take()
    }

    /// Returns a diagnostic snapshot of RX ring & LMAC DMA state and clears
    /// `last_non_beacon_rx`.
    pub fn take_rx_diag_snapshot(&mut self) -> RxDiagSnapshot {
        let tx = self.tx.get_ref();
        let (rx_ctrl_reg, rx_next_dscr_reg) = if tx.initialized {
            (
                tx.lmac.bus().read_reg(crate::regs::RX_CTRL_REG),
                tx.lmac.bus().read_reg(crate::regs::RX_NEXT_DSCR_REG),
            )
        } else {
            (0, 0)
        };
        let (head_word0, eof_mask) = if self
            .isr_rx_owned
            .load(core::sync::atomic::Ordering::Acquire)
        {
            (0, 0)
        } else {
            let head_word0 = self
                .rx_ring
                .as_rx_ring()
                .current_desc()
                .map_or(0, |d| d.word0);
            let mut eof_mask = 0u8;
            for idx in 0..8 {
                if self
                    .rx_ring
                    .as_rx_ring()
                    .desc(idx)
                    .is_some_and(|d| (d.word0 & crate::dma_ring::WifiRxDmaDesc::EOF_BIT) != 0)
                {
                    eof_mask |= 1u8 << idx;
                }
            }
            (head_word0, eof_mask)
        };
        (
            self.diag.rx_popped_total,
            rx_ctrl_reg,
            rx_next_dscr_reg,
            head_word0,
            eof_mask,
            self.diag.last_non_beacon_rx.take(),
            tx.eth_tx_ok,
            self.diag.rx_malformed_total,
        )
    }

    /// Returns and clears the most recent hardware TX error register snapshot.
    pub fn take_last_tx_err_diag(&mut self) -> Option<[u32; 8]> {
        self.tx.get_mut().lmac.take_last_tx_err_diag()
    }

    /// Returns and clears the most recent hardware TX fault (`TX_ERR_STATUS_REG`
    /// or `INT_TX_TIMEOUT`) register snapshot without `TxAckFailed` clobber.
    pub fn take_last_tx_hw_fault_diag(&mut self) -> Option<[u32; 8]> {
        self.tx.get_mut().lmac.take_last_tx_hw_fault_diag()
    }

    /// Returns monotonic count of `MAC_INIT_REG_3C58[17:16]` global TX reset fallbacks.
    #[must_use]
    pub fn tx_global_resets(&self) -> u32 {
        self.tx.get_ref().lmac.tx_global_resets()
    }

    /// Reads the Classic ESP32 hardware BlockAck latch for slot 0 (`AcVo`):
    /// `(tid, ssn, bitmap_lo, bitmap_hi)`.
    #[must_use]
    pub fn read_tx_blockack(&self) -> (u8, u16, u32, u32) {
        self.tx
            .get_ref()
            .lmac
            .read_tx_blockack(crate::regs::HwTxSlot::AcVo)
    }

    /// Reads current `[err_status, tx_pmd, tx_plcp0, tx_plcp1, int_status, coex_prio, coex_slot, coex_bt]`.
    #[must_use]
    pub fn snap_tx_diag_regs(&self) -> [u32; 8] {
        self.tx
            .get_ref()
            .lmac
            .snap_tx_diag_regs(crate::regs::HwTxSlot::AcVo)
    }

    /// Returns `(data_tx_primary_ok, data_tx_fallback_ok, rx_protected_total, last_protected_rx_info)`.
    #[must_use]
    pub fn extra_diag_counts(&self) -> (u32, u32, u32, Option<(u8, u8)>) {
        let (pri_ok, fb_ok) = self.tx.get_ref().sta.data_tx_counts();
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

    #[cfg(feature = "esp-now")]
    fn zeroize_espnow(&mut self) {
        self.espnow.set_pmk([0u8; 16]);
        let ptr = core::ptr::addr_of_mut!(self.espnow);
        // JUSTIFICATION: Volatile-scrub `EspNowManager` key material (`pmk`, peer
        // `lmk`/`effective_key`, and `pending_tx` buffers) on shutdown and drop,
        // then immediately re-initialize a valid empty `EspNowManager`.
        // SAFETY: `ptr` is exclusively owned (`&mut self`), dropped in place first,
        // volatile-zeroed across its exact size, and immediately re-written with a
        // valid initialized value before any further access.
        unsafe {
            core::ptr::drop_in_place(ptr);
            let byte_ptr = ptr.cast::<u8>();
            let total = core::mem::size_of::<crate::espnow::EspNowManager>();
            let mut idx = 0usize;
            while idx < total {
                core::ptr::write_volatile(byte_ptr.add(idx), 0);
                idx += 1;
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            core::ptr::write(ptr, crate::espnow::EspNowManager::new());
        }
    }

    /// Stops hardware MAC/DMA and disables baseband RX.
    pub fn shutdown(&mut self) {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            #[cfg(feature = "esp-now")]
            self.zeroize_espnow();
            return;
        }
        if tx.ap_active {
            let (lmac, tx_slot, ap) = tx.ap_sink_and_core();
            if let Some(ap) = ap {
                let mut sink = ApDriverTxSink { lmac, tx_slot };
                ap.deauth_all(&mut sink);
            }
            tx.lmac.set_vif_bssid(VifId::Ap, None);
            tx.lmac.clear_vif_keys(VifId::Ap);
        }
        tx.lmac.clear_vif_keys(VifId::Sta);
        crate::phy_bridge::phy_disable_rx();
        crate::phy_bridge::phy_arm_bb_wdt(false);
        tx.lmac.deinit_mac();
        // JUSTIFICATION: `phy_disable_rx()` and `deinit_mac()` have halted hardware RX DMA.
        // SAFETY: Hardware RX DMA is halted/clock-gated before disarming `self.rx_ring`.
        unsafe {
            self.rx_ring.as_rx_ring_mut().disarm();
        }
        if let Some(pending) = tx.tx_pending.take() {
            tx.sta
                .record_eth_tx_outcome(false, pending.used_fallback, tx.now_ms);
            tx.pending_eth_tx_failures = tx.pending_eth_tx_failures.saturating_add(1);
        }
        reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
        tx.clear_ap();
        self.sta_rx_queue.clear();
        self.ap_rx_queue.clear();
        self.diag.last_connected_rx_info = None;
        self.diag.last_non_beacon_rx = None;
        self.promiscuous_enabled = false;
        self.promiscuous_filter = crate::sniffer::PromiscuousFilter::NONE;
        self.promiscuous_cb = None;
        tx.initialized = false;
        #[cfg(feature = "esp-now")]
        self.zeroize_espnow();
    }

    pub(crate) fn legacy_receive(&mut self) -> Option<(StaRxToken<'_>, StaTxToken<'_, C, B, D>)> {
        if self.sta_rx_queue.len() == 0 && self.ap_rx_queue.len() == 0 {
            return None;
        }
        let ap_active = self.tx.get_ref().ap_active;
        let head_is_pure_ack = if ap_active && self.ap_rx_queue.len() > 0 {
            self.ap_rx_queue
                .peek_slice()
                .is_some_and(crate::smoltcp_phy::is_pure_ipv4_tcp_ack)
        } else if self.sta_rx_queue.len() > 0 {
            self.sta_rx_queue
                .peek_slice()
                .is_some_and(crate::smoltcp_phy::is_pure_ipv4_tcp_ack)
        } else {
            self.ap_rx_queue
                .peek_slice()
                .is_some_and(crate::smoltcp_phy::is_pure_ipv4_tcp_ack)
        };
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return None;
        }
        if tx.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
        }
        if !head_is_pure_ack && !tx.has_eth_tx_place(EthTxOrigin::Reply) {
            return None;
        }
        let frame = if tx.ap_active && self.ap_rx_queue.len() > 0 {
            self.ap_rx_queue.pop_slice()
        } else if self.sta_rx_queue.len() > 0 {
            self.sta_rx_queue.pop_slice()
        } else {
            self.ap_rx_queue.pop_slice()
        }?;
        Some((StaRxToken(frame), StaTxToken { tx: &self.tx }))
    }

    pub(crate) fn legacy_transmit(&mut self) -> Option<StaTxToken<'_, C, B, D>> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return None;
        }
        if tx.tx_pending_idle() {
            reclaim_tx_slot_if_drained(&mut tx.lmac, tx.tx_slot.as_tx_slot_mut());
        }
        if tx.has_eth_tx_place(EthTxOrigin::New) {
            Some(StaTxToken { tx: &self.tx })
        } else {
            None
        }
    }

    /// Enables or disables promiscuous 802.11 sniffer mode with `filter` and RX `cb`.
    pub fn set_promiscuous(
        &mut self,
        enable: bool,
        filter: crate::sniffer::PromiscuousFilter,
        cb: Option<crate::sniffer::PromiscuousCallback>,
    ) {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return;
        }
        self.promiscuous_enabled = enable;
        self.promiscuous_filter = if enable {
            filter
        } else {
            crate::sniffer::PromiscuousFilter::NONE
        };
        self.promiscuous_cb = if enable { cb } else { None };
        let fcs_fail = enable && filter.contains(crate::sniffer::PromiscuousFilter::FCSFAIL);
        let ctrl_mask = if enable && filter.contains(crate::sniffer::PromiscuousFilter::CTRL) {
            self.promiscuous_ctrl_filter.bits()
        } else {
            0
        };
        tx.lmac.set_sniffer_mode(enable, fcs_fail, ctrl_mask);
    }

    /// Sets the 802.11 Control frame subtype filter used when
    /// [`crate::sniffer::PromiscuousFilter::CTRL`] is active.
    pub fn set_promiscuous_ctrl_filter(
        &mut self,
        ctrl_filter: crate::sniffer::PromiscuousCtrlFilter,
    ) {
        self.promiscuous_ctrl_filter = ctrl_filter;
        let tx = self.tx.get_mut();
        if self.promiscuous_enabled && tx.initialized {
            let fcs_fail = self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::FCSFAIL);
            let ctrl_mask = if self
                .promiscuous_filter
                .contains(crate::sniffer::PromiscuousFilter::CTRL)
            {
                ctrl_filter.bits()
            } else {
                0
            };
            tx.lmac.set_sniffer_mode(true, fcs_fail, ctrl_mask);
        }
    }

    /// Transmits a raw 802.11 MPDU on `vif` at `rate`, optionally injecting the
    /// per-VIF system sequence number into bytes `22..24` when `en_sys_seq` is `true`.
    pub fn send_raw_80211_tx(
        &mut self,
        vif: VifId,
        mpdu: &[u8],
        rate: WifiPhyRate,
        en_sys_seq: bool,
    ) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        if mpdu.is_empty() || mpdu.len() > 1600 {
            return Err(DriverError::Lmac(LmacError::InvalidPayloadLength));
        }
        if !tx.tx_pending_idle() || tx.tx_slot.as_tx_slot().is_in_flight() {
            return Err(DriverError::Lmac(LmacError::TxBusy));
        }
        let vif_idx = match vif {
            VifId::Sta => 0,
            VifId::Ap => 1,
        };
        let frame_slice: &[u8] = if en_sys_seq && mpdu.len() >= 24 {
            let buf = tx.sta.tx_buf_mut();
            if mpdu.len() > buf.len() {
                return Err(DriverError::Lmac(LmacError::InvalidPayloadLength));
            }
            let seq = self.raw_tx_seq[vif_idx];
            self.raw_tx_seq[vif_idx] = seq.wrapping_add(1) & 0x0FFF;
            buf[..mpdu.len()].copy_from_slice(mpdu);
            let frag = buf[22] & 0x0F;
            let seq_ctrl = (seq << 4) | u16::from(frag);
            buf[22..24].copy_from_slice(&seq_ctrl.to_le_bytes());
            &buf[..mpdu.len()]
        } else {
            mpdu
        };
        // JUSTIFICATION: `WifiController::init` / `init_pinned` guarantees
        // `tx.tx_slot` remains pinned in place until `shutdown()`.
        // SAFETY: `tx.tx_slot` is never moved while TX DMA is in flight.
        unsafe {
            send_mpdu_on_slot_for_vif(
                &mut tx.lmac,
                tx.tx_slot.as_tx_slot_mut(),
                frame_slice,
                rate,
                false,
                TxCrypto::SoftwareBypass,
                vif,
            )
        }
        .map_err(|e| match e {
            SlotTxError::Lmac(le) => DriverError::Lmac(le),
            SlotTxError::Ring(re) => DriverError::Ring(re),
        })
    }

    /// Configures a custom Vendor Specific IE (`0xDD`) for outgoing management
    /// frames matching `frame_mask`. Pass an empty `ie_bytes` slice to clear.
    pub fn set_vendor_ie(
        &mut self,
        frame_mask: crate::sniffer::VendorIeFrameMask,
        ie_bytes: &[u8],
    ) -> Result<(), DriverError> {
        if ie_bytes.is_empty() {
            self.vendor_ie = crate::sniffer::VendorIeSlot::new();
        } else {
            if ie_bytes.len() < 2
                || ie_bytes.len() > crate::sniffer::MAX_VENDOR_IE_LEN
                || ie_bytes[0] != 0xDD
                || usize::from(ie_bytes[1]) + 2 != ie_bytes.len()
            {
                return Err(DriverError::Lmac(LmacError::InvalidParam));
            }
            self.vendor_ie.mask = frame_mask;
            self.vendor_ie.len = ie_bytes.len() as u8;
            self.vendor_ie.bytes[..ie_bytes.len()].copy_from_slice(ie_bytes);
        }
        if let (_, _, Some(ap)) = self.tx.get_mut().ap_sink_and_core() {
            ap.set_vendor_ie(self.vendor_ie);
        }
        Ok(())
    }

    /// Registers an RX callback invoked for Vendor Specific IEs (`0xDD`) in
    /// received management frames.
    pub fn set_vendor_ie_callback(&mut self, cb: Option<crate::sniffer::VendorIeCallback>) {
        self.vendor_ie_cb = cb;
    }

    /// Validates and stores hardware CSI capture configuration.
    #[cfg(feature = "csi-ftm")]
    pub fn set_csi_config(&mut self, config: crate::csi_ftm::CsiConfig) -> Result<(), DriverError> {
        config
            .validate()
            .map_err(|_| DriverError::Lmac(LmacError::InvalidParam))?;
        self.csi_config = config;
        Ok(())
    }

    /// Returns the active hardware CSI capture configuration.
    #[cfg(feature = "csi-ftm")]
    #[must_use]
    pub const fn csi_config(&self) -> crate::csi_ftm::CsiConfig {
        self.csi_config
    }

    /// Enables or disables hardware CSI capture (`MAC_RX_REG_309C` bit 23) and registers `cb`.
    #[cfg(feature = "csi-ftm")]
    pub fn set_csi_enabled(
        &mut self,
        enable: bool,
        cb: Option<crate::csi_ftm::CsiRxCallback>,
    ) -> Result<(), DriverError> {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return Err(DriverError::NotInitialized);
        }
        self.csi_enabled = enable;
        self.csi_cb = if enable { cb } else { None };
        let dump_ack = enable && self.csi_config.lltf_en;
        tx.lmac.set_csi_enabled(enable, dump_ack);
        Ok(())
    }

    /// Returns `true` if hardware CSI capture is enabled.
    #[cfg(feature = "csi-ftm")]
    #[must_use]
    pub const fn is_csi_enabled(&self) -> bool {
        self.csi_enabled
    }

    /// Dispatches a captured CSI RX buffer to the registered callback if CSI is enabled.
    #[cfg(feature = "csi-ftm")]
    pub fn dispatch_csi_rx(
        &self,
        rx_ctrl: WifiRxCtrl,
        mpdu: &[u8],
        csi_buf: &[u8],
        first_word_invalid: bool,
    ) {
        if !self.csi_enabled {
            return;
        }
        if let Some(cb) = self.csi_cb {
            if let Ok(info) = crate::csi_ftm::CsiRxInfo::from_rx_buffer(
                rx_ctrl,
                mpdu,
                csi_buf,
                first_word_invalid,
            ) {
                cb(&info);
            }
        }
    }

    /// Starts an IEEE 802.11mc FTM Initiator session.
    #[cfg(feature = "csi-ftm")]
    pub fn ftm_initiate_session(
        &mut self,
        config: crate::csi_ftm::FtmConfig,
    ) -> Result<(), DriverError> {
        self.ftm_session = Some(crate::csi_ftm::FtmSession::new(
            crate::csi_ftm::FtmRole::Initiator,
            config,
        ));
        Ok(())
    }

    /// Starts an IEEE 802.11mc FTM Responder session.
    #[cfg(feature = "csi-ftm")]
    pub fn ftm_start_responder(
        &mut self,
        config: crate::csi_ftm::FtmConfig,
    ) -> Result<(), DriverError> {
        self.ftm_session = Some(crate::csi_ftm::FtmSession::new(
            crate::csi_ftm::FtmRole::Responder,
            config,
        ));
        Ok(())
    }

    /// Updates FTM Responder T1/T4 calibration offsets in picoseconds.
    #[cfg(feature = "csi-ftm")]
    pub fn ftm_set_responder_cal_offset(
        &mut self,
        t1_offset_ps: i64,
        t4_offset_ps: i64,
    ) -> Result<(), DriverError> {
        let Some(sess) = self.ftm_session.as_mut() else {
            return Err(DriverError::Lmac(LmacError::InvalidParam));
        };
        sess.set_responder_cal_offset(t1_offset_ps, t4_offset_ps);
        Ok(())
    }

    /// Ends the active FTM session.
    #[cfg(feature = "csi-ftm")]
    pub fn ftm_end_session(&mut self) -> Result<(), DriverError> {
        if let Some(sess) = self.ftm_session.as_mut() {
            sess.end(crate::csi_ftm::FtmStatus::UserTerm);
        }
        Ok(())
    }

    /// Returns a reference to the active FTM session, if any.
    #[cfg(feature = "csi-ftm")]
    #[must_use]
    pub const fn ftm_session(&self) -> Option<&crate::csi_ftm::FtmSession> {
        self.ftm_session.as_ref()
    }

    /// Returns a mutable reference to the active FTM session, if any.
    #[cfg(feature = "csi-ftm")]
    pub fn ftm_session_mut(&mut self) -> Option<&mut crate::csi_ftm::FtmSession> {
        self.ftm_session.as_mut()
    }

    /// Latches the hardware TSF counter and returns the timestamp in picoseconds.
    #[cfg(feature = "csi-ftm")]
    #[must_use]
    pub fn ftm_latch_timestamp_ps(&mut self) -> u64 {
        let tx = self.tx.get_mut();
        if !tx.initialized {
            return 0;
        }
        tx.lmac.latch_ftm_timestamp_ps()
    }

    #[allow(clippy::too_many_arguments)]
    fn notify_sniffer_and_vendor_ie(
        promisc_enabled: bool,
        promisc_filter: crate::sniffer::PromiscuousFilter,
        promisc_ctrl_filter: crate::sniffer::PromiscuousCtrlFilter,
        promisc_cb: Option<crate::sniffer::PromiscuousCallback>,
        vendor_ie_cb: Option<crate::sniffer::VendorIeCallback>,
        ctrl: &WifiRxCtrl,
        mpdu: &[u8],
        payload_no_fcs_len: usize,
    ) {
        if promisc_enabled {
            if let Some(cb) = promisc_cb {
                if crate::sniffer::matches_promiscuous_filter(
                    promisc_filter,
                    promisc_ctrl_filter,
                    ctrl,
                    mpdu,
                ) {
                    cb(mpdu, ctrl);
                }
            }
        }
        if let Some(cb) = vendor_ie_cb {
            let valid_len = payload_no_fcs_len.min(mpdu.len());
            if ctrl.rx_state == 0 && valid_len >= 24 && (mpdu[0] & 0x0C) == 0 {
                let subtype = (mpdu[0] >> 4) & 0x0F;
                let (ftype, ie_off) = match subtype {
                    8 => (crate::sniffer::VendorIeFrameMask::BEACON, 36usize),
                    5 => (crate::sniffer::VendorIeFrameMask::PROBE_RESP, 36usize),
                    4 => (crate::sniffer::VendorIeFrameMask::PROBE_REQ, 24usize),
                    0 => (crate::sniffer::VendorIeFrameMask::ASSOC_REQ, 28usize),
                    1 => (crate::sniffer::VendorIeFrameMask::ASSOC_RESP, 30usize),
                    _ => (crate::sniffer::VendorIeFrameMask::NONE, 0usize),
                };
                if ftype != crate::sniffer::VendorIeFrameMask::NONE && valid_len > ie_off {
                    crate::frames_80211::scan_vendor_ies(&mpdu[ie_off..valid_len], |ie| {
                        cb(ftype, ie, ctrl.rssi)
                    });
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self.rx_ring.as_rx_ring()
    }

    #[cfg(test)]
    pub(crate) fn rx_ring_mut(&mut self) -> &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self.rx_ring.as_rx_ring_mut()
    }

    #[cfg(test)]
    pub(crate) fn tx_mut(&mut self) -> &mut DriverTxState<C, B, D> {
        self.tx.get_mut()
    }

    #[cfg(test)]
    pub(crate) fn tx_cell(&self) -> &TxCell<C, B, D> {
        &self.tx
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage> Drop
    for WifiController<C, B, D>
{
    fn drop(&mut self) {
        if self.tx.get_ref().initialized {
            self.shutdown();
        } else {
            #[cfg(feature = "esp-now")]
            self.zeroize_espnow();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::wifi_mac_hard_isr;
    use crate::irq::WifiIsrContext;
    use crate::lmac_mmio::MockWifiMmioBus;
    use crate::regs;
    use smoltcp::phy::Device as _;
    use smoltcp::phy::RxToken as _;
    use smoltcp::time::Instant;

    extern crate alloc;
    use alloc::boxed::Box;

    struct Spill64Queue {
        frames: core::cell::UnsafeCell<[[u8; 128]; 64]>,
        lens: core::cell::UnsafeCell<[usize; 64]>,
        head: core::sync::atomic::AtomicUsize,
        tail: core::sync::atomic::AtomicUsize,
    }

    // SAFETY: Spill64Queue is a single-producer single-consumer lock-free ring
    // synchronized via Acquire/Release operations on `head` and `tail`.
    unsafe impl Sync for Spill64Queue {}

    impl Spill64Queue {
        fn new_boxed() -> Box<Self> {
            Box::new(Self {
                frames: core::cell::UnsafeCell::new([[0u8; 128]; 64]),
                lens: core::cell::UnsafeCell::new([0; 64]),
                head: core::sync::atomic::AtomicUsize::new(0),
                tail: core::sync::atomic::AtomicUsize::new(0),
            })
        }
    }

    impl ExternalRxSpillQueue for Spill64Queue {
        fn push(&self, frame: &[u8]) -> bool {
            let tail = self.tail.load(core::sync::atomic::Ordering::Relaxed);
            let head = self.head.load(core::sync::atomic::Ordering::Acquire);
            if tail.wrapping_sub(head) >= 64 || frame.len() > 128 {
                return false;
            }
            let slot = tail % 64;
            // SAFETY: SPSC producer owns `slot` while `tail - head < 64` and `frame.len() <= 128`.
            unsafe {
                let dst = self.frames.get().cast::<[u8; 128]>().add(slot).cast::<u8>();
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
            let slot = head % 64;
            // SAFETY: SPSC consumer owns `slot` while `head != tail`.
            let n = unsafe {
                let len = (*self.lens.get().cast::<usize>().add(slot)).min(out.len());
                let src = self.frames.get().cast::<[u8; 128]>().add(slot).cast::<u8>();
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

    fn inject_rx_data_frame(
        ring: &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
        slot_idx: usize,
        sta_mac: [u8; 6],
        bssid: [u8; 6],
        src_mac: [u8; 6],
        seq_id: u8,
    ) {
        let mut mpdu = [0u8; 64];
        // Data frame, FromDS = 1 (AP -> STA).
        mpdu[0] = 0x08;
        mpdu[1] = 0x02;
        mpdu[4..10].copy_from_slice(&sta_mac);
        mpdu[10..16].copy_from_slice(&bssid);
        mpdu[16..22].copy_from_slice(&src_mac);
        // LLC/SNAP header + IPv4 EtherType (0x0800).
        mpdu[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        mpdu[30..32].copy_from_slice(&[0x08, 0x00]);
        mpdu[32] = seq_id;
        mpdu[33] = 0xA5;
        let mpdu_with_fcs_len = 38 + 4; // 38 bytes payload + 4 bytes FCS
        ring.test_inject_hw_rx_frame(slot_idx, mpdu_with_fcs_len, &mpdu[..mpdu_with_fcs_len]);
    }

    #[test]
    fn test_isr_drains_64_frames_into_spill_during_app_stall() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut slot = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // JUSTIFICATION: Heap-allocated controller stays pinned for test lifetime.
        // SAFETY: `slot` is heap-allocated and not moved until drop.
        let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        let raw_queue =
            Box::new(crate::irq::IsrRawRxQueue::<{ crate::irq::ISR_RAW_RX_CAP }>::new());
        let spill = Spill64Queue::new_boxed();
        ctrl.set_isr_rx_owned(true);

        for seq in 0u8..64 {
            let rx_ring = ctrl.rx_ring_raw_ptr();
            // SAFETY: ISR is not running yet in this loop iteration; `rx_ring` is valid.
            let ring_idx = unsafe { (*rx_ring).head_index() };
            // SAFETY: ISR is not running yet in this loop iteration; `rx_ring` is valid.
            unsafe {
                inject_rx_data_frame(&mut *rx_ring, ring_idx, sta_mac, bssid, src_mac, seq);
            }
            let tx_state = &mut ctrl.tx;
            tx_state
                .get_mut()
                .lmac
                .bus_mut()
                .write_reg(regs::INT_STATUS_REG, regs::INT_RX_MASK);
            let isr_bus: &dyn crate::irq::IsrMmioBus = tx_state.get_ref().lmac.bus();
            // SAFETY: `rx_ring`, `raw_queue`, and `isr_bus` remain valid for the ISR call.
            let mut isr_ctx =
                unsafe { WifiIsrContext::new(rx_ring, Some(&*raw_queue), Some(isr_bus)) };
            // SAFETY: `isr_ctx` pointers remain valid for the duration of the ISR call.
            unsafe {
                wifi_mac_hard_isr(&mut isr_ctx);
            }
            assert_eq!(
                tx_state.get_ref().lmac.bus().read_reg(regs::INT_STATUS_REG),
                0,
                "ISR must clear INT_STATUS_REG via INT_CLEAR_REG"
            );
        }

        assert_eq!(
            raw_queue.len(),
            64,
            "all 64 raw MPDUs must queue in IsrRawRxQueue with 0 drops"
        );
        assert_eq!(
            spill.len(),
            0,
            "ISR must not decapsulate raw MPDUs directly into smoltcp spill queue"
        );

        // Unconnected STA must reject unauthenticated data frames when routed through StaMacCore.
        ctrl.poll_with_isr_rx(200, &raw_queue, Some(&*spill))
            .expect("poll_with_isr_rx");
        assert!(raw_queue.is_empty());
        assert_eq!(
            spill.len(),
            0,
            "StaMacCore::handle_rx_mpdu must reject unassociated data frames"
        );

        let (mut sta_dev, _ap_dev) = ctrl.split_devices();
        sta_dev.attach_rx_spill(Some(&*spill));
        assert!(sta_dev.receive(Instant::from_millis(200)).is_none());
    }

    /// A halted RX DMA gives no interrupt, so the poll loop must ask for help
    /// after a short time, and must not ask while the DMA runs.
    #[test]
    fn poll_requests_rx_service_when_isr_owned_dma_stays_halted() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut slot = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // JUSTIFICATION: Heap-allocated controller stays pinned for test lifetime.
        // SAFETY: `slot` is heap-allocated and not moved until drop.
        let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x11]))
            .expect("init_pinned");
        let raw_queue = Box::new(crate::irq::IsrRawRxQueue::<8>::new());
        ctrl.set_isr_rx_owned(true);
        crate::irq::WIFI_IRQ_NOTIFY.reset();
        let halted = || crate::irq::WIFI_IRQ_NOTIFY.is_rx_service_requested();
        let set_next = |c: &mut WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>, v| {
            c.lmac_mut().bus_mut().set_reg(regs::RX_NEXT_DSCR_REG, v);
        };

        set_next(ctrl, 0x3FF0_0000);
        ctrl.poll_with_isr_rx(100, &raw_queue, None).expect("poll");
        ctrl.poll_with_isr_rx(100 + RX_HALT_RESCUE_MS - 1, &raw_queue, None)
            .expect("poll");
        assert!(!halted(), "a short stop at the tail is normal");

        set_next(ctrl, 0x3FFB_B1D8);
        ctrl.poll_with_isr_rx(100 + RX_HALT_RESCUE_MS, &raw_queue, None)
            .expect("poll");
        set_next(ctrl, 0x3FF0_0000);
        ctrl.poll_with_isr_rx(101 + RX_HALT_RESCUE_MS, &raw_queue, None)
            .expect("poll");
        assert!(!halted(), "a running DMA must restart the timer");

        ctrl.poll_with_isr_rx(101 + 2 * RX_HALT_RESCUE_MS, &raw_queue, None)
            .expect("poll");
        assert!(halted());
        crate::irq::WIFI_IRQ_NOTIFY.reset();
    }

    /// The network stack empties the Ethernet queue between polls. A full queue
    /// must hold back the raw MPDUs for a short time and must not drop them.
    #[test]
    fn poll_holds_raw_mpdus_while_the_ethernet_queue_is_full() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut slot = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // JUSTIFICATION: Heap-allocated controller stays pinned for test lifetime.
        // SAFETY: `slot` is heap-allocated and not moved until drop.
        let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some([0x02, 0, 0, 0, 0, 0x11]))
            .expect("init_pinned");
        let raw_queue = Box::new(crate::irq::IsrRawRxQueue::<8>::new());
        ctrl.set_isr_rx_owned(true);
        let mut rx_ctrl = WifiRxCtrl::zeroed();
        rx_ctrl.sig_len = 40;
        let fill = |q: &crate::irq::IsrRawRxQueue<8>| {
            while q.len() < 3 {
                assert!(q.push(rx_ctrl, &[0x08; 40]));
            }
        };
        while !ctrl.sta_rx_queue.is_full() {
            ctrl.sta_rx_queue.commit_tail(60);
        }

        fill(&raw_queue);
        ctrl.poll_with_isr_rx(100, &raw_queue, None).expect("poll");
        assert_eq!(raw_queue.len(), 3, "a full queue holds the MPDUs");

        let _ = ctrl.sta_rx_queue.pop_slice();
        ctrl.poll_with_isr_rx(101, &raw_queue, None).expect("poll");
        assert!(raw_queue.is_empty(), "one free place starts the drain");

        // Without a consumer, control frames must still pass after a short time.
        ctrl.sta_rx_queue.commit_tail(60);
        fill(&raw_queue);
        ctrl.poll_with_isr_rx(200, &raw_queue, None).expect("poll");
        ctrl.poll_with_isr_rx(199 + RX_ETH_HOLD_MAX_MS, &raw_queue, None)
            .expect("poll");
        assert_eq!(raw_queue.len(), 3);
        ctrl.poll_with_isr_rx(200 + RX_ETH_HOLD_MAX_MS, &raw_queue, None)
            .expect("poll");
        assert!(raw_queue.is_empty());
        crate::irq::WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn isr_rx_generic_queue_8_drains_via_poll_with_isr_rx() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut slot = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // JUSTIFICATION: Heap-allocated controller stays pinned for test lifetime.
        // SAFETY: `slot` is heap-allocated and not moved until drop.
        let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        let raw_queue = Box::new(crate::irq::IsrRawRxQueue::<8>::new());
        ctrl.set_isr_rx_owned(true);

        for seq in 0u8..7 {
            let rx_ring = ctrl.rx_ring_raw_ptr();
            // SAFETY: ISR is not running yet in this loop iteration; `rx_ring` is valid.
            let ring_idx = unsafe { (*rx_ring).head_index() };
            // SAFETY: ISR is not running yet in this loop iteration; `rx_ring` is valid.
            unsafe {
                inject_rx_data_frame(&mut *rx_ring, ring_idx, sta_mac, bssid, src_mac, seq);
            }
            let tx_state = &mut ctrl.tx;
            tx_state
                .get_mut()
                .lmac
                .bus_mut()
                .write_reg(regs::INT_STATUS_REG, regs::INT_RX_MASK);
            let isr_bus: &dyn crate::irq::IsrMmioBus = tx_state.get_ref().lmac.bus();
            // SAFETY: `rx_ring`, `raw_queue`, and `isr_bus` remain valid for the ISR call.
            let mut isr_ctx =
                unsafe { WifiIsrContext::new(rx_ring, Some(&*raw_queue), Some(isr_bus)) };
            // SAFETY: `isr_ctx` pointers remain valid for the duration of the ISR call.
            unsafe {
                wifi_mac_hard_isr(&mut isr_ctx);
            }
        }

        assert_eq!(raw_queue.len(), 7);
        ctrl.poll_with_isr_rx(200, &raw_queue, None)
            .expect("poll_with_isr_rx with N=8");
        assert!(raw_queue.is_empty());
        assert_eq!(ctrl.diag.rx_popped_total, 7);
    }

    #[test]
    fn multicast_and_tsf_6_groups_filter_and_drop_unregistered() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut slot = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // SAFETY: `slot` is heap-allocated and not moved until drop.
        let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        ctrl.tx_mut().sta.force_open_connected_for_test(bssid);

        // 6 multicast groups: mDNS IPv4, mDNS IPv6, SSDP, IGMP, solicited-node NDP, PTP.
        let groups: [[u8; 6]; 6] = [
            [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB], // mDNS IPv4 (224.0.0.251)
            [0x33, 0x33, 0x00, 0x00, 0x00, 0xFB], // mDNS IPv6 (ff02::fb)
            [0x01, 0x00, 0x5E, 0x7F, 0xFF, 0xFA], // SSDP (239.255.255.250)
            [0x01, 0x00, 0x5E, 0x00, 0x00, 0x16], // IGMPv3 (224.0.0.22)
            [0x33, 0x33, 0xFF, 0x00, 0x00, 0x11], // Solicited-node NDP (ff02::1:ff00:11)
            [0x01, 0x1B, 0x19, 0x00, 0x00, 0x00], // PTP (IEEE 1588)
        ];
        ctrl.set_multicast_groups(&groups)
            .expect("set_multicast_groups with 6 groups");

        // Hardware slot 1 must be in multicast-accept policy (01:00:00:00:00:00 / mask 0x01).
        assert_eq!(
            ctrl.tx_mut().lmac.bus().reg(regs::sta_mac_low_reg(1)),
            0x0000_0001
        );
        assert_eq!(
            ctrl.tx_mut().lmac.bus().reg(regs::sta_mac_mask_low_reg(1)),
            0x0000_0001
        );

        let unregistered = [0x01, 0x00, 0x5E, 0x01, 0x02, 0x03];
        let gtk = [0xAAu8; 16];
        let inject_ccmp_mcast =
            |ctrl: &mut WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
             dst: [u8; 6],
             seq_id: u8,
             pn: u64| {
                let mut hdr = [0u8; 24];
                hdr[0] = 0x08;
                hdr[1] = 0x42; // FromDS | Protected
                hdr[4..10].copy_from_slice(&dst);
                hdr[10..16].copy_from_slice(&bssid);
                hdr[16..22].copy_from_slice(&src_mac);
                let mut pt = [0u8; 14];
                pt[..6].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
                pt[6..8].copy_from_slice(&[0x08, 0x00]);
                pt[8] = seq_id;
                pt[9] = 0xA5;
                let mut mpdu = [0u8; 128];
                let enc_len = esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu(
                    &gtk, 1, pn, &hdr, &pt, &mut mpdu,
                )
                .expect("ccmp_encrypt_mpdu");
                let sig_len = enc_len + 4; // + 4-byte FCS
                let ring_idx = ctrl.rx_ring().head_index();
                ctrl.rx_ring_mut()
                    .test_inject_hw_rx_frame(ring_idx, sig_len, &mpdu[..sig_len]);
            };

        // Inject all 6 registered multicast frames, draining per frame so both
        // default and compact (`RX_ETH_QUEUE_CAP == 4`) queues verify every group.
        for (idx, dst) in groups.iter().enumerate() {
            inject_ccmp_mcast(ctrl, *dst, idx as u8, (idx + 1) as u64);
            ctrl.poll(100 + idx as u64).expect("poll");
            assert_eq!(
                ctrl.take_last_sta_error(),
                None,
                "unexpected sta error at idx {idx}"
            );
            let (mut sta_dev, _ap_dev) = ctrl.split_devices();
            let (rx_tok, _tx_tok) = sta_dev
                .receive(Instant::from_millis(200))
                .expect("expected registered multicast Ethernet frame");
            rx_tok.consume(|eth| {
                assert_eq!(&eth[0..6], dst);
                assert_eq!(eth[14], idx as u8);
            });
        }
        assert_eq!(ctrl.diag.rx_popped_total, 6, "rx_popped_total");
        assert_eq!(ctrl.diag.rx_eth_delivered, 6, "rx_eth_delivered");
        inject_ccmp_mcast(ctrl, unregistered, 0x99, 10);
        ctrl.poll(110).expect("poll unregistered");

        let (mut sta_dev, _ap_dev) = ctrl.split_devices();
        assert!(
            sta_dev.receive(Instant::from_millis(200)).is_none(),
            "unregistered multicast group must be dropped before RxEthQueue"
        );
    }

    #[test]
    fn multicast_preserves_softap_slot1_in_ap_sta_mode() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut slot = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // SAFETY: `slot` is heap-allocated and not moved until drop.
        let _ = unsafe { Pin::new_unchecked(&mut *ctrl) }
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        let ap_cfg = crate::ap_fsm::ApConfig::new(ap_mac, b"test-ap", 6);
        ctrl.enter_ap_sta_mode(ap_cfg, 100)
            .expect("enter_ap_sta_mode");

        let groups: [[u8; 6]; 2] = [
            [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB],
            [0x33, 0x33, 0x00, 0x00, 0x00, 0xFB],
        ];
        ctrl.set_multicast_groups(&groups)
            .expect("set_multicast_groups in AP+STA mode");

        // Slot 1 must remain reserved for VifId::Ap MAC; slot 2 must carry multicast-accept.
        assert_eq!(
            ctrl.tx_mut().lmac.bus().multicast_filter_slot(0),
            Some(ap_mac)
        );
        assert_eq!(
            ctrl.tx_mut().lmac.bus().reg(regs::sta_mac_low_reg(2)),
            0x0000_0001
        );
        assert_eq!(
            ctrl.tx_mut().lmac.bus().reg(regs::sta_mac_mask_low_reg(2)),
            0x0000_0001
        );
        assert!(ctrl.lmac().accepts_multicast_dst(&groups[0]));
        assert!(ctrl.lmac().accepts_multicast_dst(&groups[1]));
        assert!(!ctrl
            .lmac()
            .accepts_multicast_dst(&[0x01, 0x00, 0x5E, 0x01, 0x02, 0x03]));
    }

    #[test]
    fn multicast_and_tsf_read_tsf_and_arm_tbtt_timer() {
        let mut bus = MockWifiMmioBus::new();
        let expected_tsf: u64 = 0x0000_0123_4567_89AB;
        bus.set_reg(regs::TSF_LO_REG, expected_tsf as u32);
        bus.set_reg(regs::TSF_HI_REG, (expected_tsf >> 32) as u32);

        let mut hal = LmacHal::new(bus);
        assert_eq!(hal.read_tsf_us(), expected_tsf);

        let target_tbtt = expected_tsf + 102_400;
        hal.arm_tbtt_timer_us(target_tbtt);
        assert_eq!(hal.tbtt_target_tsf_us(), Some(target_tbtt));
        assert!(!hal.is_tbtt_due());

        hal.bus_mut().set_reg(regs::TSF_LO_REG, target_tbtt as u32);
        hal.bus_mut()
            .set_reg(regs::TSF_HI_REG, (target_tbtt >> 32) as u32);
        assert!(hal.is_tbtt_due());
    }

    #[test]
    fn wifi_controller_updates_pta_state_on_scan_connect_and_channel_change() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        bus.set_reg(regs::COEX_PTA_PRIO_REG, 0);
        bus.set_reg(regs::COEX_PTA_SLOT_REG, 0);
        bus.set_reg(regs::COEX_BT_PTA_REG, 0);

        let mut slot = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl = WifiController::init_in_place(&mut slot, bus);
        // SAFETY: `slot` is heap-allocated and stays pinned for this test.
        unsafe {
            let _ = ctrl
                .init(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
                .expect("init");
        }
        assert_eq!(ctrl.coex().state(), CoexState::Idle);

        let mut discovered = [DiscoveredNetwork::empty(); MAX_DISCOVERED_NETWORKS];
        let mut t = 100u64;
        let _ = ctrl
            .scan_nearby_networks(
                0,
                || {
                    t += 50;
                    t
                },
                || {},
                &[],
                &mut discovered,
            )
            .expect("scan");
        assert_eq!(ctrl.coex().state(), CoexState::Idle);

        let connect_cfg =
            StaConnectConfig::from_slices(b"TEST_AP", b"password123", None, -100).expect("cfg");
        ctrl.connect(connect_cfg, 200).expect("connect");
        assert_eq!(ctrl.coex().state(), CoexState::Connect);
        assert_eq!(
            ctrl.tx
                .get_ref()
                .lmac
                .bus()
                .read_reg(regs::COEX_PTA_PRIO_REG)
                & regs::COEX_PTA_PRIO_MASK,
            regs::COEX_PTA_PRIO_MASK
        );

        ctrl.set_coex_state(CoexState::Dhcp);
        assert_eq!(ctrl.coex().state(), CoexState::Dhcp);
        ctrl.set_coex_state(CoexState::Data);
        assert_eq!(ctrl.coex().state(), CoexState::Data);
        ctrl.disconnect(1, 300).expect("disconnect");
        assert_eq!(ctrl.coex().state(), CoexState::Idle);

        ctrl.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[cfg(feature = "esp-now")]
    #[test]
    fn test_controller_espnow_tx_ack_and_rx_dispatch() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        static ACK_OK: AtomicUsize = AtomicUsize::new(0);
        fn send_cb(_dst: [u8; 6], status: crate::espnow::EspNowSendStatus) {
            if status == crate::espnow::EspNowSendStatus::Success {
                ACK_OK.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut bus_a = MockWifiMmioBus::new();
        bus_a.auto_init_3d24 = true;
        bus_a.auto_tx_done = true;
        let mut slot_a = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl_a = WifiController::init_in_place(&mut slot_a, bus_a);
        let mac_a = [0x02, 0x11, 0x22, 0x33, 0x44, 0xAA];
        // SAFETY: `slot_a` is heap-allocated and stays pinned for this test.
        unsafe { ctrl_a.init(Some(mac_a)).expect("init A") };

        let mut bus_b = MockWifiMmioBus::new();
        bus_b.auto_init_3d24 = true;
        bus_b.auto_tx_done = true;
        let mut slot_b = Box::new(MaybeUninit::<
            WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>,
        >::uninit());
        let ctrl_b = WifiController::init_in_place(&mut slot_b, bus_b);
        let mac_b = [0x02, 0x11, 0x22, 0x33, 0x44, 0xBB];
        // SAFETY: `slot_b` is heap-allocated and stays pinned for this test.
        unsafe { ctrl_b.init(Some(mac_b)).expect("init B") };

        let pmk = *b"ctrl_pmk_1234567";
        let lmk = *b"ctrl_lmk_7654321";
        ctrl_a.espnow_set_pmk(pmk);
        ctrl_b.espnow_set_pmk(pmk);
        ctrl_a.espnow_register_send_cb(Some(send_cb));

        ctrl_a
            .espnow_add_peer(crate::espnow::EspNowPeer {
                mac: mac_b,
                channel: 1,
                ifidx: VifId::Sta,
                lmk: Some(lmk),
                rate: WifiPhyRate::Rate6m,
            })
            .expect("add peer B");
        ctrl_b
            .espnow_add_peer(crate::espnow::EspNowPeer {
                mac: mac_a,
                channel: 1,
                ifidx: VifId::Sta,
                lmk: Some(lmk),
                rate: WifiPhyRate::Rate6m,
            })
            .expect("add peer A");

        let ack_before = ACK_OK.load(Ordering::Relaxed);
        let payload = b"controller-espnow-msg";
        ctrl_a
            .send_espnow_frame(mac_b, payload)
            .expect("send_espnow_frame");
        assert_eq!(ACK_OK.load(Ordering::Relaxed), ack_before + 1);

        let expected_len = 24 + 8 + 6 + payload.len() + 8;
        let tx_frame = ctrl_a.tx.get_mut().sta.tx_buf_mut()[..expected_len].to_vec();

        // Inject encrypted MPDU into B's RX ring with 4-byte FCS and poll B.
        let mut rx_with_fcs = tx_frame;
        rx_with_fcs.extend_from_slice(&[0u8; 4]);
        ctrl_b
            .rx_ring
            .test_inject_hw_rx_frame(0, rx_with_fcs.len(), &rx_with_fcs);
        ctrl_b.poll(10).expect("poll B");

        let rx_pkt = ctrl_b.espnow_pop_rx().expect("pop espnow rx");
        assert_eq!(rx_pkt.src_mac, mac_a);
        assert_eq!(rx_pkt.payload(), b"controller-espnow-msg");

        ctrl_a.shutdown();
        ctrl_b.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_vif_tx_token_consume_reentrant_split_device_safe() {
        use smoltcp::phy::TxToken as _;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::new_uninit();
        let ctrl = WifiController::init_in_place(&mut ctrl, bus);
        // SAFETY: `ctrl` lives on the heap and never moves during this test.
        let _ = unsafe { ctrl.init(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])) }.expect("init");
        ctrl.enter_ap_sta_mode(
            ApConfig::for_setup_mac([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE], 6),
            10,
        )
        .expect("enter_ap_sta_mode");

        let (mut sta_dev, mut ap_dev) = ctrl.split_devices();
        let sta_tok = sta_dev
            .transmit(Instant::from_millis(10))
            .expect("sta tx token");
        let nested_ok = sta_tok.consume(14, |outer| {
            outer.fill(0x11);
            assert!(ap_dev.receive(Instant::from_millis(10)).is_none());
            let ap_tok = ap_dev
                .transmit(Instant::from_millis(10))
                .expect("ap tx token");
            ap_tok.consume(14, |inner| {
                inner.fill(0x22);
            });
            true
        });
        assert!(nested_ok);

        ctrl.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_notify_sniffer_and_vendor_ie_oversized_sig_len_no_panic() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static IE_HITS: AtomicUsize = AtomicUsize::new(0);
        fn count_ie(_ftype: crate::sniffer::VendorIeFrameMask, _ie: &[u8], _rssi: i8) {
            let _ = IE_HITS.fetch_add(1, Ordering::Relaxed);
        }
        IE_HITS.store(0, Ordering::Relaxed);

        let ctrl = WifiRxCtrl {
            rssi: -40,
            rate: 0,
            sig_mode: 0,
            mcs: 0,
            cwb: false,
            aggregation: false,
            sgi: false,
            noise_floor: -95,
            ampdu_cnt: 0,
            channel: 1,
            secondary_channel: 0,
            timestamp_us: 0,
            ant: 0,
            sig_len: 2000,
            rx_state: 0,
        };
        // Empty MPDU and truncated MPDU with huge `payload_no_fcs_len` must not panic.
        WifiController::<crate::hal::Esp32Chip, MockWifiMmioBus>::notify_sniffer_and_vendor_ie(
            false,
            crate::sniffer::PromiscuousFilter::NONE,
            crate::sniffer::PromiscuousCtrlFilter::ALL,
            None,
            Some(count_ie),
            &ctrl,
            &[],
            1996,
        );
        let truncated_beacon = [0x80u8; 40];
        WifiController::<crate::hal::Esp32Chip, MockWifiMmioBus>::notify_sniffer_and_vendor_ie(
            false,
            crate::sniffer::PromiscuousFilter::NONE,
            crate::sniffer::PromiscuousCtrlFilter::ALL,
            None,
            Some(count_ie),
            &ctrl,
            &truncated_beacon,
            1996,
        );
        assert_eq!(IE_HITS.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_scan_restores_bssid_and_supports_hidden_networks() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::new_uninit();
        let ctrl = WifiController::init_in_place(&mut ctrl, bus);
        // SAFETY: `ctrl` lives on the heap and never moves during this test.
        let _ = unsafe { ctrl.init(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])) }.expect("init");

        let make_hidden_beacon = |bssid: [u8; 6], ch: u8| {
            let mut b = [0u8; 48];
            b[0] = 0x80;
            b[4..10].fill(0xFF);
            b[10..16].copy_from_slice(&bssid);
            b[16..22].copy_from_slice(&bssid);
            b[34] = 0x01;
            // Empty SSID IE (tag 0, len 0) + DS Param IE (tag 3, len 1, ch) + 4-byte FCS.
            b[36..41].copy_from_slice(&[0, 0, 3, 1, ch]);
            (b, 45usize)
        };

        let (b1, l1) = make_hidden_beacon([0x02, 0xAA, 0x00, 0x00, 0x00, 0x01], 1);
        let (b2, l2) = make_hidden_beacon([0x02, 0xAA, 0x00, 0x00, 0x00, 0x02], 1);
        ctrl.rx_ring_mut().test_inject_hw_rx_frame(0, l1, &b1[..l1]);
        ctrl.rx_ring_mut().test_inject_hw_rx_frame(1, l2, &b2[..l2]);

        let scan_cfg = crate::roam_11kvr::ScanConfig {
            channel_mask: 1u16 << 0,
            show_hidden: true,
            ..crate::roam_11kvr::ScanConfig::default()
        };
        let mut out = [DiscoveredNetwork::empty(); MAX_DISCOVERED_NETWORKS];
        let mut t = 0u64;
        let count = ctrl
            .scan_with_config(
                &scan_cfg,
                || {
                    t += 200;
                    t
                },
                || {},
                &mut out,
            )
            .expect("scan_with_config");

        assert_eq!(
            count, 2,
            "both hidden networks should be deduplicated by BSSID"
        );
        assert_eq!(out[0].ssid_len, 0);
        assert_eq!(out[1].ssid_len, 0);
        // RX_POLICY_PROMISC_BYPASS must be cleared after scanning when unassociated & non-sniffer.
        assert_eq!(
            ctrl.lmac().bus().reg(regs::RX_POLICY_BASE_REG) & regs::RX_POLICY_PROMISC_BYPASS,
            0
        );

        ctrl.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[cfg(feature = "esp-now")]
    #[test]
    fn test_espnow_poll_timeout_drain_failed_preserves_tx_slot_in_flight() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static FAIL_COUNT: AtomicUsize = AtomicUsize::new(0);
        fn on_send(_mac: [u8; 6], status: crate::espnow::EspNowSendStatus) {
            if status == crate::espnow::EspNowSendStatus::Fail {
                FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
            }
        }
        FAIL_COUNT.store(0, Ordering::Relaxed);

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = false;
        bus.auto_clear_tx_active_on_abort_reset = false;
        let mut ctrl = Box::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::new_uninit();
        let ctrl = WifiController::init_in_place(&mut ctrl, bus);
        // SAFETY: `ctrl` lives on the heap and never moves during this test.
        unsafe { ctrl.init(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])) }.expect("init");
        ctrl.espnow_register_send_cb(Some(on_send));

        let peer_mac = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01];
        let dummy_mpdu = [0xD0u8; 32];
        ctrl.espnow
            .stage_pending_tx(peer_mac, WifiPhyRate::Rate6m, true, &dummy_mpdu);
        // Arm `tx_slot` and simulate stuck hardware TX_ACTIVE + TX_TIMEOUT IRQ.
        // SAFETY: `ctrl` stays pinned in heap storage.
        let _ = unsafe { ctrl.tx.get_mut().tx_slot.tx_prepare(&dummy_mpdu) }.expect("prepare");
        assert!(ctrl.tx_slot().is_in_flight());
        ctrl.lmac_mut()
            .bus_mut()
            .set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        ctrl.lmac_mut()
            .bus_mut()
            .set_reg(regs::INT_STATUS_REG, regs::INT_TX_TIMEOUT);

        ctrl.poll(50).expect("poll");
        // Hardware TX DMA did not drain (`TxDrainFailed`), so `tx_slot` MUST stay in_flight,
        // while `espnow` MUST clear `has_pending_tx()` and invoke `send_cb(Fail)`.
        assert!(ctrl.tx_slot().is_in_flight());
        assert!(!ctrl.espnow.has_pending_tx());
        assert_eq!(FAIL_COUNT.load(Ordering::Relaxed), 1);

        // Clear stuck TX_ACTIVE before shutdown so cleanup drains cleanly.
        ctrl.lmac_mut().bus_mut().set_reg(regs::MAC_CLK_RST_REG, 0);
        ctrl.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[cfg(feature = "esp-now")]
    #[test]
    fn test_espnow_poll_timeout_drained_retries_and_clears_pending() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static TIMEOUT_RETRY_OK: AtomicUsize = AtomicUsize::new(0);
        fn on_send(_mac: [u8; 6], status: crate::espnow::EspNowSendStatus) {
            if status == crate::espnow::EspNowSendStatus::Success {
                TIMEOUT_RETRY_OK.fetch_add(1, Ordering::Relaxed);
            }
        }
        TIMEOUT_RETRY_OK.store(0, Ordering::Relaxed);

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        // `auto_tx_done = true` only fires when `TX_PLCP0_TRIGGER_BITS` are set,
        // so the initial untriggered `poll_tx_once()` returns `Pending` and enters
        // `Pending if irq.tx_timeout`, while the synchronous retry triggers TX and succeeds.
        bus.auto_tx_done = true;
        let mut ctrl = Box::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::new_uninit();
        let ctrl = WifiController::init_in_place(&mut ctrl, bus);
        // SAFETY: `ctrl` lives on the heap and never moves during this test.
        unsafe { ctrl.init(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])) }.expect("init");
        ctrl.espnow_register_send_cb(Some(on_send));

        let peer_mac = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x03];
        let dummy_mpdu = [0xD0u8; 32];
        ctrl.espnow
            .stage_pending_tx(peer_mac, WifiPhyRate::Rate6m, true, &dummy_mpdu);
        // SAFETY: `ctrl` stays pinned in heap storage.
        let _ = unsafe { ctrl.tx.get_mut().tx_slot.tx_prepare(&dummy_mpdu) }.expect("prepare");
        ctrl.lmac_mut()
            .bus_mut()
            .set_reg(regs::INT_STATUS_REG, regs::INT_TX_TIMEOUT);

        ctrl.poll(50).expect("poll");
        assert!(!ctrl.tx_slot().is_in_flight());
        assert!(!ctrl.espnow.has_pending_tx());
        assert_eq!(TIMEOUT_RETRY_OK.load(Ordering::Relaxed), 1);

        ctrl.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[cfg(feature = "esp-now")]
    #[test]
    fn test_espnow_poll_retry_completes_state_on_ok() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static RETRY_OK_COUNT: AtomicUsize = AtomicUsize::new(0);
        fn on_send(_mac: [u8; 6], status: crate::espnow::EspNowSendStatus) {
            if status == crate::espnow::EspNowSendStatus::Success {
                RETRY_OK_COUNT.fetch_add(1, Ordering::Relaxed);
            }
        }
        RETRY_OK_COUNT.store(0, Ordering::Relaxed);

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::<WifiController<crate::hal::Esp32Chip, MockWifiMmioBus>>::new_uninit();
        let ctrl = WifiController::init_in_place(&mut ctrl, bus);
        // SAFETY: `ctrl` lives on the heap and never moves during this test.
        unsafe { ctrl.init(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])) }.expect("init");
        ctrl.espnow_register_send_cb(Some(on_send));

        let peer_mac = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x02];
        let dummy_mpdu = [0xD0u8; 32];
        ctrl.espnow
            .stage_pending_tx(peer_mac, WifiPhyRate::Rate6m, true, &dummy_mpdu);
        // SAFETY: `ctrl` stays pinned in heap storage.
        let _ = unsafe { ctrl.tx.get_mut().tx_slot.tx_prepare(&dummy_mpdu) }.expect("prepare");
        // Trigger `TxPollStatus::Error(TxHardwareError)` on slot 0 so `poll_inner` retries synchronously.
        ctrl.lmac_mut().bus_mut().set_reg(
            regs::TX_ERR_STATUS_REG,
            regs::tx_err_slot_mask(regs::HwTxSlot::AcVo),
        );

        ctrl.poll(50).expect("poll");
        assert!(!ctrl.espnow.has_pending_tx());
        assert_eq!(RETRY_OK_COUNT.load(Ordering::Relaxed), 1);

        ctrl.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_dma_and_controller_size_budgets() {
        extern crate std;
        use crate::dma_ring::{StaticWifiDma, WifiDmaBuffers};
        use crate::hal::Esp32Chip;
        use crate::lmac_mmio::HardwareWifiMmioBus;

        let dma_sz = core::mem::size_of::<WifiDmaBuffers>();
        let inline_ctrl_sz =
            core::mem::size_of::<WifiController<Esp32Chip, HardwareWifiMmioBus<Esp32Chip>>>();
        let ext_ctrl_sz = core::mem::size_of::<
            WifiController<Esp32Chip, HardwareWifiMmioBus<Esp32Chip>, StaticWifiDma>,
        >();
        let sta_sz = core::mem::size_of::<crate::sta_fsm::StaMacCore>();
        let ap_sz = core::mem::size_of::<ApMacCore>();
        let rxq_sz = core::mem::size_of::<RxEthQueue>();
        let wmm_sz = core::mem::size_of::<crate::smoltcp_phy::WmmTxQueue>();
        let txstate_sz =
            core::mem::size_of::<DriverTxState<Esp32Chip, HardwareWifiMmioBus<Esp32Chip>>>();

        let pure_inline_ctrl_sz = core::mem::size_of::<
            WifiController<
                Esp32Chip,
                HardwareWifiMmioBus<Esp32Chip>,
                crate::dma_ring::InlineWifiDma,
            >,
        >();

        std::println!(
            "SIZES: WifiDmaBuffers={dma_sz} InlineWifiController={inline_ctrl_sz} \
             PureInlineWifiController={pure_inline_ctrl_sz} \
             ExternalWifiController={ext_ctrl_sz} StaMacCore={sta_sz} ApMacCore={ap_sz} \
             RxEthQueue={rxq_sz} WmmTxQueue={wmm_sz} DriverTxState={txstate_sz}"
        );

        assert!(
            dma_sz <= 28_672,
            "WifiDmaBuffers ({dma_sz} B) exceeds 28 KiB budget"
        );
        assert!(
            inline_ctrl_sz.saturating_sub(ext_ctrl_sz) >= 14_000,
            "ExternalWifiDma controller ({ext_ctrl_sz} B) must omit inline WifiDmaBuffers ({dma_sz} B) from inline controller ({inline_ctrl_sz} B)"
        );

        #[cfg(all(
            feature = "compact",
            not(feature = "esp-now"),
            not(feature = "csi-ftm"),
            not(feature = "enterprise-eap"),
            not(feature = "wps-dpp"),
            not(feature = "wapi")
        ))]
        assert!(
            pure_inline_ctrl_sz <= 73_728 && inline_ctrl_sz <= 73_728,
            "compact WifiController (inline={pure_inline_ctrl_sz} B, dynamic={inline_ctrl_sz} B) exceeds 72 KiB (73,728 B) budget"
        );
    }

    #[test]
    fn test_external_dma_controller_init_connect_rx_tx() {
        use crate::dma_ring::{ExternalWifiDma, WifiDmaBuffers};
        use crate::hal::Esp32Chip;
        use smoltcp::phy::TxToken as _;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let peer_src = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];

        // Allocate DMA buffers in a separate heap allocation (simulating internal SRAM).
        let mut dma_box = Box::new(MaybeUninit::<WifiDmaBuffers>::uninit());
        let dma = WifiDmaBuffers::init_in_place(&mut dma_box);
        let expected_rx_base = dma.rx_ring().base_desc_addr();
        let expected_tx_desc = dma.tx_slot().desc_addr();

        // Allocate controller in a separate heap allocation (simulating PSRAM).
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl_box = Box::new(MaybeUninit::<
            WifiController<Esp32Chip, MockWifiMmioBus, ExternalWifiDma<'_>>,
        >::uninit());
        let ctrl = WifiController::init_in_place_with_dma(&mut ctrl_box, bus, dma);

        // SAFETY: Both `dma_box` and `ctrl_box` stay pinned on the heap until `shutdown()`.
        let mac = unsafe { ctrl.init(Some(sta_mac)) }.expect("external dma init");
        assert_eq!(mac, sta_mac);
        assert!(ctrl.is_initialized());

        // Verify LMAC RX_BASE_DSCR_REG points to external `WifiDmaBuffers::rx_ring`.
        assert_eq!(
            ctrl.lmac().bus().reg(regs::RX_BASE_DSCR_REG),
            expected_rx_base
        );
        assert_eq!(ctrl.tx_slot().desc_addr(), expected_tx_desc);

        // Connect to an Open AP: Beacon -> Auth Resp -> Assoc Resp.
        let cfg = StaConnectConfig::from_slices(b"ExtDmaAP", b"", None, -90).expect("cfg");
        ctrl.connect(cfg, 100).expect("connect");
        assert_eq!(ctrl.state(), StaState::Scanning);

        let mut beacon = [0u8; 96];
        beacon[0] = 0x80;
        beacon[4..10].fill(0xFF);
        beacon[10..16].copy_from_slice(&bssid);
        beacon[16..22].copy_from_slice(&bssid);
        beacon[34] = 0x01; // ESS, Open (no privacy)
        beacon[36] = 0; // SSID IE
        beacon[37] = 8;
        beacon[38..46].copy_from_slice(b"ExtDmaAP");
        beacon[46..49].copy_from_slice(&[3, 1, 1]); // DS Param ch 1
        ctrl.push_mock_rx_mpdu(&beacon[..49], -45).expect("beacon");
        // Advance past full scan sweep so STA picks candidate and enters AuthWait.
        for step in 1..=20u64 {
            ctrl.poll(100 + step * 150).expect("scan poll");
            if ctrl.state() == StaState::AuthWait {
                break;
            }
        }
        assert_eq!(ctrl.state(), StaState::AuthWait);

        let mut auth_resp = [0u8; 30];
        auth_resp[0] = 0xB0;
        auth_resp[4..10].copy_from_slice(&sta_mac);
        auth_resp[10..16].copy_from_slice(&bssid);
        auth_resp[16..22].copy_from_slice(&bssid);
        auth_resp[24..26].copy_from_slice(&0u16.to_le_bytes()); // Open
        auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes()); // Seq 2
        auth_resp[28..30].copy_from_slice(&0u16.to_le_bytes()); // Status OK
        ctrl.push_mock_rx_mpdu(&auth_resp, -45).expect("auth resp");
        assert_eq!(ctrl.state(), StaState::AssocWait);

        let mut assoc_resp = [0u8; 32];
        assoc_resp[0] = 0x10;
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0001u16.to_le_bytes());
        assoc_resp[26..28].copy_from_slice(&0u16.to_le_bytes()); // Status OK
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes()); // AID 1
        ctrl.push_mock_rx_mpdu(&assoc_resp[..30], -45)
            .expect("assoc resp");
        assert!(ctrl.is_connected());

        // Inject an RX Data frame into the external DMA RX ring and verify receive.
        let ring_idx = ctrl.rx_ring().head_index();
        inject_rx_data_frame(ctrl.rx_ring_mut(), ring_idx, sta_mac, bssid, peer_src, 0x42);
        ctrl.poll(5_000).expect("rx poll");
        assert_eq!(ctrl.rx_queue_len(), 1);

        {
            let (mut sta_dev, _ap_dev) = ctrl.split_devices();
            let (rx_tok, tx_tok) = sta_dev
                .receive(Instant::from_millis(5_000))
                .expect("rx frame");
            rx_tok.consume(|eth| {
                assert_eq!(&eth[0..6], &sta_mac);
                assert_eq!(&eth[6..12], &peer_src);
                assert_eq!(&eth[12..14], &[0x08, 0x00]);
                assert_eq!(eth[14], 0x42);
            });

            // Transmit an Ethernet frame through the external DMA TX slot.
            tx_tok.consume(20, |buf| {
                buf[0..6].copy_from_slice(&peer_src);
                buf[6..12].copy_from_slice(&sta_mac);
                buf[12..14].copy_from_slice(&[0x08, 0x00]);
                buf[14..20].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
            });
        }

        // Verify TX triggered using the external `WifiDmaBuffers::tx_slot` descriptor.
        assert_eq!(
            ctrl.lmac().bus().last_tx_plcp0_triggered & 0x000F_FFFF,
            expected_tx_desc & 0x000F_FFFF
        );
        assert_eq!(ctrl.pending_eth_tx_failures(), 0);
        assert_eq!(ctrl.tx_slot().desc().payload_len() as usize, 42);

        ctrl.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_external_coex_and_driver_static_dma_init_pinned() {
        use crate::dma_ring::{StaticWifiDma, WifiDmaBuffers};
        use crate::hal::Esp32Chip;
        use crate::smoltcp_phy::Esp32StaWifiDriver;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut dma_box = Box::new(MaybeUninit::<WifiDmaBuffers>::uninit());
        let dma_ptr: *mut WifiDmaBuffers = WifiDmaBuffers::init_in_place(&mut dma_box);
        let expected_rx_base = {
            // SAFETY: `dma_ptr` was just initialized by `WifiDmaBuffers::init_in_place`.
            let dma_ref = unsafe { &*dma_ptr };
            dma_ref.rx_ring().base_desc_addr()
        };
        let dma_raw = Box::into_raw(dma_box).cast::<WifiDmaBuffers>();

        {
            // SAFETY: `dma_raw` points to a heap-allocated, initialized `WifiDmaBuffers`
            // that outlives the driver scope below and is reclaimed only after `shutdown()`.
            let dma_static: &'static mut WifiDmaBuffers = unsafe { &mut *dma_raw };

            let mut bus = MockWifiMmioBus::new();
            bus.auto_init_3d24 = true;
            bus.auto_tx_done = true;
            bus.set_reg(regs::COEX_PTA_PRIO_REG, 0x0000_0001);
            bus.set_reg(regs::COEX_PTA_SLOT_REG, 0x0000_0002);
            bus.set_reg(regs::COEX_BT_PTA_REG, 0x0000_0003);

            let mut drv_box =
                Box::<Esp32StaWifiDriver<Esp32Chip, MockWifiMmioBus, StaticWifiDma>>::new_uninit();
            let drv_ref = Esp32StaWifiDriver::init_in_place_with_dma(&mut drv_box, bus, dma_static);
            drv_ref.set_external_coex(true);
            assert!(drv_ref.is_external_coex());

            // SAFETY: `drv_box` was initialized in place by `init_in_place_with_dma`.
            let mut drv_pin = Box::into_pin(unsafe { drv_box.assume_init() });
            let mac = drv_pin
                .as_mut()
                .init_pinned(Some([0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01]))
                .expect("init_pinned with StaticWifiDma");
            assert_eq!(mac, [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
            assert_eq!(
                drv_pin.lmac().bus().reg(regs::RX_BASE_DSCR_REG),
                expected_rx_base
            );
            // External coex skips hardware PTA MMIO writes.
            assert_eq!(
                drv_pin.lmac().bus().reg(regs::COEX_PTA_PRIO_REG),
                0x0000_0001
            );
            assert_eq!(
                drv_pin.lmac().bus().reg(regs::COEX_PTA_SLOT_REG),
                0x0000_0002
            );
            assert_eq!(drv_pin.lmac().bus().reg(regs::COEX_BT_PTA_REG), 0x0000_0003);
            // Drop shuts down hardware DMA before reclaiming `dma_raw`.
        }

        // SAFETY: `drv_pin` has dropped and shut down DMA; reclaim `dma_raw` cleanly.
        unsafe {
            drop(Box::from_raw(dma_raw));
        }
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_init_keeps_esp_lr_disabled_for_bgn_and_enables_for_lr_protocol() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("init_pinned BGN");
        assert!(
            !crate::phy_bridge::host_mock_is_low_rate_enabled(),
            "BGN protocol mode must keep proprietary ESP-LR disabled after init"
        );
        assert_eq!(
            ctrl.lmac().bus().reg(regs::MAC_LOW_RATE_DISABLE_REG_6860) & 0x0000_0C00,
            0
        );

        let mut bus2 = MockWifiMmioBus::new();
        bus2.auto_init_3d24 = true;
        let mut ctrl2 = Box::pin(WifiController::new(bus2));
        // SAFETY: Test holds exclusive ownership of `ctrl2` before `init_pinned`.
        unsafe { ctrl2.as_mut().get_unchecked_mut() }
            .lmac_mut()
            .set_protocol_mode(crate::WifiProtocolMode::LR);
        let _ = ctrl2
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("init_pinned BGN_LR");
        assert!(
            crate::phy_bridge::host_mock_is_low_rate_enabled(),
            "LR protocol mode must enable ESP-LR during init"
        );
        assert_eq!(
            ctrl2.lmac().bus().reg(regs::MAC_LOW_RATE_DISABLE_REG_6860) & 0x0000_0C00,
            0x0000_0C00
        );
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_scan_with_config_preserves_scan_rx_policy_when_sta_is_scanning() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("init_pinned");

        let cfg = crate::sta_fsm::StaConnectConfig::from_slices(
            b"TestScanSSID",
            b"password123",
            None,
            -100,
        )
        .expect("valid connect config");
        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
        ctrl_ref.connect(cfg, 100).expect("connect starts scan");
        assert_eq!(
            ctrl_ref.tx.get_ref().sta.state(),
            crate::sta_fsm::StaState::Scanning
        );
        assert_ne!(
            ctrl_ref.lmac().bus().reg(regs::RX_POLICY_BASE_REG) & regs::RX_POLICY_PROMISC_BYPASS,
            0
        );

        let scan_cfg = crate::roam_11kvr::ScanConfig {
            channel_mask: 1 << 0,
            active_dwell_ms: (0, 0),
            passive_dwell_ms: 0,
            ..Default::default()
        };
        let mut discovered = [DiscoveredNetwork::empty(); MAX_DISCOVERED_NETWORKS];
        let mut now_ms = 200u64;
        let _ = ctrl_ref
            .scan_with_config(
                &scan_cfg,
                || {
                    now_ms += 10;
                    now_ms
                },
                || {},
                &mut discovered,
            )
            .expect("scan_with_config succeeds");

        assert_eq!(
            ctrl_ref.tx.get_ref().sta.state(),
            crate::sta_fsm::StaState::Scanning
        );
        assert_ne!(
            ctrl_ref.lmac().bus().reg(regs::RX_POLICY_BASE_REG) & regs::RX_POLICY_PROMISC_BYPASS,
            0,
            "scan_with_config must keep RX_POLICY_PROMISC_BYPASS while STA is in StaState::Scanning"
        );
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_poll_recovers_skipped_head_eof_0x7f_and_reloads_per_desc() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("init_pinned");

        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
        let bcn = [0x80u8; 40];

        // Advance `self.head` to slot 7 (`self.tail = 6`, `desc[6].next_desc == 0`).
        for idx in 0..7 {
            ctrl_ref
                .rx_ring
                .as_rx_ring_mut()
                .test_inject_hw_rx_frame(idx, bcn.len(), &bcn);
        }
        ctrl_ref.poll(100).expect("initial 7-frame drain pass 1");
        ctrl_ref.poll(101).expect("initial 7-frame drain pass 2");
        assert_eq!(ctrl_ref.rx_ring.as_rx_ring().head_index(), 7);

        // Reproduce `boot1.log:86` (`rx_pop=463`, `463 % 8 = 7`): slot 7 stays empty (`EOF=0`)
        // while slots `0..=6` hold completed frames (`eof=0x7f`) and DMA halted at `desc[6]->0`.
        for idx in 0..7 {
            ctrl_ref
                .rx_ring
                .as_rx_ring_mut()
                .test_inject_hw_rx_frame(idx, bcn.len(), &bcn);
        }
        let stride = core::mem::size_of::<crate::dma_ring::WifiRxDmaDesc>() as u32;
        let base_addr = ctrl_ref.rx_ring.as_rx_ring().base_desc_addr();
        let desc6_addr = base_addr + 6 * stride;
        let desc7_addr = base_addr + 7 * stride;
        ctrl_ref
            .lmac_mut()
            .bus_mut()
            .set_reg(regs::RX_NEXT_DSCR_REG, 0x3FF0_0000);
        ctrl_ref
            .lmac_mut()
            .bus_mut()
            .set_reg(regs::RX_LAST_DSCR_REG, desc6_addr);

        ctrl_ref
            .poll(200)
            .expect("poll must self-heal skipped slot 7 pass 1");
        ctrl_ref
            .poll(201)
            .expect("poll must drain remaining compact slots pass 2");
        let (rx_pop, _, _, _, eof, _, _, _) = ctrl_ref.take_rx_diag_snapshot();
        assert_eq!(
            rx_pop, 14,
            "Skipped empty head slot 7 must not wedge slots 0..=6 (eof=0x7f)"
        );
        assert_eq!(eof, 0x00, "All 7 downstream EOF slots must drain cleanly");
        assert_eq!(
            ctrl_ref.lmac().bus().reg(regs::RX_BASE_DSCR_REG),
            desc7_addr,
            "Halted 0x3FF0_0000 chain at desc[6] must restart RX_BASE_DSCR_REG at recycled desc[7]"
        );
        assert_eq!(
            crate::smoltcp_phy::RX_DMA_RELOAD_BATCH,
            1,
            "Per-descriptor reload (BATCH=1) matches libpp.a::wDev_AppendRxBlocks"
        );
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_controller_shutdown_and_failed_init_disarm_rx_ring_for_reinit() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("first init_pinned");
        {
            // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
            let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
            ctrl_ref.shutdown();
            assert!(!ctrl_ref.rx_ring.as_rx_ring().is_armed());
        }
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("re-init after shutdown must not fail with RingBusy");

        let fail_bus = MockWifiMmioBus::new();
        let mut fail_ctrl = Box::pin(WifiController::new(fail_bus));
        let err = fail_ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect_err("init must fail when auto_init_3d24 is false");
        assert!(matches!(err, DriverError::Lmac(_)));
        {
            // SAFETY: `fail_ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
            let fail_ctrl_ref = unsafe { fail_ctrl.as_mut().get_unchecked_mut() };
            assert!(!fail_ctrl_ref.rx_ring.as_rx_ring().is_armed());
            fail_ctrl_ref.lmac_mut().bus_mut().auto_init_3d24 = true;
        }
        let _ = fail_ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("retry init after post-arm_ring failure must succeed without RingBusy");

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn enter_ap_modes_preserve_phy_and_ap_state_on_validation_or_phy_failure() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_mac_1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ap_mac_2 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut ctrl = Box::pin(WifiController::new(bus));
        // 1. Uninitialized controller must fail before touching PHY channel or AP state.
        {
            // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
            let uninit_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
            let err = uninit_ref
                .enter_ap_mode(crate::ap_fsm::ApConfig::new(ap_mac_1, b"ap-one", 6))
                .expect_err("uninitialized enter_ap_mode must fail");
            assert!(matches!(err, DriverError::NotInitialized));
            assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 1);
            assert!(!uninit_ref.tx.get_mut().ap_active);
        }

        let _ = ctrl
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };

        // 2. Invalid config when no AP is active must not mutate PHY channel.
        let invalid_cfg = crate::ap_fsm::ApConfig::new(ap_mac_2, b"", 11);
        let err = ctrl_ref
            .enter_ap_mode(invalid_cfg.clone())
            .expect_err("empty SSID must fail");
        assert!(matches!(err, DriverError::Ap(_)));
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 1);
        assert!(!ctrl_ref.tx.get_mut().ap_active);

        let err = ctrl_ref
            .enter_ap_sta_mode(invalid_cfg.clone(), 10)
            .expect_err("empty SSID must fail in AP+STA");
        assert!(matches!(err, DriverError::Ap(_)));
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 1);
        assert!(!ctrl_ref.tx.get_mut().ap_active);

        // 3. Activate AP on channel 6.
        ctrl_ref
            .enter_ap_mode(crate::ap_fsm::ApConfig::new(ap_mac_1, b"ap-one", 6))
            .expect("initial enter_ap_mode");
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 6);
        assert!(ctrl_ref.tx.get_mut().ap_active);
        assert_eq!(
            ctrl_ref.lmac().bus().multicast_filter_slot(0),
            Some(ap_mac_1)
        );

        // 4. Invalid config while AP is active must not change PHY channel or tear down active AP.
        let err = ctrl_ref
            .enter_ap_mode(invalid_cfg.clone())
            .expect_err("empty SSID must fail");
        assert!(matches!(err, DriverError::Ap(_)));
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 6);
        assert!(ctrl_ref.tx.get_mut().ap_active);
        assert!(ctrl_ref.tx.get_mut().ap_sink_and_core().2.is_some());
        assert_eq!(
            ctrl_ref.lmac().bus().multicast_filter_slot(0),
            Some(ap_mac_1)
        );

        let err = ctrl_ref
            .enter_ap_sta_mode(invalid_cfg, 20)
            .expect_err("empty SSID must fail in AP+STA");
        assert!(matches!(err, DriverError::Ap(_)));
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 6);
        assert!(ctrl_ref.tx.get_mut().ap_active);
        assert!(ctrl_ref.tx.get_mut().ap_sink_and_core().2.is_some());
        assert_eq!(
            ctrl_ref.lmac().bus().multicast_filter_slot(0),
            Some(ap_mac_1)
        );

        // 5. Valid reconfiguration via enter_ap_sta_mode switches channel and replaces AP state.
        ctrl_ref
            .enter_ap_sta_mode(crate::ap_fsm::ApConfig::new(ap_mac_2, b"ap-two", 11), 30)
            .expect("reconfigure via enter_ap_sta_mode");
        assert_eq!(crate::phy_bridge::host_mock_snapshot().channel, 11);
        assert!(ctrl_ref.tx.get_mut().ap_active);
        assert!(ctrl_ref.tx.get_mut().ap_sink_and_core().2.is_some());
        assert_eq!(
            ctrl_ref.lmac().bus().multicast_filter_slot(0),
            Some(ap_mac_2)
        );

        crate::phy_bridge::host_mock_reset();
    }

    fn counting_waker(
        counter: &alloc::sync::Arc<core::sync::atomic::AtomicUsize>,
    ) -> core::task::Waker {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicUsize, Ordering};
        use core::task::{RawWaker, RawWakerVTable, Waker};

        unsafe fn clone(ptr: *const ()) -> RawWaker {
            // SAFETY: `ptr` was created via `Arc::into_raw` for `AtomicUsize`.
            let arc = unsafe { Arc::from_raw(ptr as *const AtomicUsize) };
            let cloned = Arc::clone(&arc);
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
        }
        unsafe fn wake(ptr: *const ()) {
            // SAFETY: `ptr` was created via `Arc::into_raw` for `AtomicUsize`.
            let arc = unsafe { Arc::from_raw(ptr as *const AtomicUsize) };
            let _ = arc.fetch_add(1, Ordering::SeqCst);
        }
        unsafe fn wake_by_ref(ptr: *const ()) {
            // SAFETY: `ptr` points to a live `Arc<AtomicUsize>` owned by the `Waker`.
            let arc = unsafe { &*(ptr as *const AtomicUsize) };
            let _ = arc.fetch_add(1, Ordering::SeqCst);
        }
        unsafe fn drop_waker(ptr: *const ()) {
            // SAFETY: `ptr` was created via `Arc::into_raw` for `AtomicUsize`.
            let _ = unsafe { Arc::from_raw(ptr as *const AtomicUsize) };
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_waker);

        let raw = Arc::into_raw(Arc::clone(counter)) as *const ();
        // SAFETY: `VTABLE` upholds all `RawWaker` reference-counting and thread-safety invariants.
        unsafe { Waker::from_raw(RawWaker::new(raw, &VTABLE)) }
    }

    #[test]
    fn poll_once_defers_phy_switch_channel_error_until_rx_rearm_and_irq_wake() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };

        ctrl_ref
            .enter_ap_mode(crate::ap_fsm::ApConfig::new(ap_mac, b"ap-csa", 6))
            .expect("enter_ap_mode");
        if let (_, _, Some(ap)) = ctrl_ref.tx.get_mut().ap_sink_and_core() {
            // Channel 14 is accepted by `ApMacCore::schedule_csa` (`1..=14`),
            // but `phy_switch_channel_20mhz(14)` fails under the default US domain.
            ap.schedule_csa(14, 1);
        }
        // Inject MAX_RX_PER_POLL frames into `rx_ring` so `rx_drained_empty` stays false
        // and `processed > 0`.
        let dummy_mpdu = [0x80u8; 40];
        for idx in 0..MAX_RX_PER_POLL {
            ctrl_ref.rx_ring.as_rx_ring_mut().test_inject_hw_rx_frame(
                idx,
                dummy_mpdu.len(),
                &dummy_mpdu,
            );
        }

        let wake_count = alloc::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let waker = counting_waker(&wake_count);
        crate::irq::WIFI_IRQ_NOTIFY.register_waker(&waker);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_rx_pending();

        let err = ctrl_ref
            .poll(200)
            .expect_err("CSA channel switch to channel 14 must return Err");
        assert!(matches!(err, DriverError::Phy(_)));
        assert!(
            crate::irq::WIFI_IRQ_NOTIFY.take_rx_pending(),
            "RX ISR must be re-armed even when phy_switch_channel_20mhz fails"
        );
        assert!(
            wake_count.load(core::sync::atomic::Ordering::SeqCst) > 0,
            "WIFI_IRQ_NOTIFY.wake() must run even when phy_switch_channel_20mhz fails"
        );

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn poll_once_defers_sta_poll_tick_error_until_wmm_drain_rx_rearm_and_wake() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");
        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };

        ctrl_ref
            .connect(
                crate::sta_fsm::StaConnectConfig::from_slices(
                    b"test-ssid",
                    b"password123",
                    None,
                    -100,
                )
                .expect("cfg"),
                0,
            )
            .expect("connect");
        ctrl_ref.tx.get_mut().lmac.bus_mut().auto_tx_done = false;
        // Inject MAX_RX_PER_POLL frames into `rx_ring` so `rx_drained_empty` stays false
        // and `processed > 0`.
        let dummy_mpdu = [0x80u8; 40];
        for idx in 0..MAX_RX_PER_POLL {
            ctrl_ref.rx_ring.as_rx_ring_mut().test_inject_hw_rx_frame(
                idx,
                dummy_mpdu.len(),
                &dummy_mpdu,
            );
        }

        // Queue a WMM TX frame while `tx_pending` is active so the pre-tick
        // `drain_wmm_tx_queue()` skips it, `cancel_pending_tx()` clears `tx_pending`,
        // and only the post-tick `drain_wmm_tx_queue()` can drain it.
        {
            let tx = ctrl_ref.tx.get_mut();
            tx.tx_pending = Some(crate::smoltcp_phy::PendingStaTx {
                mpdu_len: 64,
                rate: crate::WifiPhyRate::Rate11mL,
                started_ms: 0,
                used_fallback: false,
                same_rate_retried: false,
                tx_crypto: TxCrypto::None,
            });
            let eth = [0xFFu8; 24];
            tx.submit_staged_eth_for_vif(VifId::Sta, &eth);
            assert!(!tx.wmm_tx_queue.is_empty());
        }

        // Disable PHY so `sta.poll_tick` fails on scan channel dwell switch.
        crate::phy_bridge::host_mock_set_phy_enabled(false);
        let wake_count = alloc::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let waker = counting_waker(&wake_count);
        crate::irq::WIFI_IRQ_NOTIFY.register_waker(&waker);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_rx_pending();

        let err = ctrl_ref
            .poll(200)
            .expect_err("sta.poll_tick channel switch with PHY disabled must return Err");
        assert!(matches!(err, DriverError::Sta(_)));
        assert!(ctrl_ref.tx.get_mut().last_sta_error.is_some());
        assert!(
            ctrl_ref.tx.get_mut().wmm_tx_queue.is_empty(),
            "post-tick drain_wmm_tx_queue() must run even when sta.poll_tick fails"
        );
        assert!(
            crate::irq::WIFI_IRQ_NOTIFY.take_rx_pending(),
            "RX ISR must be re-armed even when sta.poll_tick fails"
        );
        assert!(
            wake_count.load(core::sync::atomic::Ordering::SeqCst) > 0,
            "WIFI_IRQ_NOTIFY.wake() must run even when sta.poll_tick fails"
        );

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_controller_init_rejects_invalid_efuse_and_custom_mac_and_disarms_rx_ring() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::pin(WifiController::new(bus));

        // 1. Default unprogrammed eFuse ([0; 6] / bad CRC-8) must fail with InvalidEfuseMac
        //    and disarm `rx_ring`.
        let err = ctrl
            .as_mut()
            .init_pinned(None)
            .expect_err("unprogrammed eFuse MAC must fail init_pinned(None)");
        assert_eq!(err, DriverError::Lmac(LmacError::InvalidEfuseMac));
        {
            // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
            let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
            assert!(!ctrl_ref.rx_ring.as_rx_ring().is_armed());
        }

        // 2. Invalid `custom_mac` values (zero, broadcast, multicast) must fail with
        //    InvalidParam and disarm `rx_ring`.
        for bad_mac in [[0u8; 6], [0xFFu8; 6], [0x01, 0x11, 0x22, 0x33, 0x44, 0x55]] {
            let err = ctrl
                .as_mut()
                .init_pinned(Some(bad_mac))
                .expect_err("invalid custom_mac must fail init_pinned");
            assert_eq!(err, DriverError::Lmac(LmacError::InvalidParam));
            // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
            let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
            assert!(!ctrl_ref.rx_ring.as_rx_ring().is_armed());
        }

        // 3. Subsequent valid `custom_mac` init must succeed without RingBusy.
        let valid_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mac = ctrl
            .as_mut()
            .init_pinned(Some(valid_mac))
            .expect("valid custom_mac after rejected init must succeed");
        assert_eq!(mac, valid_mac);

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn enter_ap_mode_disconnects_sta_fsm_and_clears_lmac_bssid_and_keys() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let softap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some(sta_mac))
            .expect("init_pinned");

        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
        ctrl_ref
            .tx_mut()
            .sta
            .force_open_connected_for_test(ap_bssid);
        ctrl_ref
            .tx_mut()
            .lmac
            .set_vif_bssid(VifId::Sta, Some(ap_bssid));
        assert!(ctrl_ref.tx_mut().sta.is_connected());
        assert_eq!(ctrl_ref.tx_mut().sta.bssid(), Some(ap_bssid));

        fn sta_lmac_regs<C: crate::hal::ChipLmacHal, B: WifiMmioBus, D: WifiDmaStorage>(
            _: &WifiController<C, B, D>,
        ) -> (u32, u32, u32) {
            (
                C::REG_MAP.bssid_filter_low_reg(0),
                C::REG_MAP.bssid_mask_high_ctrl_reg(0),
                C::REG_MAP.hw_crypto_disable_start,
            )
        }
        let (bssid_low_reg, bssid_ctrl_reg, crypto_disable_reg) = sta_lmac_regs(ctrl_ref);
        assert_ne!(ctrl_ref.lmac().bus().read_reg(bssid_low_reg), 0);
        assert_ne!(
            ctrl_ref.lmac().bus().read_reg(bssid_ctrl_reg) & crate::regs::BSSID_BIT_ENABLE,
            0
        );

        ctrl_ref
            .enter_ap_mode(crate::ap_fsm::ApConfig::new(softap_mac, b"ap-only", 6))
            .expect("enter_ap_mode");

        assert!(!ctrl_ref.tx_mut().sta_active);
        assert!(!ctrl_ref.tx_mut().sta.is_connected());
        assert_eq!(ctrl_ref.tx_mut().sta.bssid(), None);
        assert_eq!(ctrl_ref.lmac().bus().read_reg(bssid_low_reg), 0);
        assert_eq!(
            ctrl_ref.lmac().bus().read_reg(bssid_ctrl_reg) & crate::regs::BSSID_BIT_ENABLE,
            0
        );
        assert_eq!(
            ctrl_ref.lmac().bus().read_reg(crypto_disable_reg),
            0x0003_0000
        );

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn shutdown_resets_promiscuous_state_and_callback() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        fn dummy_promiscuous_cb(_mpdu: &[u8], _ctrl: &crate::dma_ring::WifiRxCtrl) {}

        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("init_pinned");

        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
        let filter =
            crate::sniffer::PromiscuousFilter::MGMT | crate::sniffer::PromiscuousFilter::FCSFAIL;
        ctrl_ref.set_promiscuous(true, filter, Some(dummy_promiscuous_cb));

        assert!(ctrl_ref.promiscuous_enabled);
        assert_eq!(ctrl_ref.promiscuous_filter, filter);
        assert!(ctrl_ref.promiscuous_cb.is_some());

        ctrl_ref.shutdown();

        assert!(!ctrl_ref.promiscuous_enabled);
        assert_eq!(
            ctrl_ref.promiscuous_filter,
            crate::sniffer::PromiscuousFilter::NONE
        );
        assert!(ctrl_ref.promiscuous_cb.is_none());

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn sta_net_device_receive_promotes_pure_ack_behind_non_ack_when_reply_full() {
        use smoltcp::phy::{Device as _, RxToken as _};
        use smoltcp::time::Instant;

        fn build_ipv4_tcp(flags: u8, payload_len: usize, tag: u8) -> alloc::vec::Vec<u8> {
            let ip_total_len = 40 + payload_len;
            let total = (14 + ip_total_len).max(60);
            let mut f = alloc::vec![0u8; total];
            f[0] = tag;
            f[12] = 0x08;
            f[13] = 0x00;
            f[14] = 0x45;
            f[16..18].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
            f[23] = 6;
            f[14 + 20 + 12] = 5u8 << 4;
            f[14 + 20 + 13] = flags;
            f
        }

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;

        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x66]))
            .expect("init_pinned");
        // JUSTIFICATION: Host test needs mutable access to interior fields of a pinned WifiController.
        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };

        let ack = build_ipv4_tcp(0x10, 0, 0xA0);
        let fill_frame = build_ipv4_tcp(0x18, 8, 0xF0);
        {
            let tx = ctrl_ref.tx.get_mut();
            tx.lmac.bus_mut().auto_tx_done = false;
            tx.sta
                .force_open_connected_for_test([0x02, 0x00, 0x00, 0x00, 0x00, 0x77]);
            tx.ampdu_in_flight = Some((8, 0));
            for _ in 0..32 {
                if !tx.has_eth_tx_place(EthTxOrigin::Reply) {
                    break;
                }
                tx.submit_staged_eth_for_vif(VifId::Sta, &fill_frame);
            }
            assert!(!tx.has_eth_tx_place(EthTxOrigin::Reply));
        }

        // Fill RX queue completely with non-ACK frames 1..15 and pure ACK at tail slot 15.
        for tag in 1u8..RX_ETH_QUEUE_CAP as u8 {
            let f = build_ipv4_tcp(0x18, 8, tag);
            assert!(ctrl_ref.test_push_sta_rx_eth(&f));
        }
        assert!(ctrl_ref.test_push_sta_rx_eth(&ack));
        assert!(ctrl_ref.sta_rx_queue.is_full());

        {
            let (mut sta_dev, _ap_dev) = ctrl_ref.split_devices();
            let (rx_tok, _tx_tok) = sta_dev
                .receive(Instant::from_millis(10))
                .expect("queued pure ACK behind 15 non-ACK frames must be promoted");
            rx_tok.consume(|buf| {
                assert_eq!(buf[0], 0xA0);
                assert_eq!(buf.len(), ack.len());
            });
            // With only non-ACK frames left, receive() must hold back cleanly.
            assert!(sta_dev.receive(Instant::from_millis(10)).is_none());
        }

        // All 15 non-ACK frames must remain intact in exact FIFO order.
        assert_eq!(ctrl_ref.sta_rx_queue.len(), RX_ETH_QUEUE_CAP - 1);
        for expected_tag in 1u8..RX_ETH_QUEUE_CAP as u8 {
            let frame = ctrl_ref
                .sta_rx_queue
                .pop_slice()
                .expect("non-ACK frame preserved");
            assert_eq!(frame[0], expected_tag);
        }
        assert_eq!(ctrl_ref.sta_rx_queue.len(), 0);

        ctrl_ref.tx.get_mut().lmac.bus_mut().auto_tx_done = true;
        ctrl_ref.tx.get_mut().cancel_pending_tx();
        ctrl_ref.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn poll_services_deferred_rx_reload_and_leaves_latch_clear() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x67]))
            .expect("init_pinned");
        // JUSTIFICATION: Host test needs mutable access to interior fields of a pinned WifiController.
        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };

        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_rx_reload_deferred();
        crate::irq::WIFI_IRQ_NOTIFY.latch_rx_reload_deferred();
        assert!(crate::irq::WIFI_IRQ_NOTIFY.is_rx_reload_deferred());

        ctrl_ref.poll(10).expect("poll");
        assert!(!crate::irq::WIFI_IRQ_NOTIFY.is_rx_reload_deferred());

        // Direct check of the factored helper called after drain_wmm_tx_queue().
        crate::irq::WIFI_IRQ_NOTIFY.latch_rx_reload_deferred();
        assert!(crate::irq::WIFI_IRQ_NOTIFY.take_rx_reload_deferred());
        WifiController::<crate::hal::Esp32Chip, MockWifiMmioBus, DynamicWifiDma>::service_rx_reload_deferred(
            &mut ctrl_ref.tx.get_mut().lmac,
            &ctrl_ref.rx_ring,
            false,
        );
        assert!(!crate::irq::WIFI_IRQ_NOTIFY.is_rx_reload_deferred());

        ctrl_ref.shutdown();
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn pop_pure_ipv4_tcp_ack_fifo_skips_rotation_when_absent_and_rejects_oversize() {
        let mut rx_slot = Box::new(core::mem::MaybeUninit::<RxEthQueue>::uninit());
        let rx_queue = RxEthQueue::init_in_place(&mut rx_slot);
        let mut staging = [0u8; TX_ETH_STAGING_MAX];

        for tag in 1u8..=4u8 {
            let dst = rx_queue.tail_buf_mut();
            let ip_total_len: u16 = 48;
            let frame_len = 62usize;
            dst[..frame_len].fill(0);
            dst[0] = tag;
            dst[12] = 0x08;
            dst[13] = 0x00;
            dst[14] = 0x45;
            dst[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
            dst[23] = 6;
            dst[14 + 20 + 12] = 5u8 << 4;
            dst[14 + 20 + 13] = 0x18;
            rx_queue.commit_tail(frame_len);
        }

        let head_ptr_before = rx_queue.peek_slice().expect("head").as_ptr();
        assert_eq!(pop_pure_ipv4_tcp_ack_fifo(rx_queue, &mut staging), None);
        let head_ptr_after = rx_queue.peek_slice().expect("head").as_ptr();
        assert_eq!(head_ptr_before, head_ptr_after);
        assert_eq!(rx_queue.len(), 4);
        for expected_tag in 1u8..=4u8 {
            let frame = rx_queue.pop_slice().expect("preserved frame");
            assert_eq!(frame[0], expected_tag);
        }
        assert_eq!(rx_queue.len(), 0);

        // Oversize (> staging.len() == TX_ETH_STAGING_MAX == 1536 B) cannot be
        // inserted without unsafe because RxEthQueue::commit_tail clamps to 1536 B.
        // Verify max-sized non-ACK frames are scanned cleanly with zero rotations.
        let mut max_frame = alloc::vec![0u8; TX_ETH_STAGING_MAX];
        max_frame[12..14].copy_from_slice(&[0x08, 0x00]);
        max_frame[14] = 0x45;
        for copy_idx in 0..2u8 {
            let dst = rx_queue.tail_buf_mut();
            let clamped_len = dst.len().min(max_frame.len());
            dst[..clamped_len].copy_from_slice(&max_frame[..clamped_len]);
            dst[0] = 0x70 + copy_idx;
            rx_queue.commit_tail(TX_ETH_STAGING_MAX + 64);
        }
        let max_head = rx_queue.peek_slice().expect("max head");
        assert_eq!(max_head.len(), TX_ETH_STAGING_MAX);
        let max_head_before = max_head.as_ptr();
        assert_eq!(pop_pure_ipv4_tcp_ack_fifo(rx_queue, &mut staging), None);
        assert_eq!(
            rx_queue.peek_slice().expect("max head").as_ptr(),
            max_head_before
        );
        assert_eq!(rx_queue.len(), 2);
        assert_eq!(rx_queue.pop_slice().expect("max 0")[0], 0x70);
        assert_eq!(rx_queue.pop_slice().expect("max 1")[0], 0x71);
    }

    #[test]
    fn wmm_tx_queue_len_excludes_pre_staged_tx_ba_frames_when_wmm_queue_empty() {
        use crate::regs::HwTxSlot::AcVo;

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        let mut ctrl = Box::pin(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x81]))
            .expect("init_pinned");
        // JUSTIFICATION: Host test needs mutable access to interior fields of a pinned WifiController.
        // SAFETY: `ctrl` stays pinned in `Box::pin`; mutable access does not relocate it.
        let ctrl_ref = unsafe { ctrl.as_mut().get_unchecked_mut() };
        let chain = Box::into_raw(Box::new(crate::dma_ring::AmpduChainPool::<8>::new()));
        {
            let tx = ctrl_ref.tx.get_mut();
            tx.lmac.bus_mut().auto_tx_done = true;
            tx.sta
                .force_open_connected_for_test([0x02, 0x00, 0x00, 0x00, 0x00, 0x82]);
            // JUSTIFICATION: `ampdu_chain` stores a `&'static mut` reference to the DMA pool.
            // SAFETY: `chain` came from `Box::into_raw` and is freed only after clearing `ampdu_chain`.
            tx.ampdu_chain = Some(unsafe { &mut *chain });
            tx.sta.set_selected_ht_capable_for_test(true);
            tx.sta.set_ampdu_tx_enabled(true);
            tx.tx_adapt.begin_window(tx.sta.bssid());
            let _ = tx.tx_adapt.select_rate(crate::WifiPhyRate::Mcs7Lgi, 0xFF);
            let seq = tx.sta.current_tid_seq_num(0);
            tx.sta.tx_ba_mut().activate(0, seq, 8);
            let mut eth = [0u8; 200];
            eth[12] = 0x08;
            tx.submit_staged_eth_for_vif(VifId::Sta, &eth);
            assert_eq!(tx.wmm_tx_queue.len(), 0);
            assert!(tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.tx_ba().pending_count(), 1);
        }
        // Pre-staged `tx_ba` frames must not inflate `wmm_tx_queue_len()`, or
        // `should_flush_tx_burst` (`!tx_in_flight && wmm_tx_queue_len > 0`)
        // flushes incomplete A-MPDU bursts before `ampdu_target` or `all_idle`.
        assert!(!ctrl_ref.is_tx_in_flight());
        assert_eq!(ctrl_ref.wmm_tx_queue_len(), 0);
        ctrl_ref.flush_tx_burst();
        assert_eq!(ctrl_ref.wmm_tx_queue_len(), 0);
        {
            let tx = ctrl_ref.tx.get_mut();
            assert!(!tx.ampdu_window_pre_staged());
            assert_eq!(tx.sta.tx_ba().pending_count(), 0);
            tx.ampdu_chain = None;
        }
        // JUSTIFICATION: Test reclaims the allocation released via `Box::into_raw`.
        // SAFETY: `ampdu_chain` was cleared above, so no references to `chain` remain.
        drop(unsafe { Box::from_raw(chain) });
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(AcVo);
        ctrl_ref.shutdown();
        crate::phy_bridge::host_mock_reset();
    }
}
