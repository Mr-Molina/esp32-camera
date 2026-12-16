//! Promiscuous 802.11 sniffer filters, raw frame injection helpers, and custom Vendor IEs.

use crate::dma_ring::WifiRxCtrl;

/// Bitmask of 802.11 frame categories delivered to the promiscuous RX callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PromiscuousFilter(pub u32);

impl PromiscuousFilter {
    /// No frames selected.
    pub const NONE: Self = Self(0);
    /// Management frames (type 0).
    pub const MGMT: Self = Self(1 << 0);
    /// Control frames (type 1, further filtered by [`PromiscuousCtrlFilter`]).
    pub const CTRL: Self = Self(1 << 1);
    /// Data frames (type 2).
    pub const DATA: Self = Self(1 << 2);
    /// Miscellaneous / extension frames (type 3, MIMO/PHY info).
    pub const MISC: Self = Self(1 << 3);
    /// Unaggregated MPDUs.
    pub const MPDU: Self = Self(1 << 4);
    /// Aggregated A-MPDUs.
    pub const AMPDU: Self = Self(1 << 5);
    /// Frames that failed FCS/CRC check (`rx_state != 0`).
    pub const FCSFAIL: Self = Self(1 << 6);
    /// All standard frame types (excluding `FCSFAIL`).
    pub const ALL: Self = Self(
        Self::MGMT.0 | Self::CTRL.0 | Self::DATA.0 | Self::MISC.0 | Self::MPDU.0 | Self::AMPDU.0,
    );

    /// Returns the raw bitmask value.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if `other` bits are all set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl core::ops::BitOr for PromiscuousFilter {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitAnd for PromiscuousFilter {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Bitmask of 802.11 Control frame subtypes (type 1) delivered when
/// [`PromiscuousFilter::CTRL`] is enabled.
///
/// Bit positions match the ESP32 LMAC hardware control-subtype filter mask
/// (`0x3FF7_30F8` / `0x3FF7_30FC` / `0x3FF7_3104` upper 16 bits, shifted from
/// 802.11 control subtypes `7..=15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PromiscuousCtrlFilter(pub u32);

impl PromiscuousCtrlFilter {
    /// No control subtypes selected.
    pub const NONE: Self = Self(0);
    /// Control Wrapper (subtype 7).
    pub const WRAPPER: Self = Self(1 << 23);
    /// Block Ack Request (subtype 8).
    pub const BAR: Self = Self(1 << 24);
    /// Block Ack (subtype 9).
    pub const BA: Self = Self(1 << 25);
    /// PS-Poll (subtype 10).
    pub const PSPOLL: Self = Self(1 << 26);
    /// RTS (subtype 11).
    pub const RTS: Self = Self(1 << 27);
    /// CTS (subtype 12).
    pub const CTS: Self = Self(1 << 28);
    /// ACK (subtype 13).
    pub const ACK: Self = Self(1 << 29);
    /// CF-End (subtype 14).
    pub const CFEND: Self = Self(1 << 30);
    /// CF-End + CF-Ack (subtype 15).
    pub const CFEND_ACK: Self = Self(1 << 31);
    /// All control subtypes.
    pub const ALL: Self = Self(0xFF80_0000);

    /// Returns the raw bitmask value.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if `other` bits are all set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if the given 802.11 control subtype (`0..=15`) is matched.
    #[must_use]
    pub const fn matches_subtype(self, subtype: u8) -> bool {
        if subtype < 7 || subtype > 15 {
            return false;
        }
        let bit = 1u32 << (16 + subtype);
        (self.0 & bit) != 0
    }
}

impl core::ops::BitOr for PromiscuousCtrlFilter {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitAnd for PromiscuousCtrlFilter {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Callback invoked for each 802.11 frame matching the active promiscuous filter.
///
/// Arguments: `(mpdu, rx_ctrl)`.
pub type PromiscuousCallback = fn(mpdu: &[u8], ctrl: &WifiRxCtrl);

/// Frame-type bitmask for custom Vendor Specific IE (`0xDD`) insertion and RX callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VendorIeFrameMask(pub u8);

impl VendorIeFrameMask {
    /// No frames.
    pub const NONE: Self = Self(0);
    /// 802.11 Beacon frames (subtype 8).
    pub const BEACON: Self = Self(1 << 0);
    /// 802.11 Probe Request frames (subtype 4).
    pub const PROBE_REQ: Self = Self(1 << 1);
    /// 802.11 Probe Response frames (subtype 5).
    pub const PROBE_RESP: Self = Self(1 << 2);
    /// 802.11 Association Request frames (subtype 0).
    pub const ASSOC_REQ: Self = Self(1 << 3);
    /// 802.11 Association Response frames (subtype 1).
    pub const ASSOC_RESP: Self = Self(1 << 4);

    /// Returns `true` if `other` bits are all set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl core::ops::BitOr for VendorIeFrameMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// Callback invoked when a Vendor Specific IE (`0xDD`) is observed in a received
/// management frame matching the registered frame mask.
///
/// Arguments: `(frame_type, ie_bytes, rssi)`.
pub type VendorIeCallback = fn(frame_type: VendorIeFrameMask, ie_bytes: &[u8], rssi: i8);

/// Maximum length in bytes of a single custom Vendor Specific IE (Tag + Len + <=255 payload).
pub const MAX_VENDOR_IE_LEN: usize = 64;

/// Fixed-capacity custom Vendor Specific IE store.
#[derive(Debug, Clone, Copy)]
pub struct VendorIeSlot {
    pub mask: VendorIeFrameMask,
    pub len: u8,
    pub bytes: [u8; MAX_VENDOR_IE_LEN],
}

impl VendorIeSlot {
    /// Creates an empty Vendor IE slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mask: VendorIeFrameMask::NONE,
            len: 0,
            bytes: [0u8; MAX_VENDOR_IE_LEN],
        }
    }

    /// Returns the stored Vendor IE slice if configured for `frame_type`.
    #[must_use]
    pub fn get_for(&self, frame_type: VendorIeFrameMask) -> Option<&[u8]> {
        let len = usize::from(self.len);
        if len >= 2 && len <= self.bytes.len() && self.mask.contains(frame_type) {
            Some(&self.bytes[..len])
        } else {
            None
        }
    }
}

impl Default for VendorIeSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if a received MPDU matches `filter` and `ctrl_filter`.
#[must_use]
pub fn matches_promiscuous_filter(
    filter: PromiscuousFilter,
    ctrl_filter: PromiscuousCtrlFilter,
    ctrl: &WifiRxCtrl,
    mpdu: &[u8],
) -> bool {
    if mpdu.is_empty() {
        return false;
    }
    if ctrl.rx_state != 0 && !filter.contains(PromiscuousFilter::FCSFAIL) {
        return false;
    }
    let fc0 = mpdu[0];
    let frame_type = (fc0 >> 2) & 0x03;
    let subtype = (fc0 >> 4) & 0x0F;
    match frame_type {
        0 => filter.contains(PromiscuousFilter::MGMT),
        1 => filter.contains(PromiscuousFilter::CTRL) && ctrl_filter.matches_subtype(subtype),
        2 => filter.contains(PromiscuousFilter::DATA),
        _ => filter.contains(PromiscuousFilter::MISC),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::WifiController;
    use crate::lmac_mmio::{MockWifiMmioBus, VifId};
    use crate::regs::{self, WifiPhyRate};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static SNIFFER_RX_COUNT: AtomicUsize = AtomicUsize::new(0);
    static SNIFFER_LAST_FC0: AtomicUsize = AtomicUsize::new(0);
    static VENDOR_IE_HITS: AtomicUsize = AtomicUsize::new(0);
    static VENDOR_IE_LAST_TAG: AtomicUsize = AtomicUsize::new(0);

    fn test_sniffer_cb(mpdu: &[u8], _ctrl: &WifiRxCtrl) {
        let _ = SNIFFER_RX_COUNT.fetch_add(1, Ordering::SeqCst);
        if let Some(&fc0) = mpdu.first() {
            SNIFFER_LAST_FC0.store(usize::from(fc0), Ordering::SeqCst);
        }
    }

    fn test_vendor_ie_cb(_frame_type: VendorIeFrameMask, ie_bytes: &[u8], _rssi: i8) {
        let _ = VENDOR_IE_HITS.fetch_add(1, Ordering::SeqCst);
        if ie_bytes.len() >= 6 {
            VENDOR_IE_LAST_TAG.store(usize::from(ie_bytes[5]), Ordering::SeqCst);
        }
    }

    #[test]
    fn sniffer_raw_tx_vendor_ie_promiscuous_filter_and_ctrl_subtypes() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        SNIFFER_RX_COUNT.store(0, Ordering::SeqCst);
        SNIFFER_LAST_FC0.store(0, Ordering::SeqCst);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        bus.set_reg(regs::MAC_CTRL_REG_3C04, 0xFF);
        let mut ctrl = core::pin::pin!(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
            .expect("init_pinned");
        // SAFETY: `ctrl` is pinned for the remainder of this test and never moved.
        let ctrl = unsafe { ctrl.as_mut().get_unchecked_mut() };

        ctrl.set_promiscuous_ctrl_filter(PromiscuousCtrlFilter::RTS | PromiscuousCtrlFilter::ACK);
        ctrl.set_promiscuous(
            true,
            PromiscuousFilter::MGMT | PromiscuousFilter::CTRL | PromiscuousFilter::FCSFAIL,
            Some(test_sniffer_cb),
        );

        let sniffer_reg = ctrl.lmac().bus().reg(regs::MAC_RX_SNIFFER_CTRL_REG);
        assert_ne!(sniffer_reg & regs::SNIFFER_CTRL_ENABLE_BIT, 0);

        // Control RTS (type 1, subtype 11 -> fc0 = 0xB4) passes.
        let rts = [0xB4u8, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        ctrl.push_mock_rx_mpdu_with_state(&rts, -45, 0)
            .expect("push rts");
        ctrl.poll(10).expect("poll");
        assert_eq!(SNIFFER_RX_COUNT.load(Ordering::SeqCst), 1);
        assert_eq!(SNIFFER_LAST_FC0.load(Ordering::SeqCst), 0xB4);

        // Control CTS (type 1, subtype 12 -> fc0 = 0xC4) is filtered out.
        let cts = [0xC4u8, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        ctrl.push_mock_rx_mpdu_with_state(&cts, -45, 0)
            .expect("push cts");
        ctrl.poll(20).expect("poll");
        assert_eq!(SNIFFER_RX_COUNT.load(Ordering::SeqCst), 1);

        // FCS-fail Management frame (rx_state != 0) passes when FCSFAIL is set.
        let mut bad_beacon = [0u8; 40];
        bad_beacon[0] = 0x80;
        ctrl.push_mock_rx_mpdu_with_state(&bad_beacon, -60, 0x02)
            .expect("push bad beacon");
        ctrl.poll(30).expect("poll");
        assert_eq!(SNIFFER_RX_COUNT.load(Ordering::SeqCst), 2);

        // Disable promiscuous mode.
        ctrl.set_promiscuous(false, PromiscuousFilter::NONE, None);
        let sniffer_reg_off = ctrl.lmac().bus().reg(regs::MAC_RX_SNIFFER_CTRL_REG);
        assert_eq!(sniffer_reg_off & regs::SNIFFER_CTRL_ENABLE_BIT, 0);
    }

    #[test]
    fn sniffer_raw_tx_vendor_ie_raw_tx_sequence_injection() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        bus.set_reg(regs::MAC_CTRL_REG_3C04, 0xFF);
        let mut ctrl = core::pin::pin!(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]))
            .expect("init_pinned");
        // SAFETY: `ctrl` is pinned for the remainder of this test and never moved.
        let ctrl = unsafe { ctrl.as_mut().get_unchecked_mut() };

        let mut frame = [0u8; 32];
        frame[0] = 0xD0; // Action frame
        frame[22] = 0x25; // frag=5, seq=2
        frame[23] = 0x00;

        // With en_sys_seq = false, caller's sequence number is preserved.
        ctrl.send_raw_80211_tx(VifId::Sta, &frame, WifiPhyRate::Rate6m, false)
            .expect("raw tx no sys seq");
        let tx_frame_no_seq = ctrl
            .tx_slot()
            .try_buffer_slice()
            .expect("tx slot reclaimed");
        assert_eq!(tx_frame_no_seq[22], 0x25);
        assert_eq!(tx_frame_no_seq[23], 0x00);

        // With en_sys_seq = true, sequence number is injected while preserving frag=5.
        ctrl.send_raw_80211_tx(VifId::Sta, &frame, WifiPhyRate::Rate6m, true)
            .expect("raw tx sys seq 1");
        let tx_frame_seq1 = ctrl
            .tx_slot()
            .try_buffer_slice()
            .expect("tx slot reclaimed");
        let seq1 = u16::from_le_bytes([tx_frame_seq1[22], tx_frame_seq1[23]]);
        assert_eq!(seq1 & 0x000F, 5);

        ctrl.send_raw_80211_tx(VifId::Sta, &frame, WifiPhyRate::Rate6m, true)
            .expect("raw tx sys seq 2");
        let tx_frame_seq2 = ctrl
            .tx_slot()
            .try_buffer_slice()
            .expect("tx slot reclaimed");
        let seq2 = u16::from_le_bytes([tx_frame_seq2[22], tx_frame_seq2[23]]);
        assert_eq!(seq2 & 0x000F, 5);
        assert_eq!((seq2 >> 4), ((seq1 >> 4) + 1) & 0x0FFF);
    }

    #[test]
    fn sniffer_raw_tx_vendor_ie_custom_vendor_ie_beacon_probe_resp() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        VENDOR_IE_HITS.store(0, Ordering::SeqCst);
        VENDOR_IE_LAST_TAG.store(0, Ordering::SeqCst);

        let mut bus = MockWifiMmioBus::new();
        bus.auto_init_3d24 = true;
        bus.auto_tx_done = true;
        bus.set_reg(regs::MAC_CTRL_REG_3C04, 0xFF);
        let mut ctrl = core::pin::pin!(WifiController::new(bus));
        let _ = ctrl
            .as_mut()
            .init_pinned(Some([0x02, 0x10, 0x20, 0x30, 0x40, 0x50]))
            .expect("init_pinned");
        // SAFETY: `ctrl` is pinned for the remainder of this test and never moved.
        let ctrl = unsafe { ctrl.as_mut().get_unchecked_mut() };

        let custom_ie = [0xDD, 0x06, 0x18, 0xFE, 0x34, 0x77, 0xAA, 0x55];
        ctrl.set_vendor_ie(
            VendorIeFrameMask::BEACON | VendorIeFrameMask::PROBE_RESP,
            &custom_ie,
        )
        .expect("set_vendor_ie");
        ctrl.set_vendor_ie_callback(Some(test_vendor_ie_cb));

        let ap_cfg =
            crate::ap_fsm::ApConfig::new([0x02, 0x10, 0x20, 0x30, 0x40, 0x51], b"TestAP", 1);
        ctrl.enter_ap_mode(ap_cfg).expect("enter_ap_mode");
        // Trigger AP beacon transmission.
        ctrl.poll(200).expect("poll beacon");
        let beacon_bytes = ctrl
            .tx_slot()
            .try_buffer_slice()
            .expect("tx slot reclaimed");
        assert!(
            beacon_bytes
                .windows(custom_ie.len())
                .any(|w| w == custom_ie),
            "custom vendor IE missing from AP beacon"
        );

        // Inject ProbeReq to trigger AP ProbeResp transmission.
        let mut probe_req = [0u8; 32];
        probe_req[0] = 0x40;
        probe_req[4..10].copy_from_slice(&[0xFF; 6]);
        probe_req[10..16].copy_from_slice(&[0x02, 0x99, 0x88, 0x77, 0x66, 0x55]);
        probe_req[16..22].copy_from_slice(&[0xFF; 6]);
        probe_req[24] = 0x00;
        probe_req[25] = 0x00; // wildcard SSID
        ctrl.push_mock_rx_mpdu(&probe_req, -40)
            .expect("push probe_req");
        ctrl.poll(300).expect("poll probe_resp");
        let probe_resp_bytes = ctrl
            .tx_slot()
            .try_buffer_slice()
            .expect("tx slot reclaimed");
        assert!(
            probe_resp_bytes
                .windows(custom_ie.len())
                .any(|w| w == custom_ie),
            "custom vendor IE missing from AP probe response"
        );

        // Feed a Beacon with custom Vendor IE into RX and verify callback fires.
        let mut rx_bcn = [0u8; 128];
        let bcn_len = crate::frames_80211::build_beacon(
            &[0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01],
            b"PeerAP",
            1,
            100,
            1000,
            1,
            &mut rx_bcn,
        )
        .expect("build_beacon");
        rx_bcn[bcn_len..bcn_len + custom_ie.len()].copy_from_slice(&custom_ie);
        ctrl.push_mock_rx_mpdu(&rx_bcn[..bcn_len + custom_ie.len()], -50)
            .expect("push rx beacon");
        ctrl.poll(400).expect("poll rx beacon");
        assert_eq!(VENDOR_IE_HITS.load(Ordering::SeqCst), 1);
        assert_eq!(VENDOR_IE_LAST_TAG.load(Ordering::SeqCst), 0x77);
    }

    #[test]
    fn vendor_ie_slot_get_for_rejects_out_of_bounds_len() {
        let mut slot = VendorIeSlot::new();
        slot.mask = VendorIeFrameMask::BEACON;
        slot.len = (MAX_VENDOR_IE_LEN as u8).saturating_add(10);
        assert_eq!(slot.get_for(VendorIeFrameMask::BEACON), None);

        slot.len = MAX_VENDOR_IE_LEN as u8;
        assert_eq!(
            slot.get_for(VendorIeFrameMask::BEACON).map(<[u8]>::len),
            Some(MAX_VENDOR_IE_LEN)
        );
    }
}
