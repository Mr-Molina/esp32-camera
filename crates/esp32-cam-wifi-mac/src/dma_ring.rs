//! Wi-Fi MAC DMA descriptor ring and TX slot buffer management.
//!
//! Implements hardware DMA ring buffers for 802.11 frame reception and
//! transmission on the ESP32 Wi-Fi MAC. All descriptors and buffers are
//! 4-byte aligned as required by the Xtensa DMA controller and Miri invariants,
//! use volatile descriptor accesses with Acquire/Release/`memw` barriers, and
//! store DMA-shared state in `UnsafeCell` with `PhantomPinned`.

use core::cell::UnsafeCell;
use core::fmt;
use core::marker::PhantomPinned;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::fence;
use core::sync::atomic::Ordering;

/// Length in bytes of the hardware `rx_ctrl` descriptor prepended to
/// each received 802.11 MPDU buffer by the MAC DMA engine.
pub const RX_CTRL_LEN: usize = 28;

/// Length in bytes of the length word that comes before each MPDU in an RX
/// buffer. It is also word 6 of the first `rx_ctrl` header.
const RX_MPDU_WORD_LEN: usize = 4;

/// Offset of the first MPDU length word in an RX buffer.
const RX_FIRST_MPDU_WORD: usize = RX_CTRL_LEN - RX_MPDU_WORD_LEN;

/// Smallest MPDU length that `libpp.a::wDev_IndicateAmpdu` accepts.
const RX_MIN_SIG_LEN: usize = 24;

/// `rx_ctrl[0]` address match bits of `libpp.a::wDev_IndicateAmpdu`. The
/// hardware decrypts a protected MPDU only when one of them is set.
const RX_ADDR_MATCH_MASK: u32 = 0x7000_0000;

/// Default number of hardware RX DMA descriptor slots in [`WifiDmaBuffers`],
/// [`InlineWifiDma`], [`DynamicWifiDma`], and [`crate::controller::WifiController`].
pub const DEFAULT_RX_SLOTS: usize = 16;

/// Hardware `rx_ctrl[0]` RSSI offset subtracted by classic ESP32 `libpp.a`
/// (`wDev_ProcessRxSucData`: `rx_ctrl[0] -= wDevCtrl[46]`, where `wDevCtrl[46] = 0x60 = 96`).
/// ESP32-S2/S3/C* baseband DMA reports signed dBm directly.
#[cfg(not(any(
    feature = "esp32s2",
    feature = "esp32s3",
    feature = "esp32c2",
    feature = "esp32c3",
    feature = "esp32c6",
)))]
pub const RX_CTRL_RSSI_OFFSET: u8 = 96;

#[cfg(any(
    feature = "esp32s2",
    feature = "esp32s3",
    feature = "esp32c2",
    feature = "esp32c3",
    feature = "esp32c6",
))]
pub const RX_CTRL_RSSI_OFFSET: u8 = 0;

/// Maximum 4-byte aligned DMA buffer length representable in the 12-bit
/// `lldesc_t` `size` and `length` fields (`0xFFC = 4092`).
pub const MAX_DMA_BUF_LEN: usize = 0xFFC;

/// Issues an Acquire memory fence (plus Xtensa `memw`) after observing a
/// hardware-to-software ownership handoff (`OWNER_HW == 0`).
#[inline]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn dma_acquire_barrier() {
    fence(Ordering::Acquire);
    #[cfg(target_arch = "xtensa")]
    {
        // JUSTIFICATION: Xtensa requires `memw` to order descriptor ownership
        // reads before CPU reads of DMA-written RX payload buffers.
        // SAFETY: `memw` only drains/orders processor memory operations.
        unsafe {
            core::arch::asm!("memw", options(nostack, preserves_flags));
        }
    }
}

/// Issues a Release memory fence (plus Xtensa `memw`) before publishing
/// software-to-hardware ownership (`OWNER_HW = 1`).
#[inline]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn dma_release_barrier() {
    #[cfg(target_arch = "xtensa")]
    {
        // JUSTIFICATION: Xtensa requires `memw` to drain CPU buffer and
        // descriptor writes to DRAM before publishing OWNER_HW to DMA.
        // SAFETY: `memw` only drains/orders processor memory operations.
        unsafe {
            core::arch::asm!("memw", options(nostack, preserves_flags));
        }
    }
    fence(Ordering::Release);
}

/// Validates a physical DMA address and converts it to a 32-bit hardware
/// descriptor pointer.
///
/// On Xtensa targets, enforces non-truncating `u32::try_from`, 4-byte
/// alignment, and ESP32 internal DMA DRAM (`0x3FFA_E000..=0x3FFF_FFFF`).
/// On host targets, enforces non-null and 4-byte alignment.
#[inline]
fn validate_dma_ptr(addr: usize) -> Result<u32, DmaRingError> {
    if addr == 0 {
        return Err(DmaRingError::InvalidDmaAddress);
    }
    if (addr & 0x3) != 0 {
        return Err(DmaRingError::InvalidAlignment);
    }

    #[cfg(target_arch = "xtensa")]
    {
        let addr32 = u32::try_from(addr).map_err(|_| DmaRingError::InvalidDmaAddress)?;
        if !crate::regs::is_valid_xtensa_dma_addr(addr32) {
            return Err(DmaRingError::InvalidDmaAddress);
        }
        Ok(addr32)
    }
    #[cfg(not(target_arch = "xtensa"))]
    {
        let addr32 = addr as u32;
        if addr32 == 0 {
            return Err(DmaRingError::InvalidDmaAddress);
        }
        Ok(addr32)
    }
}

/// Errors returned by DMA ring and slot operations.
// DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 under S-5, and ensure_dma is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
#[inline(always)]
fn ensure_dma(condition: bool, error: DmaRingError) -> Result<(), DmaRingError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Errors returned by DMA ring and slot operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaRingError {
    /// Provided buffer or slice is too short (or empty).
    BufferTooShort,
    /// MPDU payload or buffer capacity exceeds the 12-bit DMA limit (`0xFFC`).
    BufferTooLarge,
    /// The RX ring has no completed frames available for consumption.
    RingEmpty,
    /// The TX slot is currently in-flight and cannot accept a new transmission.
    TxBusy,
    /// The ring capacity `N` is zero or invalid.
    InvalidRingSize,
    /// The ring has not been armed with hardware links.
    NotArmed,
    /// DMA buffer length or pointer is not 4-byte aligned.
    InvalidAlignment,
    /// DMA address is null or outside ESP32 internal DRAM bounds.
    InvalidDmaAddress,
    /// Cannot re-arm the ring while descriptors are still owned by hardware DMA.
    RingBusy,
    /// Descriptor flags contain bits outside the valid hardware flag mask.
    InvalidFlags,
}

impl fmt::Display for DmaRingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("buffer too short"),
            Self::BufferTooLarge => f.write_str("payload or buffer exceeds DMA capacity"),
            Self::RingEmpty => f.write_str("no completed RX descriptors available"),
            Self::TxBusy => f.write_str("TX slot is busy"),
            Self::InvalidRingSize => f.write_str("invalid ring descriptor count"),
            Self::NotArmed => f.write_str("DMA ring is not armed"),
            Self::InvalidAlignment => f.write_str("DMA buffer or address is not 4-byte aligned"),
            Self::InvalidDmaAddress => f.write_str("DMA address outside valid internal DRAM"),
            Self::RingBusy => f.write_str("DMA ring has descriptors owned by hardware"),
            Self::InvalidFlags => f.write_str("TX descriptor flags contain invalid bits"),
        }
    }
}

/// Parsed metadata from the 28-byte hardware `rx_ctrl` header prepended to
/// every received frame buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiRxCtrl {
    /// Received signal strength indication in dBm (-128..=127).
    pub rssi: i8,
    /// Hardware PHY rate code.
    pub rate: u8,
    /// Physical layer signal mode (0 = 11b, 1 = 11g, 2 = 11n).
    pub sig_mode: u8,
    /// Modulation and Coding Scheme index (0..=7).
    pub mcs: u8,
    /// Channel width (false = 20 MHz, true = 40 MHz).
    pub cwb: bool,
    /// A-MPDU aggregation indicator.
    pub aggregation: bool,
    /// Short Guard Interval flag.
    pub sgi: bool,
    /// Measured RF noise floor in dBm.
    pub noise_floor: i8,
    /// A-MPDU subframe count.
    pub ampdu_cnt: u8,
    /// Primary radio channel index.
    pub channel: u8,
    /// Secondary radio channel index.
    pub secondary_channel: u8,
    /// Hardware TSF timestamp in microseconds.
    pub timestamp_us: u32,
    /// Antenna path used for reception (0 or 1).
    pub ant: u8,
    /// Physical layer signal length in bytes.
    pub sig_len: u16,
    /// Receiver hardware state byte.
    pub rx_state: u8,
}

impl WifiRxCtrl {
    /// Returns a zeroed [`WifiRxCtrl`] for static ring-buffer initialization.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            rssi: 0,
            rate: 0,
            sig_mode: 0,
            mcs: 0,
            cwb: false,
            aggregation: false,
            sgi: false,
            noise_floor: 0,
            ampdu_cnt: 0,
            channel: 0,
            secondary_channel: 0,
            timestamp_us: 0,
            ant: 0,
            sig_len: 0,
            rx_state: 0,
        }
    }

    /// Parses a `WifiRxCtrl` header from an array of seven 32-bit words (28 bytes).
    ///
    /// The bitfield layout corresponds to the reverse-engineered ESP32 `libpp.a`
    /// hardware specification:
    /// - `w0[7:0]`: `rssi` (signed `i8`)
    /// - `w0[12:8]`: `rate` (5 bits)
    /// - `w0[15:14]`: `sig_mode` (2 bits)
    /// - `w1[6:0]`: `mcs` (7 bits)
    /// - `w1[7]`: `cwb` (1 bit)
    /// - `w1[27]`: `aggregation` (1 bit)
    /// - `w1[31]`: `sgi` (1 bit)
    /// - `w2[7:0]`: `noise_floor` (signed `i8`)
    /// - `w2[15:8]`: `ampdu_cnt` (8 bits)
    /// - `w2[19:16]`: `channel` (4 bits)
    /// - `w2[23:20]`: `secondary_channel` (4 bits)
    /// - `w3`: `timestamp_us` (32 bits)
    /// - `w5[31]`: `ant` (1 bit)
    /// - `w6[11:0]`: `sig_len` (12 bits)
    /// - `w6[31:24]`: `rx_state` (8 bits)
    #[inline]
    #[must_use]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    const fn from_words(w0: u32, w1: u32, w2: u32, w3: u32, w5: u32, w6: u32) -> Self {
        let rssi = ((w0 & 0xFF) as u8).wrapping_sub(RX_CTRL_RSSI_OFFSET) as i8;
        let rate = ((w0 >> 8) & 0x1F) as u8;
        let sig_mode = ((w0 >> 14) & 0x3) as u8;

        let mcs = (w1 & 0x7F) as u8;
        let cwb = (w1 & (1 << 7)) != 0;
        let aggregation = (w1 & (1 << 27)) != 0;
        let sgi = (w1 & (1 << 31)) != 0;

        let noise_floor = (w2 & 0xFF) as u8 as i8;
        let ampdu_cnt = ((w2 >> 8) & 0xFF) as u8;
        let channel = ((w2 >> 16) & 0xF) as u8;
        let secondary_channel = ((w2 >> 20) & 0xF) as u8;

        let timestamp_us = w3;
        let ant = ((w5 >> 31) & 1) as u8;

        let sig_len = (w6 & 0xFFF) as u16;
        let rx_state = ((w6 >> 24) & 0xFF) as u8;

        Self {
            rssi,
            rate,
            sig_mode,
            mcs,
            cwb,
            aggregation,
            sgi,
            noise_floor,
            ampdu_cnt,
            channel,
            secondary_channel,
            timestamp_us,
            ant,
            sig_len,
            rx_state,
        }
    }

    #[inline]
    #[must_use]
    pub const fn parse(words: &[u32; 7]) -> Self {
        Self::from_words(words[0], words[1], words[2], words[3], words[5], words[6])
    }

    /// Parses a `WifiRxCtrl` header from a byte slice of at least
    /// [`RX_CTRL_LEN`] bytes.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn parse_slice(bytes: &[u8]) -> Result<Self, DmaRingError> {
        let Some(slice) = bytes.get(..RX_CTRL_LEN) else {
            return Err(DmaRingError::BufferTooShort);
        };
        let Ok(hdr) = <&[u8; RX_CTRL_LEN]>::try_from(slice) else {
            return Err(DmaRingError::BufferTooShort);
        };

        #[inline]
        const fn read_le_u32(hdr: &[u8; RX_CTRL_LEN], word_idx: usize) -> u32 {
            let off = word_idx * 4;
            u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]])
        }

        Ok(Self::from_words(
            read_le_u32(hdr, 0),
            read_le_u32(hdr, 1),
            read_le_u32(hdr, 2),
            read_le_u32(hdr, 3),
            read_le_u32(hdr, 5),
            read_le_u32(hdr, 6),
        ))
    }

    /// Splits an RX DMA payload buffer (after the 28-byte `rx_ctrl` header) into
    /// `(mpdu, csi_slice)` when `csi-ftm` is enabled.
    #[cfg(feature = "csi-ftm")]
    #[inline]
    pub fn extract_csi_slice<'a>(
        &self,
        rx_payload: &'a [u8],
    ) -> Result<(&'a [u8], &'a [u8]), DmaRingError> {
        let mpdu_len = usize::from(self.sig_len);
        if rx_payload.len() < mpdu_len {
            return Err(DmaRingError::BufferTooShort);
        }
        Ok(rx_payload.split_at(mpdu_len))
    }
}

/// 4-byte aligned hardware RX DMA descriptor (12 bytes).
///
/// Matches the ESP32 Wi-Fi MAC DMA descriptor memory layout:
/// - `word0`: Hardware status and ownership flags.
///   - Bit 31: Owner (1 = Hardware/DMA, 0 = Software/CPU). On ESP32 Wi-Fi RX
///     silicon, hardware leaves bit 31 set to `1` after writing a frame and
///     signals completion via bit 30 (`EOF_BIT` / `has_data`).
///   - Bit 30: EOF (`has_data`, End of Frame — set to `1` on RX completion).
///   - Bit 29: SOF (Start of Frame — left `0` by ESP32 Wi-Fi RX silicon).
///   - Bits 23..12: `length`, received DMA length in bytes (4-byte padded).
///   - Bits 11..0: `size`, buffer capacity in bytes.
/// - `buf_ptr`: Physical address of 4-byte aligned payload buffer.
/// - `next_desc`: Physical address of next descriptor in circular ring.
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiRxDmaDesc {
    /// Control and status word.
    pub word0: u32,
    /// Physical 32-bit address of data buffer.
    pub buf_ptr: u32,
    /// Physical 32-bit address of next descriptor.
    pub next_desc: u32,
}

impl WifiRxDmaDesc {
    /// Hardware ownership bit (`1 << 31`).
    pub const OWNER_HW: u32 = 1 << 31;
    /// End-of-frame flag bit (`1 << 30`).
    pub const EOF_BIT: u32 = 1 << 30;
    /// Start-of-frame flag bit (`1 << 29`).
    pub const SOF_BIT: u32 = 1 << 29;

    /// Creates an empty descriptor owned by software.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word0: 0,
            buf_ptr: 0,
            next_desc: 0,
        }
    }

    #[inline]
    fn read_word0_volatile(&self) -> u32 {
        // JUSTIFICATION: DMA descriptors are mutated asynchronously by the
        // ESP32 SLC DMA engine; volatile read prevents compiler hoisting.
        // SAFETY: `self.word0` is a valid, 4-byte aligned `u32` owned by `self`.
        unsafe { ptr::read_volatile(ptr::addr_of!(self.word0)) }
    }

    #[inline]
    fn write_word0_volatile(&mut self, val: u32) {
        // JUSTIFICATION: Publishing descriptor control bits to hardware DMA
        // requires a volatile store so the write cannot be elided or reordered.
        // SAFETY: `self.word0` is a valid, 4-byte aligned `u32` uniquely borrowed.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!(self.word0), val);
        }
    }

    /// Returns `true` if the descriptor is currently owned by hardware/DMA.
    #[inline]
    #[must_use]
    pub fn is_owner_hw(&self) -> bool {
        (self.read_word0_volatile() & Self::OWNER_HW) != 0
    }

    /// Returns `true` if the descriptor is currently owned by software/CPU.
    #[inline]
    #[must_use]
    pub fn is_owner_sw(&self) -> bool {
        !self.is_owner_hw()
    }

    /// Returns `true` if this descriptor contains the end of a received frame.
    #[inline]
    #[must_use]
    pub fn is_eof(&self) -> bool {
        (self.read_word0_volatile() & Self::EOF_BIT) != 0
    }

    /// Returns `true` if this descriptor contains the start of a received frame.
    #[inline]
    #[must_use]
    pub fn is_sof(&self) -> bool {
        (self.read_word0_volatile() & Self::SOF_BIT) != 0
    }

    /// Returns the received DMA length from the `lldesc_t` `length` field,
    /// bits [23:12]. Hardware pads this up to a 4-byte boundary.
    #[inline]
    #[must_use]
    pub fn payload_len(&self) -> u16 {
        ((self.read_word0_volatile() >> 12) & 0xFFF) as u16
    }

    /// Returns the buffer capacity from the `lldesc_t` `size` field,
    /// bits [11:0].
    #[inline]
    #[must_use]
    pub fn buffer_cap(&self) -> u16 {
        (self.read_word0_volatile() & 0xFFF) as u16
    }

    /// Sets ownership to hardware/DMA with a Release barrier.
    #[inline]
    pub fn set_owner_hw(&mut self) {
        let cur = self.read_word0_volatile();
        dma_release_barrier();
        self.write_word0_volatile(cur | Self::OWNER_HW);
    }

    /// Sets ownership to software/CPU with an Acquire barrier.
    #[inline]
    pub fn set_owner_sw(&mut self) {
        let cur = self.read_word0_volatile();
        self.write_word0_volatile(cur & !Self::OWNER_HW);
        dma_acquire_barrier();
    }

    /// Prepares and arms this descriptor for hardware DMA reception with
    /// the given validated 4-byte aligned capacity (`RX_CTRL_LEN..=0xFFC`).
    ///
    /// Matches vendor `wDev_AppendRxBlocks`: the capacity goes in both the
    /// `size` field (bits [11:0]) and the `length` field (bits [23:12]).
    #[inline]
    pub fn arm(&mut self, capacity: u16) -> Result<(), DmaRingError> {
        let cap_usize = usize::from(capacity);
        if cap_usize < RX_CTRL_LEN {
            return Err(DmaRingError::BufferTooShort);
        }
        if cap_usize > MAX_DMA_BUF_LEN {
            return Err(DmaRingError::BufferTooLarge);
        }
        if (cap_usize & 0x3) != 0 {
            return Err(DmaRingError::InvalidAlignment);
        }

        let cap = u32::from(capacity);
        dma_release_barrier();
        self.write_word0_volatile(Self::OWNER_HW | (cap << 12) | cap);
        Ok(())
    }
}

impl Default for WifiRxDmaDesc {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// One internal-SRAM A-MPDU TX DMA chain entry (`WifiTxDmaDesc` + 1600 B buffer).
#[repr(C, align(4))]
struct AmpduChainEntry {
    desc: UnsafeCell<WifiTxDmaDesc>,
    buffer: UnsafeCell<[u8; 1600]>,
}

impl AmpduChainEntry {
    const fn new() -> Self {
        Self {
            desc: UnsafeCell::new(WifiTxDmaDesc::new()),
            buffer: UnsafeCell::new([0u8; 1600]),
        }
    }

    #[inline]
    fn desc_is_owner_hw(&self) -> bool {
        let dptr = self.desc.get();
        // JUSTIFICATION: Hardware DMA clears `OWNER_HW_BIT` asynchronously.
        // SAFETY: `dptr` points to a valid, 4-byte aligned `WifiTxDmaDesc`.
        unsafe {
            (ptr::read_volatile(ptr::addr_of!((*dptr).ctrl)) & WifiTxDmaDesc::OWNER_HW_BIT) != 0
        }
    }
}

/// Multi-subframe Classic ESP32 hardware A-MPDU TX DMA descriptor pool.
///
/// Each entry holds one 4-byte-aligned `lldesc_t` (`WifiTxDmaDesc`) and one
/// `1600` B packet buffer in internal SRAM so up to `N` full-MTU subframes can
/// be chained via `SOSF_BIT` inside a single TX burst. DMA-shared storage is
/// wrapped in `UnsafeCell` and marked `!Unpin` (`PhantomPinned`) to prevent
/// accidental relocation while a chain transmission is in flight.
#[repr(C, align(4))]
pub struct AmpduChainPool<const N: usize = 8> {
    entries: [AmpduChainEntry; N],
    in_flight: bool,
    active_cnt: usize,
    _pin: PhantomPinned,
}

// JUSTIFICATION: Placed in static internal SRAM under `Core0TakeCell` for
// exclusive Core 0 ownership prior to DMA arming.
// SAFETY: Moving `AmpduChainPool<N>` across threads is sound only while
// `!in_flight` and all descriptors are SW-owned; `_pin: PhantomPinned`
// prevents safe relocation once pinned, and `tx_prepare_chain` requires
// callers to keep `self` pinned until `mark_completed()` runs.
unsafe impl<const N: usize> Send for AmpduChainPool<N> {}

impl<const N: usize> Default for AmpduChainPool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AmpduChainPool<N> {
    /// Initializes an `AmpduChainPool` directly inside `slot`, avoiding a
    /// large stack allocation (`~12.9 KiB` for `N = 8`) at runtime.
    pub fn init_in_place(slot: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        const {
            assert!(N >= 2, "AmpduChainPool requires at least 2 subframes");
        }
        let ptr = slot.as_mut_ptr();
        let _ = |s: &Self| {
            let Self {
                entries: _,
                in_flight: _,
                active_cnt: _,
                _pin: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `AmpduChainPool<N>` directly inside a
        // caller-provided `MaybeUninit` slot avoids large stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut`.
        unsafe {
            let entries_ptr = ptr::addr_of_mut!((*ptr).entries).cast::<AmpduChainEntry>();
            for i in 0..N {
                let entry_ptr = entries_ptr.add(i);
                ptr::addr_of_mut!((*entry_ptr).desc)
                    .cast::<WifiTxDmaDesc>()
                    .write(WifiTxDmaDesc::new());
                ptr::addr_of_mut!((*entry_ptr).buffer).write_bytes(0, 1);
            }
            ptr::addr_of_mut!((*ptr).in_flight).write(false);
            ptr::addr_of_mut!((*ptr).active_cnt).write(0);
            ptr::addr_of_mut!((*ptr)._pin).write(PhantomPinned);
            slot.assume_init_mut()
        }
    }

    /// Creates an idle A-MPDU TX chain pool with `N` entries.
    #[must_use]
    pub const fn new() -> Self {
        const {
            assert!(N >= 2, "AmpduChainPool requires at least 2 subframes");
        }
        Self {
            entries: [const { AmpduChainEntry::new() }; N],
            in_flight: false,
            active_cnt: 0,
            _pin: PhantomPinned,
        }
    }

    /// Returns `true` if a chained A-MPDU transmission is currently in flight.
    #[inline]
    #[must_use]
    pub const fn is_in_flight(&self) -> bool {
        self.in_flight
    }

    /// Returns `true` if any active descriptor still has `OWNER_HW_BIT` set.
    #[inline]
    #[must_use]
    pub fn has_owner_hw(&self) -> bool {
        let cnt = self.active_cnt.min(N);
        self.entries[..cnt]
            .iter()
            .any(AmpduChainEntry::desc_is_owner_hw)
    }

    /// Reclaims descriptor ownership after hardware TX finishes or drains.
    ///
    /// # Safety
    /// Caller must ensure hardware TX DMA is quiescent (`TX_ACTIVE == 0` or
    /// `TX_DONE` observed) before calling this method.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub(crate) unsafe fn mark_completed(&mut self) {
        let cnt = self.active_cnt.min(N);
        for entry in &self.entries[..cnt] {
            let dptr = entry.desc.get();
            // JUSTIFICATION: Volatile clear reclaims descriptor after DMA quiesce.
            // SAFETY: `dptr` is valid, 4-byte aligned, and DMA is quiescent.
            unsafe {
                let ctrl = ptr::read_volatile(ptr::addr_of!((*dptr).ctrl));
                ptr::write_volatile(
                    ptr::addr_of_mut!((*dptr).ctrl),
                    ctrl & !WifiTxDmaDesc::OWNER_HW_BIT,
                );
            }
        }
        dma_acquire_barrier();
        self.in_flight = false;
        self.active_cnt = 0;
    }

    /// Prepares a `2..=N` subframe Classic ESP32 hardware A-MPDU `lldesc_t` chain.
    ///
    /// Returns `(desc0_addr, mpdus[0].len(), total_ampdu_len)` where
    /// `mpdus[0].len()` is the raw first MPDU length (without the 4-byte
    /// hardware delimiter or FCS) so `TX_PLCP1_REG[11:0]` and `TX_HTSIG2[15:0]`
    /// receive `first_mpdu_len + 4`. Rejects `empty_delims > 0x7F` and
    /// `total_ampdu_len > u16::MAX` with [`DmaRingError::BufferTooLarge`].
    /// Note: default live tuning uses `empty_delims = 0`; for `empty_delims > 0`,
    /// intermediate subframes (`i + 1 < cnt`) add `4 * empty_delims` bytes to
    /// `total_ampdu_len` while the final subframe excludes trailing empty
    /// delimiters, matching `libpp.a::ppCalTxAMPDULength`.
    ///
    /// # Safety
    /// Caller must keep `self` pinned in internal DMA-capable SRAM until
    /// `mark_completed()` runs after hardware TX finishes or drains cleanly.
    pub unsafe fn tx_prepare_chain(
        &mut self,
        mpdus: &[&[u8]],
        empty_delims: u8,
    ) -> Result<(u32, usize, usize), DmaRingError> {
        let cnt = mpdus.len();
        if cnt < 2 {
            return Err(DmaRingError::BufferTooShort);
        }
        if cnt > N {
            return Err(DmaRingError::BufferTooLarge);
        }
        if empty_delims > 0x7F {
            return Err(DmaRingError::BufferTooLarge);
        }
        if self.in_flight {
            let prev_cnt = self.active_cnt.min(N);
            if self.entries[..prev_cnt]
                .iter()
                .any(AmpduChainEntry::desc_is_owner_hw)
            {
                return Err(DmaRingError::TxBusy);
            }
            dma_acquire_barrier();
            self.in_flight = false;
            self.active_cnt = 0;
        } else if self.entries.iter().any(AmpduChainEntry::desc_is_owner_hw) {
            return Err(DmaRingError::TxBusy);
        }

        let mut total_ampdu_len = 0usize;
        let mut desc_addrs = [0u32; N];
        let mut buf_addrs = [0u32; N];
        let mut sub_lens = [0u16; N];
        let mut hw_delims = [0u32; N];

        for (i, mpdu) in mpdus.iter().enumerate() {
            if mpdu.is_empty() {
                return Err(DmaRingError::BufferTooShort);
            }
            let f_len = mpdu
                .len()
                .checked_add(4)
                .ok_or(DmaRingError::BufferTooLarge)?;
            let sub_len = f_len.checked_add(4).ok_or(DmaRingError::BufferTooLarge)?;
            if sub_len > 1600 {
                return Err(DmaRingError::BufferTooLarge);
            }
            let f_u16 = u16::try_from(f_len).map_err(|_| DmaRingError::BufferTooLarge)?;
            let sub_u16 = u16::try_from(sub_len).map_err(|_| DmaRingError::BufferTooLarge)?;
            let seq = if mpdu.len() >= 24 {
                (u16::from_le_bytes([mpdu[22], mpdu[23]]) >> 4) as u8
            } else {
                0
            };
            hw_delims[i] = (u32::from(seq) << 24)
                | (u32::from(empty_delims) << 12)
                | u32::from(f_u16 & 0x0FFF);

            let entry = &self.entries[i];
            buf_addrs[i] = validate_dma_ptr(entry.buffer.get() as usize)?;
            desc_addrs[i] = validate_dma_ptr(entry.desc.get() as usize)?;
            sub_lens[i] = sub_u16;

            let add_len = if i + 1 < cnt {
                ((sub_len + 3) & !3)
                    .checked_add(4 * usize::from(empty_delims))
                    .ok_or(DmaRingError::BufferTooLarge)?
            } else {
                sub_len
            };
            total_ampdu_len = total_ampdu_len
                .checked_add(add_len)
                .ok_or(DmaRingError::BufferTooLarge)?;
            if total_ampdu_len > usize::from(u16::MAX) {
                return Err(DmaRingError::BufferTooLarge);
            }
        }

        for (i, mpdu) in mpdus.iter().enumerate() {
            let entry = &self.entries[i];
            // JUSTIFICATION: Exclusive SW ownership and all subframe bounds were
            // verified above; copy delimiter + MPDU + zero FCS into SRAM buffer.
            // SAFETY: `mpdu.len() + 8 <= 1600`, and `mpdu` cannot alias `self.entries`.
            unsafe {
                let base = entry.buffer.get().cast::<u8>();
                ptr::copy_nonoverlapping(hw_delims[i].to_le_bytes().as_ptr(), base, 4);
                ptr::copy_nonoverlapping(mpdu.as_ptr(), base.add(4), mpdu.len());
                ptr::write_bytes(base.add(4 + mpdu.len()), 0, 4);
            }
        }

        // Link descriptors tail-to-head so `desc0` publishes `OWNER_HW` last.
        for i in (0..cnt).rev() {
            let is_last = i + 1 == cnt;
            let flags = if is_last {
                WifiTxDmaDesc::OWNER_HW_BIT | WifiTxDmaDesc::SOSF_BIT | WifiTxDmaDesc::EOF_BIT
            } else {
                WifiTxDmaDesc::OWNER_HW_BIT | WifiTxDmaDesc::SOSF_BIT
            };
            let next_desc = if is_last { 0 } else { desc_addrs[i + 1] };
            // JUSTIFICATION: Exclusive SW ownership verified above; `prepare_with_flags`
            // enforces write ordering and Release barrier before setting `OWNER_HW`.
            // SAFETY: `self.entries[i].desc` is valid, aligned, and SW-owned.
            let res = unsafe {
                let dptr = &mut *self.entries[i].desc.get();
                dptr.prepare_with_flags(buf_addrs[i], sub_lens[i], sub_lens[i], flags, next_desc)
            };
            if let Err(err) = res {
                // `desc0` was never published; clear `OWNER_HW_BIT` on already-armed entries.
                for entry in &self.entries[(i + 1)..cnt] {
                    let dptr = entry.desc.get();
                    // JUSTIFICATION: `desc0` was never published to hardware DMA,
                    // so clearing `OWNER_HW_BIT` restores SW ownership cleanly.
                    // SAFETY: `dptr` points to a valid, 4-byte aligned `WifiTxDmaDesc`.
                    unsafe {
                        let ctrl = ptr::read_volatile(ptr::addr_of!((*dptr).ctrl));
                        ptr::write_volatile(
                            ptr::addr_of_mut!((*dptr).ctrl),
                            ctrl & !WifiTxDmaDesc::OWNER_HW_BIT,
                        );
                    }
                }
                dma_release_barrier();
                return Err(err);
            }
        }

        self.in_flight = true;
        self.active_cnt = cnt;
        Ok((desc_addrs[0], mpdus[0].len(), total_ampdu_len))
    }
}

/// 4-byte aligned hardware TX DMA descriptor (12 bytes).
///
/// Matches the ESP32 Wi-Fi MAC TX DMA descriptor memory layout:
/// - `ctrl`: Control word (`0xC000_0000 | (len << 12) | cap`), the ROM
///   `lldesc_t` layout.
///   - Bit 31: Owner (1 = Hardware/DMA, 0 = Software/CPU).
///   - Bit 30: EOF (End of Frame).
///   - Bit 29: SOSF (clear for single-buffer vendor TX).
///   - Bits 23..12: `length`, packet payload length in bytes.
///   - Bits 11..0: `size`, buffer capacity in bytes.
/// - `buf_ptr`: Physical address of 4-byte aligned payload buffer.
/// - `next_desc`: Physical address of next descriptor (0 for single frame).
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiTxDmaDesc {
    /// Control and status word.
    pub ctrl: u32,
    /// Physical 32-bit address of data buffer.
    pub buf_ptr: u32,
    /// Physical 32-bit address of next descriptor.
    pub next_desc: u32,
}

impl WifiTxDmaDesc {
    /// Hardware DMA ownership bit (bit 31).
    pub const OWNER_HW_BIT: u32 = 0x8000_0000;
    /// End-of-frame descriptor flag (bit 30).
    pub const EOF_BIT: u32 = 0x4000_0000;
    /// Start-of-subframe descriptor flag (bit 29) for chained TX descriptors.
    pub const SOSF_BIT: u32 = 0x2000_0000;
    /// Combined control bits for single-buffer TX: Owner (bit 31) and EOF (bit 30).
    pub const CTRL_FLAGS: u32 = Self::OWNER_HW_BIT | Self::EOF_BIT;
    /// Bitmask of all valid hardware TX descriptor flag bits (`[31:29]`).
    pub const VALID_FLAGS_MASK: u32 = Self::OWNER_HW_BIT | Self::EOF_BIT | Self::SOSF_BIT;

    /// Creates an empty TX descriptor owned by software.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ctrl: 0,
            buf_ptr: 0,
            next_desc: 0,
        }
    }

    #[inline]
    fn read_ctrl_volatile(&self) -> u32 {
        // JUSTIFICATION: TX DMA descriptors are cleared asynchronously by
        // hardware; volatile read prevents compiler hoisting in poll loops.
        // SAFETY: `self.ctrl` is a valid, 4-byte aligned `u32` owned by `self`.
        unsafe { ptr::read_volatile(ptr::addr_of!(self.ctrl)) }
    }

    /// Returns `true` if the descriptor is currently owned by hardware/DMA.
    #[inline]
    #[must_use]
    pub fn is_owner_hw(&self) -> bool {
        (self.read_ctrl_volatile() & 0x8000_0000) != 0
    }

    /// Returns `true` if the descriptor is currently owned by software/CPU.
    #[inline]
    #[must_use]
    pub fn is_owner_sw(&self) -> bool {
        !self.is_owner_hw()
    }

    /// Returns the configured payload length from the `lldesc_t` `length`
    /// field, bits [23:12].
    #[inline]
    #[must_use]
    pub fn payload_len(&self) -> u16 {
        ((self.read_ctrl_volatile() >> 12) & 0xFFF) as u16
    }

    /// Returns the buffer capacity from the `lldesc_t` `size` field,
    /// bits [11:0].
    #[inline]
    #[must_use]
    pub fn buffer_cap(&self) -> u16 {
        (self.read_ctrl_volatile() & 0xFFF) as u16
    }

    /// Prepares the TX descriptor for single-frame hardware transmission.
    ///
    /// Writes `buf_ptr` and `next_desc` first, issues a Release/`memw` barrier,
    /// and publishes `ctrl` (containing `OWNER_HW`) last so DMA never observes
    /// a half-initialized descriptor.
    #[inline]
    pub fn prepare(&mut self, buf_addr: u32, cap: u16, len: u16) -> Result<(), DmaRingError> {
        self.prepare_with_flags(buf_addr, cap, len, Self::CTRL_FLAGS, 0)
    }

    /// Prepares the TX descriptor with explicit `ctrl` flags (`OWNER_HW`,
    /// `EOF`, `SOSF`) and `next_desc` link for scatter-gather DMA chains.
    #[inline]
    pub fn prepare_with_flags(
        &mut self,
        buf_addr: u32,
        cap: u16,
        len: u16,
        flags: u32,
        next_desc: u32,
    ) -> Result<(), DmaRingError> {
        if (flags & !Self::VALID_FLAGS_MASK) != 0 {
            return Err(DmaRingError::InvalidFlags);
        }
        let cap_usize = usize::from(cap);
        let len_usize = usize::from(len);
        if cap_usize == 0 || len_usize == 0 {
            return Err(DmaRingError::BufferTooShort);
        }
        if cap_usize > MAX_DMA_BUF_LEN || len_usize > cap_usize {
            return Err(DmaRingError::BufferTooLarge);
        }
        if buf_addr == 0 {
            return Err(DmaRingError::InvalidDmaAddress);
        }
        if (buf_addr & 0x3) != 0 {
            return Err(DmaRingError::InvalidAlignment);
        }
        if next_desc != 0 && (next_desc & 0x3) != 0 {
            return Err(DmaRingError::InvalidAlignment);
        }
        #[cfg(target_arch = "xtensa")]
        if !crate::regs::is_valid_xtensa_dma_addr(buf_addr)
            || (next_desc != 0 && !crate::regs::is_valid_xtensa_dma_addr(next_desc))
        {
            return Err(DmaRingError::InvalidDmaAddress);
        }

        let len_bits = u32::from(len) << 12;
        let cap_bits = u32::from(cap);
        let ctrl_word = flags | len_bits | cap_bits;

        // JUSTIFICATION: Hardware TX DMA reads `buf_ptr` and `next_desc`
        // immediately upon seeing `OWNER_HW` in `ctrl`; volatile writes ordered
        // by a Release barrier guarantee pointer visibility before handoff.
        // SAFETY: Fields belong to uniquely borrowed `self`, 4-byte aligned.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!(self.buf_ptr), buf_addr);
            ptr::write_volatile(ptr::addr_of_mut!(self.next_desc), next_desc);
        }
        dma_release_barrier();
        // JUSTIFICATION: Final volatile publish of TX descriptor control word
        // with OWNER_HW after payload and pointer writes are ordered.
        // SAFETY: `self.ctrl` is a valid 4-byte aligned field of `self`.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!(self.ctrl), ctrl_word);
        }
        Ok(())
    }

    /// Prepares a Classic ESP32 A-MPDU subframe descriptor matching
    /// `libpp.a::ppProcTxSecFrame` and `ppCalSubFrameLength`:
    /// - `ctrl[11:0]` = `size` (`mpdu_len + 4` FCS bytes)
    /// - `ctrl[18:12]` = `empty_delims` (`0..=127`, NOT `mpdu_len`)
    /// - `ctrl[21:19]` = `0`
    pub fn prepare_ampdu_subframe(
        &mut self,
        buf_addr: u32,
        size: u16,
        empty_delims: u8,
        flags: u32,
        next_desc: u32,
    ) -> Result<(), DmaRingError> {
        if (flags & !Self::VALID_FLAGS_MASK) != 0 {
            return Err(DmaRingError::InvalidFlags);
        }
        let size_usize = usize::from(size);
        if size_usize == 0 {
            return Err(DmaRingError::BufferTooShort);
        }
        if size_usize > MAX_DMA_BUF_LEN || empty_delims > 0x7F {
            return Err(DmaRingError::BufferTooLarge);
        }
        if buf_addr == 0 {
            return Err(DmaRingError::InvalidDmaAddress);
        }
        if (buf_addr & 0x3) != 0 || (next_desc != 0 && (next_desc & 0x3) != 0) {
            return Err(DmaRingError::InvalidAlignment);
        }
        #[cfg(target_arch = "xtensa")]
        if !crate::regs::is_valid_xtensa_dma_addr(buf_addr)
            || (next_desc != 0 && !crate::regs::is_valid_xtensa_dma_addr(next_desc))
        {
            return Err(DmaRingError::InvalidDmaAddress);
        }
        let ctrl_word = flags | (u32::from(empty_delims) << 12) | u32::from(size);
        // JUSTIFICATION: Hardware TX DMA reads `buf_ptr` and `next_desc`
        // immediately upon seeing `OWNER_HW` in `ctrl`; volatile writes ordered
        // by a Release barrier guarantee pointer visibility before handoff.
        // SAFETY: Fields belong to uniquely borrowed `self`, 4-byte aligned.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!(self.buf_ptr), buf_addr);
            ptr::write_volatile(ptr::addr_of_mut!(self.next_desc), next_desc);
        }
        dma_release_barrier();
        // JUSTIFICATION: Final volatile publish of TX descriptor control word
        // with OWNER_HW after payload and pointer writes are ordered.
        // SAFETY: `self.ctrl` is a valid 4-byte aligned field of `self`.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!(self.ctrl), ctrl_word);
        }
        Ok(())
    }
}

impl Default for WifiTxDmaDesc {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// 4-byte aligned payload buffer wrapper.
#[repr(C, align(4))]
#[derive(Clone)]
pub struct DmaBuffer<const LEN: usize>(pub [u8; LEN]);

impl<const LEN: usize> DmaBuffer<LEN> {
    /// Zero-initialized constant buffer for const array initialization.
    const ZERO: Self = Self::new();

    /// Creates a zeroed 4-byte aligned DMA buffer.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self([0u8; LEN])
    }

    /// Returns the buffer as an immutable byte slice.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Returns the buffer as a mutable byte slice.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const LEN: usize> Default for DmaBuffer<LEN> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of inspecting or popping the current head descriptor of
/// [`WifiRxRing`].
///
/// Explicitly separates an empty ring (`OWNER_HW == 1 && EOF_BIT == 0`, or
/// unarmed) from a malformed descriptor (`M-071` / `M-089`) so callers always
/// recycle malformed slots instead of wedging the RX ring.
#[derive(Debug, PartialEq, Eq)]
pub enum RxPop<'a> {
    /// Head descriptor is still armed and waiting for hardware DMA
    /// (`OWNER_HW == 1 && EOF_BIT == 0`), or ring is unarmed/empty.
    Empty,
    /// Head descriptor failed integrity checks (`EOF_BIT == 0` with
    /// `OWNER_HW == 0`, out-of-range `desc_len`, or invalid `rx_ctrl` header).
    /// Caller MUST call [`WifiRxRing::recycle_current`].
    Malformed,
    /// Valid received frame with parsed hardware `rx_ctrl` and payload slice.
    Frame(WifiRxCtrl, &'a [u8]),
}

/// Position of the consumer inside the reception at the ring head.
///
/// The hardware writes a received A-MPDU as one reception: one `rx_ctrl` block,
/// then every MPDU with its own length word, in one or more buffers. Only the
/// last buffer has `EOF_BIT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxCursor {
    /// The head buffer starts a new reception.
    Start,
    /// The next MPDU has its length word at `off` in the head buffer.
    Mpdu { off: usize },
    /// The next MPDU spanned two buffers and is now joined at byte 0 of the
    /// head buffer. The MPDU after it is at `next_off` in the next buffer.
    Joined {
        word: u32,
        len: usize,
        next_off: usize,
    },
    /// The rest of the reception is damaged. Drop buffers through `EOF_BIT`.
    Discard,
}

/// Location of one MPDU relative to the start of the head buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RxMpduSpan {
    word: u32,
    start: usize,
    /// Stored bytes, without the FCS and MIC that the hardware removes.
    len: usize,
}

/// Circular hardware RX DMA ring holding `N` descriptors and `N` aligned
/// buffers.
///
/// DMA-shared descriptor and buffer storage is wrapped in `UnsafeCell` and
/// marked `!Unpin` (`PhantomPinned`) to prevent accidental relocation after
/// hardware pointer arming.
#[repr(C, align(4))]
pub struct WifiRxRing<const N: usize, const BUF_LEN: usize> {
    descs: UnsafeCell<[WifiRxDmaDesc; N]>,
    buffers: UnsafeCell<[DmaBuffer<BUF_LEN>; N]>,
    head: usize,
    tail: usize,
    armed: bool,
    cursor: RxCursor,
    /// `rx_ctrl` words 0 to 5 of the A-MPDU at the ring head.
    agg_ctrl: [u32; 6],
    _pin: PhantomPinned,
}

impl<const N: usize, const BUF_LEN: usize> WifiRxRing<N, BUF_LEN> {
    /// Initializes a `WifiRxRing` directly inside `slot`, avoiding a large
    /// stack allocation when instantiating inside static or heap storage.
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 under S-5, and in-place initializer returns `&mut Self` rather than `Result`. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Direct field initialization inside `MaybeUninit<Self>` without 13 KiB stack temporaries requires `unsafe`. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-2: Field-by-field `MaybeUninit` initialization uses raw pointers from `as_mut_ptr` and `addr_of_mut!`. Approved by Jose Molina on 2026-12-14.
    pub fn init_in_place(slot: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        // Exhaustive destructure closure is unused at runtime and exists only to catch added fields at compile time.
        let _ = |s: &Self| {
            let Self {
                descs: _,
                buffers: _,
                head: _,
                tail: _,
                armed: _,
                cursor: _,
                agg_ctrl: _,
                _pin: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `WifiRxRing` (~25.2 KiB at DEFAULT_RX_SLOTS=16)
        // directly inside a caller-provided `MaybeUninit` slot avoids large stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut`.
        unsafe {
            let descs_ptr = ptr::addr_of_mut!((*ptr).descs).cast::<WifiRxDmaDesc>();
            for idx in 0..N {
                descs_ptr.add(idx).write(WifiRxDmaDesc::new());
            }
            ptr::addr_of_mut!((*ptr).buffers).write_bytes(0, 1);
            ptr::addr_of_mut!((*ptr).head).write(0);
            ptr::addr_of_mut!((*ptr).tail).write(0);
            ptr::addr_of_mut!((*ptr).armed).write(false);
            ptr::addr_of_mut!((*ptr).cursor).write(RxCursor::Start);
            ptr::addr_of_mut!((*ptr).agg_ctrl).write([0; 6]);
            ptr::addr_of_mut!((*ptr)._pin).write(PhantomPinned);
            slot.assume_init_mut()
        }
    }

    /// Creates an unlinked, zeroed RX DMA ring.
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 under S-5, and `const fn new` cannot return `Result`. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            descs: UnsafeCell::new([WifiRxDmaDesc::new(); N]),
            buffers: UnsafeCell::new([DmaBuffer::ZERO; N]),
            head: 0,
            tail: 0,
            armed: false,
            cursor: RxCursor::Start,
            agg_ctrl: [0; 6],
            _pin: PhantomPinned,
        }
    }

    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn desc_ptr(&self, idx: usize) -> *mut WifiRxDmaDesc {
        // JUSTIFICATION: Accessing individual DMA descriptors via raw pointer
        // derived from `UnsafeCell` avoids creating Rust references over
        // hardware-owned slots.
        // SAFETY: Caller has verified `idx < N`.
        unsafe { self.descs.get().cast::<WifiRxDmaDesc>().add(idx) }
    }

    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn read_desc_word0(&self, idx: usize) -> u32 {
        let p = self.desc_ptr(idx);
        // JUSTIFICATION: Descriptor `word0` is asynchronously updated by DMA;
        // volatile read prevents compiler hoisting.
        // SAFETY: `idx < N` is verified by callers and `word0` is aligned.
        unsafe { ptr::read_volatile(ptr::addr_of!((*p).word0)) }
    }

    #[inline]
    fn desc_is_owner_hw(&self, idx: usize) -> bool {
        (self.read_desc_word0(idx) & WifiRxDmaDesc::OWNER_HW) != 0
    }

    /// Returns `true` if descriptor `idx` is armed (`OWNER_HW == 1`) and still
    /// waiting for hardware RX completion (`EOF_BIT == 0` / `has_data == 0`).
    #[inline]
    fn desc_is_hw_armed(&self, idx: usize) -> bool {
        let word0 = self.read_desc_word0(idx);
        (word0 & WifiRxDmaDesc::OWNER_HW) != 0 && (word0 & WifiRxDmaDesc::EOF_BIT) == 0
    }

    /// Arms a pinned circular descriptor ring in-place, linking descriptor
    /// addresses and assigning buffer pointers.
    ///
    /// # Safety
    ///
    /// Pinning guarantees address stability until `self` is dropped, but
    /// `WifiRxRing` does not own the MAC MMIO peripheral and cannot halt RX DMA
    /// on drop. The caller MUST guarantee that hardware RX DMA is halted and
    /// quiescent before `self` is dropped, or that `self` has `'static`
    /// lifetime.
    // JUSTIFICATION: Hardware RX DMA requires self-referential physical ring
    // addresses that remain live until hardware RX DMA is explicitly halted.
    pub unsafe fn arm_ring_pinned(self: Pin<&mut Self>) -> Result<(), DmaRingError> {
        // JUSTIFICATION: `arm_ring` initializes internal self-referential DMA
        // pointers in-place; `self: Pin<&mut Self>` enforces address stability.
        // SAFETY: `arm_ring` never moves `self` out of its pinned location.
        let this = unsafe { self.get_unchecked_mut() };
        // JUSTIFICATION: Caller guarantees both pinned address stability and
        // that hardware RX DMA will be halted before `self` is dropped.
        // SAFETY: Caller upheld `arm_ring_pinned` safety contract.
        unsafe { this.arm_ring() }
    }

    /// Arms the circular descriptor ring in-place, linking descriptor addresses
    /// and assigning buffer pointers.
    ///
    /// Prefer [`Self::arm_ring_pinned`] when holding a `Pin<&mut Self>`.
    ///
    /// # Safety
    ///
    /// This method stores self-referential physical pointers (`buf_ptr` and
    /// `next_desc`) into hardware DMA descriptors. The caller MUST guarantee
    /// that `self` remains pinned at a fixed memory address (never moved or
    /// dropped while armed) for as long as hardware RX DMA is enabled.
    // JUSTIFICATION: Hardware RX DMA requires self-referential physical ring
    // addresses; exposing an explicit `unsafe` entry point lets pinned static
    // drivers arm in-place when `Pin<&mut Self>` cannot cross trait bounds.
    // DEVIATION R4-2: Pre-arm validation, rx_ctrl scrubbing, null-terminated linking, and barrier-ordered OWNER_HW publish span 66 lines. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Hardware DMA ring arming requires `unsafe` pinned-address contract and volatile descriptor writes. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-2: `UnsafeCell` DMA buffer and descriptor slots are addressed via raw pointers without forming aliasing Rust references. Approved by Jose Molina on 2026-12-14.
    pub unsafe fn arm_ring(&mut self) -> Result<(), DmaRingError> {
        ensure_dma(N > 0, DmaRingError::InvalidRingSize)?;
        ensure_dma(BUF_LEN >= RX_CTRL_LEN, DmaRingError::BufferTooShort)?;
        ensure_dma(BUF_LEN <= MAX_DMA_BUF_LEN, DmaRingError::BufferTooLarge)?;
        ensure_dma((BUF_LEN & 0x3) == 0, DmaRingError::InvalidAlignment)?;

        // Prevent re-arming over descriptors currently owned by live DMA.
        if self.armed {
            for idx in 0..N {
                ensure_dma(!self.desc_is_owner_hw(idx), DmaRingError::RingBusy)?;
            }
        }

        let descs_base = self.descs.get() as usize;
        let desc_stride = core::mem::size_of::<WifiRxDmaDesc>();
        let cap_u32 = BUF_LEN as u32;
        let armed_word0 = WifiRxDmaDesc::OWNER_HW | (cap_u32 << 12) | cap_u32;

        // Validate all descriptor and buffer addresses before mutating state.
        for v in 0..N {
            let desc_addr = descs_base
                .checked_add(v * desc_stride)
                .ok_or(DmaRingError::InvalidDmaAddress)?;
            // Pre-flight validation propagates errors via `?`; concrete link addresses are computed below.
            let _ = validate_dma_ptr(desc_addr)?;

            // JUSTIFICATION: Computing the physical address of buffer slot `v`
            // from `UnsafeCell` for pre-arm address validation.
            // SAFETY: `v < N` is strictly within `[DmaBuffer<BUF_LEN>; N]`.
            let buf_ptr = unsafe { self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(v) };
            // Pre-flight validation propagates errors via `?`; concrete buffer addresses are computed below.
            let _ = validate_dma_ptr(buf_ptr as usize)?;
        }

        const _: [(); 0] = [(); RX_CTRL_LEN % 4];
        const RX_CTRL_WORDS: usize = RX_CTRL_LEN / 4;

        for i in 0..N {
            let next_desc_addr = if i + 1 < N {
                validate_dma_ptr(descs_base + (i + 1) * desc_stride)?
            } else {
                0
            };
            // JUSTIFICATION: Accessing buffer slot `i` via `UnsafeCell` raw
            // pointer while all slots are SW-owned (checked above).
            // SAFETY: `i < N`; no hardware DMA owns slot `i`.
            let buf_slot = unsafe { self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(i) };
            let buf_addr = validate_dma_ptr(buf_slot as usize)?;

            // Scrub rx_ctrl header prefix before exposing buffer to DMA.
            // JUSTIFICATION: Volatile 32-bit word zeroing ensures stale rx_ctrl
            // words cannot survive in memory before DMA ownership handoff while
            // avoiding byte-by-byte volatile writes.
            // SAFETY: `DmaBuffer<BUF_LEN>` and `WifiRxRing` are `#[repr(C, align(4))]`
            // (and `validate_dma_ptr` verified 4-byte alignment), `RX_CTRL_LEN == 28`
            // is a 4-byte multiple (`7` `u32` words), and `RX_CTRL_LEN <= BUF_LEN`.
            unsafe {
                let wptr = buf_slot.cast::<u32>();
                for w in 0..RX_CTRL_WORDS {
                    ptr::write_volatile(wptr.add(w), 0u32);
                }
            }

            let dptr = self.desc_ptr(i);
            // JUSTIFICATION: Write DMA pointer fields before publishing OWNER.
            // SAFETY: `dptr` points to valid, 4-byte aligned descriptor `i`.
            unsafe {
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).buf_ptr), buf_addr);
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).next_desc), next_desc_addr);
            }
        }

        // Order all buffer scrubs and descriptor pointer writes before
        // publishing OWNER_HW across the ring.
        dma_release_barrier();

        for j in 0..N {
            let dptr = self.desc_ptr(j);
            // JUSTIFICATION: Publish OWNER_HW and capacity after pointers and
            // header scrub are ordered by the hoisted Release barrier.
            // SAFETY: `j < N`; `dptr` points to valid, 4-byte aligned descriptor `j`.
            unsafe {
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), armed_word0);
            }
        }

        self.cursor = RxCursor::Start;
        self.head = 0;
        self.tail = N - 1;
        self.armed = true;
        Ok(())
    }

    /// Disarms the RX DMA ring after hardware RX DMA has been halted/clock-gated.
    ///
    /// Clears `OWNER_HW`, `EOF_BIT`, and `next_desc` on all descriptors and marks
    /// the ring as unarmed so a subsequent [`Self::arm_ring`] call can re-arm it.
    ///
    /// # Safety
    ///
    /// Caller MUST guarantee that hardware RX DMA is halted or clock-gated
    /// before calling this method so no DMA engine concurrently reads or writes
    /// the descriptors.
    pub(crate) unsafe fn disarm(&mut self) {
        let clear_mask = !(WifiRxDmaDesc::OWNER_HW | WifiRxDmaDesc::EOF_BIT);
        for i in 0..N {
            let dptr = self.desc_ptr(i);
            let word0 = self.read_desc_word0(i) & clear_mask;
            // JUSTIFICATION: Hardware RX DMA is halted; volatile writes clear
            // descriptor ownership, EOF flag, and next-descriptor link before
            // re-arming or shutdown completes.
            // SAFETY: `i < N`; `dptr` points to valid, 4-byte aligned descriptor `i`,
            // and caller guarantees hardware RX DMA is halted.
            unsafe {
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), word0);
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).next_desc), 0);
            }
        }
        dma_release_barrier();
        self.cursor = RxCursor::Start;
        self.head = 0;
        self.tail = 0;
        self.armed = false;
    }

    /// Returns `true` if the ring has been armed.
    #[inline]
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    /// Returns the current consumer head index.
    #[inline]
    #[must_use]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub const fn head_index(&self) -> usize {
        self.head
    }

    /// Returns the physical 32-bit address of the first descriptor
    /// (for `RX_BASE_DSCR_REG`).
    #[inline]
    #[must_use]
    pub fn base_desc_addr(&self) -> u32 {
        self.descs.get() as usize as u32
    }

    /// Returns a volatile by-value snapshot of the descriptor at the current
    /// consumer head, or `None` if `N == 0` or `head >= N`.
    #[inline]
    #[must_use]
    pub fn current_desc(&self) -> Option<WifiRxDmaDesc> {
        self.desc(self.head)
    }

    /// Returns a mutable reference to the descriptor at the current consumer
    /// head if within bounds and the ring is not armed.
    #[inline]
    pub fn current_desc_mut(&mut self) -> Option<&mut WifiRxDmaDesc> {
        self.desc_mut(self.head)
    }

    /// Returns a volatile by-value snapshot of a specific descriptor if index
    /// is within bounds, avoiding creating a shared Rust reference over
    /// hardware-mutated DMA descriptor memory (`M-014`).
    #[inline]
    #[must_use]
    pub fn desc(&self, idx: usize) -> Option<WifiRxDmaDesc> {
        if idx < N {
            let dptr = self.desc_ptr(idx);
            // JUSTIFICATION: Hardware DMA mutates RX descriptors concurrently;
            // field-wise volatile reads capture a snapshot without creating a
            // Rust `&WifiRxDmaDesc` reference over live DMA memory.
            // SAFETY: `idx < N`; `dptr` is valid and 4-byte aligned.
            let snap = unsafe {
                WifiRxDmaDesc {
                    word0: ptr::read_volatile(ptr::addr_of!((*dptr).word0)),
                    buf_ptr: ptr::read_volatile(ptr::addr_of!((*dptr).buf_ptr)),
                    next_desc: ptr::read_volatile(ptr::addr_of!((*dptr).next_desc)),
                }
            };
            Some(snap)
        } else {
            None
        }
    }

    /// Returns a mutable reference to a specific descriptor if index is
    /// within bounds and the ring is not armed.
    ///
    /// Denies mutable descriptor access while `self.armed` is `true` so safe
    /// callers cannot corrupt `buf_ptr` or `next_desc` on an active DMA ring,
    /// and issues [`dma_acquire_barrier`] before returning the reference.
    #[inline]
    pub fn desc_mut(&mut self, idx: usize) -> Option<&mut WifiRxDmaDesc> {
        if idx >= N || self.armed {
            return None;
        }
        if self.desc_is_hw_armed(idx) {
            return None;
        }
        dma_acquire_barrier();
        // JUSTIFICATION: Mutable access is gated on `!self.armed` and
        // `!desc_is_hw_armed(idx)` with an Acquire barrier, preventing aliasing
        // or pointer corruption while hardware DMA is armed.
        // SAFETY: `idx < N`, `&mut self` guarantees exclusive CPU access, and
        // the ring is disarmed.
        Some(unsafe { &mut *self.desc_ptr(idx) })
    }

    /// Returns an immutable reference to the raw buffer at `idx` if within
    /// bounds and not armed and waiting for hardware
    /// (`OWNER_HW == 0 || EOF_BIT == 1`).
    #[inline]
    #[must_use]
    pub fn raw_buffer(&self, idx: usize) -> Option<&[u8]> {
        if idx >= N {
            return None;
        }
        if self.armed && self.desc_is_hw_armed(idx) {
            return None;
        }
        dma_acquire_barrier();
        // JUSTIFICATION: Immutable buffer read is gated on hardware completion
        // (`EOF_BIT == 1` / `has_data`) or `OWNER_HW == 0` plus Acquire barrier.
        // SAFETY: `idx < N` and DMA will not overwrite slot `idx` until re-armed.
        Some(unsafe { &(*self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(idx)).0 })
    }

    /// Returns a mutable reference to the raw buffer at `idx` if within bounds
    /// and not armed and waiting for hardware (`OWNER_HW == 0 || EOF_BIT == 1`).
    #[inline]
    pub fn raw_buffer_mut(&mut self, idx: usize) -> Option<&mut [u8]> {
        if idx >= N {
            return None;
        }
        if self.armed && self.desc_is_hw_armed(idx) {
            return None;
        }
        dma_acquire_barrier();
        // JUSTIFICATION: Mutable buffer access is gated on `!desc_is_hw_armed(idx)`
        // so hardware DMA cannot concurrently alias this buffer.
        // SAFETY: `idx < N`, `&mut self` ensures exclusive CPU access, and
        // either `OWNER_HW == 0` or `EOF_BIT == 1` (`has_data`) guarantees DMA
        // is not actively writing slot `idx`.
        Some(unsafe { &mut (*self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(idx)).0 })
    }

    /// Inspects the frame at the current head without consuming or recycling it.
    ///
    /// Returns [`RxPop::Empty`] if the ring is not armed, `N == 0`, or the
    /// current descriptor is still armed and waiting for hardware DMA
    /// (`EOF_BIT == 0 && OWNER_HW == 1`). Returns [`RxPop::Malformed`] when
    /// `EOF_BIT == 0` with `OWNER_HW == 0` (malformed mock descriptor), or when
    /// `EOF_BIT == 1` (`has_data`) fails `desc_len` or `rx_ctrl` validation so
    /// the caller can call [`Self::recycle_current`] without wedging the ring.
    ///
    /// Note: Real ESP32 Wi-Fi RX silicon leaves `OWNER_HW = 1` and `SOF_BIT = 0`
    /// upon frame completion, signaling completion via `EOF_BIT = 1` (`has_data`).
    ///
    /// A received A-MPDU gives one [`RxPop::Frame`] for each MPDU. Every
    /// [`Self::recycle_current`] call then moves to the next MPDU, and the
    /// buffer returns to the hardware after its last MPDU.
    #[must_use]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn peek_received(&self) -> RxPop<'_> {
        if !self.armed || N == 0 || self.head >= N || BUF_LEN < RX_CTRL_LEN {
            return RxPop::Empty;
        }
        match self.cursor {
            RxCursor::Start => {}
            RxCursor::Mpdu { off } => return self.peek_mpdu(&self.agg_ctrl, off),
            RxCursor::Joined { word, len, .. } => {
                let ctrl = Self::mpdu_ctrl(&self.agg_ctrl, word);
                return RxPop::Frame(ctrl, self.head_bytes(0, len));
            }
            RxCursor::Discard => return RxPop::Malformed,
        }

        let word0 = self.read_desc_word0(self.head);
        if (word0 & WifiRxDmaDesc::EOF_BIT) == 0 {
            if (word0 & WifiRxDmaDesc::OWNER_HW) == 0 {
                return RxPop::Malformed;
            }
            if !self.is_chain_head() {
                return RxPop::Empty;
            }
            let words = self.head_ctrl_words();
            if !Self::mpdu_ctrl(&words, 0).aggregation {
                return RxPop::Malformed;
            }
            return self.peek_mpdu(&words, RX_FIRST_MPDU_WORD);
        }

        // Order hardware completion check (`EOF_BIT == 1` / `has_data`)
        // before reading DMA-written RX header and payload bytes.
        dma_acquire_barrier();

        let desc_len = ((word0 >> 12) & 0xFFF) as usize;
        if !(RX_CTRL_LEN..=BUF_LEN).contains(&desc_len) {
            return RxPop::Malformed;
        }

        // JUSTIFICATION: Hardware signaled RX frame completion via
        // `EOF_BIT == 1` (`has_data`) and an Acquire barrier executed before
        // borrowing the payload buffer.
        // SAFETY: `self.head < N` and DMA will not overwrite this completed
        // slot until `recycle_current` clears `EOF_BIT` back to armed state.
        let raw_buf: &[u8] = unsafe {
            &(*self
                .buffers
                .get()
                .cast::<DmaBuffer<BUF_LEN>>()
                .add(self.head))
            .0
        };

        let Ok(ctrl) = WifiRxCtrl::parse_slice(&raw_buf[..RX_CTRL_LEN]) else {
            return RxPop::Malformed;
        };

        // Bound `sig_len` strictly to the DMA-written payload bytes
        // (`desc_len - RX_CTRL_LEN`) to prevent stale tail memory disclosure.
        let dma_payload_len = desc_len - RX_CTRL_LEN;
        let sig_len = usize::from(ctrl.sig_len);
        let payload_len = if sig_len > 0 && sig_len <= dma_payload_len {
            sig_len
        } else {
            dma_payload_len
        };

        let payload_end = RX_CTRL_LEN + payload_len;
        let payload = &raw_buf[RX_CTRL_LEN..payload_end];
        RxPop::Frame(ctrl, payload)
    }

    /// Reads the frame at the current head without recycling it.
    ///
    /// On [`RxPop::Frame`] or [`RxPop::Malformed`], the caller MUST call
    /// [`Self::recycle_current`] to return the descriptor to hardware ownership
    /// and advance the ring.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn pop_received(&mut self) -> RxPop<'_> {
        self.peek_received()
    }

    /// Zeroes consumed header/payload bytes, re-arms the current head
    /// descriptor back to hardware DMA (`OWNER_HW = 1`, `EOF_BIT = 0`) with a
    /// Release barrier, and advances the head pointer to the next slot in the
    /// ring.
    pub fn recycle_current(&mut self) -> Result<usize, DmaRingError> {
        let curr = self.head;
        self.recycle_current_scrub(true)?;
        Ok(curr)
    }

    /// Consumes the current frame.
    ///
    /// Inside a received A-MPDU this moves to the next MPDU. After the last MPDU
    /// of a buffer it returns the buffer to the hardware.
    ///
    /// When `scrub` is `true`, zeroes the consumed bytes of a returned buffer.
    ///
    /// # Errors
    ///
    /// Returns [`DmaRingError::RingEmpty`] when no frame is ready and
    /// [`DmaRingError::RingBusy`] when the MMIO lock is taken. The current frame
    /// then stays current.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn recycle_current_scrub(&mut self, scrub: bool) -> Result<(), DmaRingError> {
        ensure_dma(self.armed, DmaRingError::NotArmed)?;
        ensure_dma(N > 0 && self.head < N, DmaRingError::InvalidRingSize)?;
        ensure_dma(BUF_LEN >= RX_CTRL_LEN, DmaRingError::BufferTooShort)?;

        match self.cursor {
            RxCursor::Start => {
                let waiting = self.is_armed_empty(self.head);
                ensure_dma(!waiting || self.is_chain_head(), DmaRingError::RingEmpty)?;
                let words = self.head_ctrl_words();
                let span = if Self::mpdu_ctrl(&words, 0).aggregation {
                    self.mpdu_span(&words, RX_FIRST_MPDU_WORD)
                } else {
                    None
                };
                let Some(span) = span else {
                    return self.release_and_discard_chain(scrub);
                };
                self.agg_ctrl = words;
                self.advance_past(span, scrub)
            }
            RxCursor::Mpdu { off } => match self.mpdu_span(&self.agg_ctrl, off) {
                Some(span) => self.advance_past(span, scrub),
                None => self.settle_at(off, scrub),
            },
            RxCursor::Joined { next_off, .. } => {
                self.release_head(scrub)?;
                self.cursor = RxCursor::Mpdu { off: next_off };
                self.settle_at(next_off, scrub)
            }
            RxCursor::Discard => self.release_and_discard_chain(scrub),
        }
    }

    /// Returns `true` when the head buffer is the first part of a complete
    /// reception that spans more than one buffer.
    ///
    /// An empty slot that the hardware skipped has a zero length word, because
    /// [`Self::release_head`] always clears it.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn is_chain_head(&self) -> bool {
        // `release_head` clears `RX_FIRST_MPDU_WORD` to 0 on every recycled slot;
        // check it first so an empty ring pays 1 volatile read instead of N.
        // Ordering note: ESP32 internal DRAM is uncached and Xtensa LX6 executes
        // volatile `l32i` in order, while hardware DMA populates `buffers[head]`
        // before setting downstream `EOF_BIT`; we still re-validate after the
        // `dma_acquire_barrier()` below.
        let pre_word = self.read_buf_word(self.head, RX_FIRST_MPDU_WORD);
        if ((pre_word & 0xFFF) as usize) < RX_MIN_SIG_LEN {
            return false;
        }
        if !self.has_downstream_eof_behind_empty_head() {
            return false;
        }
        dma_acquire_barrier();
        let word = self.read_buf_word(self.head, RX_FIRST_MPDU_WORD);
        (word & 0xFFF) as usize >= RX_MIN_SIG_LEN
    }

    /// Reads the aligned little-endian word at byte `off` of buffer `idx`, or 0
    /// when it is out of range.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn read_buf_word(&self, idx: usize, off: usize) -> u32 {
        if idx >= N || (off & 0x3) != 0 || off + 4 > BUF_LEN {
            return 0;
        }
        // JUSTIFICATION: DMA writes the buffers, so the read is volatile and does
        // not form a reference over the buffer.
        // SAFETY: `idx < N`, `off + 4 <= BUF_LEN`, and `DmaBuffer` is
        // `#[repr(C, align(4))]`, so the word is in bounds and aligned.
        let raw = unsafe {
            let base = self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(idx);
            ptr::read_volatile(base.cast::<u32>().add(off / 4))
        };
        u32::from_le(raw)
    }

    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn head_ctrl_words(&self) -> [u32; 6] {
        let mut words = [0u32; 6];
        let mut w = 0usize;
        while w < 6 {
            words[w] = self.read_buf_word(self.head, w * 4);
            w += 1;
        }
        words
    }

    /// Joins the shared `rx_ctrl` words with the length word of one MPDU.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    const fn mpdu_ctrl(words: &[u32; 6], word: u32) -> WifiRxCtrl {
        WifiRxCtrl::from_words(words[0], words[1], words[2], words[3], words[5], word)
    }

    /// Returns `(bytes that the DMA wrote, EOF_BIT)` of descriptor `idx`.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn desc_fill(&self, idx: usize) -> (usize, bool) {
        let word0 = self.read_desc_word0(idx);
        let len = ((word0 >> 12) & 0xFFF) as usize;
        (len.min(BUF_LEN), (word0 & WifiRxDmaDesc::EOF_BIT) != 0)
    }

    /// Borrows `len` bytes at `start` of the completed head buffer.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn head_bytes(&self, start: usize, len: usize) -> &[u8] {
        if self.head >= N || start > BUF_LEN || len > BUF_LEN - start {
            return &[];
        }
        // JUSTIFICATION: The buffer is in `UnsafeCell` DMA storage.
        // SAFETY: The range is in bounds. The reception is complete, so the DMA
        // does not write this buffer until `release_head` re-arms it, and that
        // needs `&mut self`.
        unsafe {
            let base = self.buffers.get().cast::<DmaBuffer<BUF_LEN>>();
            core::slice::from_raw_parts(base.add(self.head).cast::<u8>().add(start), len)
        }
    }

    /// Reads the length word at `off` of the head buffer.
    ///
    /// Returns `None` at the end of the buffer and for an impossible length. The
    /// MPDU can end in the next buffer.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn mpdu_span(&self, words: &[u32; 6], off: usize) -> Option<RxMpduSpan> {
        let (filled, eof) = self.desc_fill(self.head);
        let start = off + RX_MPDU_WORD_LEN;
        if start > filled || (eof && off + RX_MIN_SIG_LEN >= filled) {
            return None;
        }
        let word = self.read_buf_word(self.head, off);
        let sig_len = (word & 0xFFF) as usize;
        if !(RX_MIN_SIG_LEN..=BUF_LEN).contains(&sig_len) {
            return None;
        }
        let frame_control = if start < filled {
            self.read_buf_word(self.head, start)
        } else {
            self.read_buf_word((self.head + 1) % N, 0)
        };
        let decrypted = (frame_control & 0x4000) != 0 && (words[0] & RX_ADDR_MATCH_MASK) != 0;
        let removed = if decrypted { 12 } else { 4 };
        Some(RxMpduSpan {
            word,
            start,
            len: sig_len - removed,
        })
    }

    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn peek_mpdu(&self, words: &[u32; 6], off: usize) -> RxPop<'_> {
        dma_acquire_barrier();
        let (filled, _) = self.desc_fill(self.head);
        let Some(span) = self.mpdu_span(words, off) else {
            return RxPop::Malformed;
        };
        if span.start + span.len > filled {
            return RxPop::Malformed;
        }
        let ctrl = Self::mpdu_ctrl(words, span.word);
        RxPop::Frame(ctrl, self.head_bytes(span.start, span.len))
    }

    /// Returns the head buffer to the hardware and drops the rest of a
    /// reception that has more buffers.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn release_and_discard_chain(&mut self, scrub: bool) -> Result<(), DmaRingError> {
        let more = self.cursor == RxCursor::Discard || self.is_armed_empty(self.head);
        let (_, eof) = self.desc_fill(self.head);
        self.release_head(scrub)?;
        self.cursor = if more && !eof {
            RxCursor::Discard
        } else {
            RxCursor::Start
        };
        Ok(())
    }

    /// Moves from the MPDU at `span` to the next one.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn advance_past(&mut self, span: RxMpduSpan, scrub: bool) -> Result<(), DmaRingError> {
        let (filled, eof) = self.desc_fill(self.head);
        let next_off = (span.start + span.len).next_multiple_of(4);
        if next_off <= filled {
            return self.settle_at(next_off, scrub);
        }
        if eof {
            return self.release_and_discard_chain(scrub);
        }
        self.release_head(scrub)?;
        self.cursor = RxCursor::Mpdu {
            off: next_off - filled,
        };
        self.settle_at(next_off - filled, scrub)
    }

    /// Sets the cursor to the MPDU at `off` of the head buffer. Returns buffers
    /// that hold no more MPDUs, and joins an MPDU that spans two buffers.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn settle_at(&mut self, mut off: usize, scrub: bool) -> Result<(), DmaRingError> {
        for _ in 0..=N {
            let (filled, eof) = self.desc_fill(self.head);
            if eof && off + RX_MIN_SIG_LEN >= filled {
                self.release_head(scrub)?;
                self.cursor = RxCursor::Start;
                return Ok(());
            }
            if off >= filled {
                self.release_head(scrub)?;
                off = 0;
                self.cursor = RxCursor::Mpdu { off };
                continue;
            }
            self.cursor = match self.mpdu_span(&self.agg_ctrl, off) {
                Some(span) if span.start + span.len <= filled => RxCursor::Mpdu { off },
                Some(span) if !eof => self.join_split_mpdu(span, filled),
                _ => RxCursor::Discard,
            };
            return Ok(());
        }
        self.cursor = RxCursor::Discard;
        Ok(())
    }

    /// Joins an MPDU that ends in the next buffer at byte 0 of the head buffer.
    ///
    /// The bytes before the MPDU are already consumed, so no other memory is
    /// necessary.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn join_split_mpdu(&mut self, span: RxMpduSpan, filled: usize) -> RxCursor {
        let next = (self.head + 1) % N;
        let first = filled.saturating_sub(span.start);
        let rest = span.len.saturating_sub(first);
        let (next_filled, _) = self.desc_fill(next);
        if N < 2 || rest > next_filled || first + rest > BUF_LEN || (first & 0x3) != 0 {
            return RxCursor::Discard;
        }
        // JUSTIFICATION: The two parts are in `UnsafeCell` DMA storage, and the
        // first part moves down inside one buffer.
        // SAFETY: Both buffers belong to a completed reception, so the DMA does
        // not write them, and `&mut self` excludes other readers. `next != head`
        // because `N >= 2`. `span.start + first == filled <= BUF_LEN`,
        // `first + rest <= BUF_LEN`, and `rest <= next_filled <= BUF_LEN` keep
        // all accesses in bounds. A volatile word copy to a lower address reads
        // each word before the copy overwrites it.
        unsafe {
            let base = self.buffers.get().cast::<DmaBuffer<BUF_LEN>>();
            let dst = base.add(self.head).cast::<u32>();
            let src = dst.add(span.start / 4);
            for w in 0..first / 4 {
                ptr::write_volatile(dst.add(w), ptr::read_volatile(src.add(w)));
            }
            let src = base.add(next).cast::<u32>();
            let dst = dst.add(first / 4);
            for w in 0..rest / 4 {
                ptr::write_volatile(dst.add(w), ptr::read_volatile(src.add(w)));
            }
            for b in (rest & !0x3)..rest {
                let byte = ptr::read_volatile(src.cast::<u8>().add(b));
                ptr::write_volatile(dst.cast::<u8>().add(b), byte);
            }
        }
        RxCursor::Joined {
            word: span.word,
            len: span.len,
            next_off: rest.next_multiple_of(4),
        }
    }

    /// Re-arms the current head descriptor back to hardware DMA (`OWNER_HW = 1`,
    /// `EOF_BIT = 0`) as the new null-terminated tail and advances the head pointer.
    ///
    /// Always clears the MPDU length word, so [`Self::is_chain_head`] can find an
    /// empty slot that the hardware skipped.
    ///
    /// When `scrub` is `true`, zeroes the consumed header/payload region via
    /// volatile 32-bit stores before re-arming. Callers dropping an unmatched
    /// frame may pass `false` to skip zero-scrubbing.
    // DEVIATION R4-2: Bounded buffer scrubbing, null-tail re-arming, and spinlock-ordered tail linking exceed 60 lines. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R8-8: Xtensa `.iram1.text` placement attribute is required because `wifi_mac_hard_isr` recycles descriptors while flash cache may be disabled. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Volatile DMA buffer scrubbing and descriptor link updates require `unsafe`. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-2: `UnsafeCell` DMA buffer and descriptor slots are accessed via raw pointers without creating aliasing Rust references. Approved by Jose Molina on 2026-12-14.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn release_head(&mut self, scrub: bool) -> Result<(), DmaRingError> {
        ensure_dma(self.armed, DmaRingError::NotArmed)?;
        ensure_dma(
            N > 0 && self.head < N && self.tail < N,
            DmaRingError::InvalidRingSize,
        )?;
        ensure_dma(BUF_LEN >= RX_CTRL_LEN, DmaRingError::BufferTooShort)?;
        ensure_dma(BUF_LEN <= MAX_DMA_BUF_LEN, DmaRingError::BufferTooLarge)?;
        ensure_dma((BUF_LEN & 0x3) == 0, DmaRingError::InvalidAlignment)?;

        let curr = self.head;
        let word0 = self.read_desc_word0(curr);
        let cap = BUF_LEN as u32;
        let armed_word0 = WifiRxDmaDesc::OWNER_HW | (cap << 12) | cap;
        let dptr = self.desc_ptr(curr);
        let curr_addr = dptr as usize as u32;

        // Run scrubbing, descriptor re-arm, and tail linking inside the
        // non-blocking ISR lock so contention returns `Err(RingBusy)` with
        // `buffers[curr]`, `desc[curr]`, `self.head`, and `self.tail` intact.
        let locked_res = crate::phy_bridge::try_with_mmio_rmw_lock_isr(|| {
            if scrub {
                const MAX_SCRUB_WORDS: usize = MAX_DMA_BUF_LEN / 4;
                // Scrub the consumed region (at least RX_CTRL_LEN) to prevent stale
                // frame disclosure if a future descriptor reports a short length.
                let prev_len = ((word0 >> 12) & 0xFFF) as usize;
                let scrub_len = prev_len.max(RX_CTRL_LEN).min(BUF_LEN);
                let scrub_words = scrub_len.div_ceil(4);
                let mut scrubbed = 0usize;
                // JUSTIFICATION: Volatile 32-bit word scrubbing prevents dead-store
                // elimination of buffer sanitization before re-arming the slot for DMA
                // while avoiding byte-by-byte volatile stores.
                // SAFETY: `curr < N`, `DmaBuffer<BUF_LEN>` and `WifiRxRing` are
                // `#[repr(C, align(4))]`, and `(BUF_LEN & 0x3) == 0` is verified above,
                // so `scrub_len <= BUF_LEN` implies `scrub_words * 4 <= BUF_LEN`. Slot
                // `curr` is either hardware-completed (`EOF_BIT == 1` / `has_data`) or
                // SW-owned (`OWNER_HW == 0`), so DMA will not write until `EOF_BIT` is
                // cleared.
                unsafe {
                    let wptr = self
                        .buffers
                        .get()
                        .cast::<DmaBuffer<BUF_LEN>>()
                        .add(curr)
                        .cast::<u32>();
                    for w in 0..MAX_SCRUB_WORDS {
                        if w >= scrub_words {
                            break;
                        }
                        ptr::write_volatile(wptr.add(w), 0u32);
                        scrubbed += 1;
                    }
                }
                ensure_dma(scrubbed == scrub_words, DmaRingError::BufferTooLarge)?;
            }
            // JUSTIFICATION: A stale length word would make an empty slot look
            // like the first part of a longer reception.
            // SAFETY: `curr < N`, `RX_CTRL_LEN <= BUF_LEN` is verified above, and
            // the word is aligned. The DMA does not own the buffer yet.
            unsafe {
                let base = self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(curr);
                ptr::write_volatile(base.cast::<u32>().add(RX_FIRST_MPDU_WORD / 4), 0);
            }

            dma_release_barrier();
            // JUSTIFICATION: Null-terminate `next_desc` before publishing `OWNER_HW`
            // with `EOF_BIT = 0` so hardware DMA stops cleanly at the new tail slot.
            // SAFETY: `curr < N` and `dptr` is a valid, 4-byte aligned descriptor.
            unsafe {
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).next_desc), 0);
                dma_release_barrier();
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), armed_word0);
            }
            // Drain the descriptor writes out of the Xtensa write buffer (`memw`)
            // before appending `curr_addr` onto the previous tail descriptor.
            dma_release_barrier();

            if self.tail != curr {
                let tail_ptr = self.desc_ptr(self.tail);
                // JUSTIFICATION: Link the newly re-armed null-terminated slot
                // `curr` onto the previous tail descriptor.
                // SAFETY: `self.tail < N` and `tail_ptr` is a valid, 4-byte aligned descriptor.
                unsafe {
                    ptr::write_volatile(ptr::addr_of_mut!((*tail_ptr).next_desc), curr_addr);
                }
                dma_release_barrier();
                self.tail = curr;
            }
            self.head = (curr + 1) % N;
            Ok(())
        });
        locked_res.unwrap_or(Err(DmaRingError::RingBusy))
    }

    /// Returns the physical address of the next armed RX descriptor after
    /// `last_dscr_addr` when hardware RX DMA halted at a former null-terminated
    /// tail (`RX_NEXT_DSCR_REG == 0x3FF0_0000`) that now links to appended slots.
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 under S-5, and Option return type precludes ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R8-8: Xtensa `.iram1.text` placement attribute is required because `wifi_mac_hard_isr` invokes this helper while flash cache may be disabled. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-1: Volatile read of hardware-shared DMA descriptor `next_desc` requires `unsafe`. Approved by Jose Molina on 2026-12-14.
    #[must_use]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub(crate) fn restart_addr_after_last_dscr(&self, last_dscr_addr: u32) -> Option<u32> {
        if !self.armed || N == 0 || self.tail >= N {
            return None;
        }
        let tail_addr = self.desc_ptr(self.tail) as usize as u32;
        if last_dscr_addr == tail_addr {
            // DMA stopped at the tail of a full ring and software recycled every
            // slot since then, so the next frame belongs to the head slot.
            let drained = self.is_armed_empty(self.tail)
                && self.is_armed_empty(self.head)
                && !self.has_downstream_eof_behind_empty_head();
            return drained.then(|| self.head_desc_addr());
        }
        let stride = core::mem::size_of::<WifiRxDmaDesc>() as u32;
        let offset = last_dscr_addr.checked_sub(self.base_desc_addr())?;
        if offset % stride != 0 {
            return None;
        }
        let idx = (offset / stride) as usize;
        if idx >= N {
            return None;
        }
        let dptr = self.desc_ptr(idx);
        // JUSTIFICATION: `next_desc` resides in `UnsafeCell` DMA descriptor storage.
        // SAFETY: `idx < N` is verified above and `dptr` is 4-byte aligned.
        let next_addr = unsafe { ptr::read_volatile(ptr::addr_of!((*dptr).next_desc)) };
        (next_addr != 0).then_some(next_addr)
    }

    /// Returns `true` when slot `idx` belongs to hardware and holds no frame.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn is_armed_empty(&self, idx: usize) -> bool {
        if idx >= N {
            return false;
        }
        let word0 = self.read_desc_word0(idx);
        (word0 & WifiRxDmaDesc::EOF_BIT) == 0 && (word0 & WifiRxDmaDesc::OWNER_HW) != 0
    }

    /// Returns the physical 32-bit address of the current consumer `head`
    /// descriptor, or `0` if the ring is disarmed or `head` is out of bounds.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[must_use]
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 under S-5, and u32 accessor cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    pub(crate) fn head_desc_addr(&self) -> u32 {
        if !self.armed || N == 0 || self.head >= N {
            return 0;
        }
        self.desc_ptr(self.head) as usize as u32
    }

    /// Returns `true` when `desc[self.head]` is still hardware-armed without
    /// `EOF_BIT` (`word0` has `OWNER_HW == 1 && EOF_BIT == 0`), while at least
    /// one downstream descriptor in the ring already has `EOF_BIT == 1`.
    #[must_use]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 under S-5, and bool predicate cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    pub(crate) fn has_downstream_eof_behind_empty_head(&self) -> bool {
        if !self.armed || N <= 1 || self.head >= N {
            return false;
        }
        let head_w0 = self.read_desc_word0(self.head);
        if (head_w0 & WifiRxDmaDesc::EOF_BIT) != 0 || (head_w0 & WifiRxDmaDesc::OWNER_HW) == 0 {
            return false;
        }
        for offset in 1..N {
            let idx = (self.head + offset) % N;
            if (self.read_desc_word0(idx) & WifiRxDmaDesc::EOF_BIT) != 0 {
                return true;
            }
        }
        false
    }

    /// Self-heals a skipped non-EOF consumer `head` descriptor (matching
    /// `libpp.a::wdevProcessRxSucDataAll`) by re-arming `self.head` onto the
    /// null-terminated tail when hardware RX DMA (`hw_rx_next_addr`) is no
    /// longer parked at `self.head` and a downstream slot holds `EOF_BIT == 1`.
    // DEVIATION R5-1: File-wide assertion ratio in dma_ring.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    pub(crate) fn recycle_skipped_non_eof_head<F>(
        &mut self,
        read_rx_next_dscr: F,
    ) -> Result<bool, DmaRingError>
    where
        F: FnMut() -> u32,
    {
        self.recycle_skipped_head_with(read_rx_next_dscr, |heal| {
            Some(crate::phy_bridge::with_mmio_rmw_lock(heal))
        })
    }

    /// Same as [`Self::recycle_skipped_non_eof_head`] for the hard ISR, which
    /// must not wait for the lock.
    ///
    /// Returns `Err(RingBusy)` with an unchanged ring when the lock is taken.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub(crate) fn recycle_skipped_non_eof_head_isr<F>(
        &mut self,
        read_rx_next_dscr: F,
    ) -> Result<bool, DmaRingError>
    where
        F: FnMut() -> u32,
    {
        self.recycle_skipped_head_with(read_rx_next_dscr, |heal| {
            crate::phy_bridge::try_with_mmio_rmw_lock_isr(heal)
        })
    }

    #[inline(always)]
    fn recycle_skipped_head_with<F, L>(
        &mut self,
        mut read_rx_next_dscr: F,
        with_lock: L,
    ) -> Result<bool, DmaRingError>
    where
        F: FnMut() -> u32,
        L: FnOnce(&mut dyn FnMut() -> bool) -> Option<bool>,
    {
        ensure_dma(
            self.armed && N > 1 && self.head < N && self.tail < N,
            DmaRingError::NotArmed,
        )?;
        ensure_dma(
            (RX_CTRL_LEN..=MAX_DMA_BUF_LEN).contains(&BUF_LEN) && (BUF_LEN & 0x3) == 0,
            DmaRingError::InvalidAlignment,
        )?;
        if !self.has_downstream_eof_behind_empty_head() {
            return Ok(false);
        }

        let curr = self.head;
        let cap = BUF_LEN as u32;
        let armed_word0 = WifiRxDmaDesc::OWNER_HW | (cap << 12) | cap;
        // DEVIATION R9-2: UnsafeCell DMA descriptor slot lookup returns a 4-byte-aligned raw pointer. Approved by Jose Molina on 2026-12-14.
        let dptr = self.desc_ptr(curr);
        let curr_addr = dptr as usize as u32;
        if read_rx_next_dscr() == self.head_desc_addr() {
            return Ok(false);
        }

        let recycled = with_lock(&mut || {
            let live_rx_next = read_rx_next_dscr();
            let live_word0 = self.read_desc_word0(curr);
            if live_rx_next == curr_addr || (live_word0 & WifiRxDmaDesc::EOF_BIT) != 0 {
                return false;
            }

            // Scrub `RX_CTRL_LEN` bytes of `buffers[curr]` so stale `rx_ctrl`
            // metadata cannot leak into a recycled descriptor.
            const CTRL_WORDS: usize = RX_CTRL_LEN / 4;
            // JUSTIFICATION: Volatile 32-bit word scrubbing prevents dead-store
            // elimination of `rx_ctrl` sanitization before re-arming `curr`.
            // SAFETY: `curr < N`, `DmaBuffer<BUF_LEN>` is `#[repr(C, align(4))]`,
            // `RX_CTRL_LEN <= BUF_LEN` is verified above, and `live_rx_next != curr_addr`
            // with `EOF_BIT == 0` was just re-verified under `with_mmio_rmw_lock`.
            // DEVIATION R9-1: Volatile DMA buffer writes require unsafe. Approved by Jose Molina on 2026-12-14.
            unsafe {
                let wptr = self
                    .buffers
                    .get()
                    .cast::<DmaBuffer<BUF_LEN>>()
                    .add(curr)
                    .cast::<u32>();
                for w in 0..CTRL_WORDS {
                    ptr::write_volatile(wptr.add(w), 0u32);
                }
            }
            dma_release_barrier();

            // JUSTIFICATION: Null-terminate `curr` and preserve clean `OWNER_HW`
            // capacity word before linking `curr` onto the former null tail.
            // SAFETY: `curr < N`, `live_rx_next != curr_addr`, and `dptr` is 4-byte aligned.
            // DEVIATION R9-1: Volatile DMA descriptor writes require unsafe. Approved by Jose Molina on 2026-12-14.
            unsafe {
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).next_desc), 0);
                dma_release_barrier();
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), armed_word0);
            }
            dma_release_barrier();

            if self.tail != curr {
                // DEVIATION R9-2: UnsafeCell tail DMA descriptor lookup returns a 4-byte-aligned raw pointer. Approved by Jose Molina on 2026-12-14.
                let tail_ptr = self.desc_ptr(self.tail);
                // JUSTIFICATION: Appends skipped slot `curr` onto the former tail.
                // SAFETY: `self.tail < N` and `tail_ptr` is 4-byte aligned.
                // DEVIATION R9-1: Volatile DMA descriptor link update requires unsafe. Approved by Jose Molina on 2026-12-14.
                unsafe {
                    ptr::write_volatile(ptr::addr_of_mut!((*tail_ptr).next_desc), curr_addr);
                }
                dma_release_barrier();
                self.tail = curr;
            }
            self.head = (curr + 1) % N;
            true
        });
        recycled.ok_or(DmaRingError::RingBusy)
    }

    /// Simulates hardware DMA writing a completed RX frame into descriptor `idx`.
    #[cfg(test)]
    pub(crate) fn test_inject_hw_rx_frame(
        &mut self,
        idx: usize,
        sig_len: usize,
        mpdu_with_fcs: &[u8],
    ) {
        assert!(idx < N);
        assert!(RX_CTRL_LEN + mpdu_with_fcs.len() <= BUF_LEN);
        let desc_len = ((RX_CTRL_LEN + mpdu_with_fcs.len() + 3) & !3) as u32;
        // JUSTIFICATION: Host test helper simulates hardware DMA RX completion.
        // SAFETY: `idx < N` and `self` is exclusively borrowed.
        unsafe {
            let b = &mut (*self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(idx)).0;
            b[..RX_CTRL_LEN].fill(0);
            let w6 = (sig_len as u32) & 0xFFF;
            b[24..28].copy_from_slice(&w6.to_le_bytes());
            b[RX_CTRL_LEN..RX_CTRL_LEN + mpdu_with_fcs.len()].copy_from_slice(mpdu_with_fcs);

            let dptr = self.desc_ptr(idx);
            let cap = ptr::read_volatile(ptr::addr_of!((*dptr).word0)) & 0xFFF;
            let word0 = WifiRxDmaDesc::OWNER_HW | WifiRxDmaDesc::EOF_BIT | (desc_len << 12) | cap;
            ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), word0);
        }
    }

    /// Simulates hardware DMA writing one received A-MPDU from slot `first`.
    ///
    /// `libpp.a::wDev_IndicateAmpdu` shows the layout: one 24-byte `rx_ctrl`
    /// block, then for each MPDU a 4-byte length word and the MPDU bytes, padded
    /// to 4 bytes. The hardware removes the FCS, and the MIC of a protected
    /// MPDU. Only the last buffer of the chain gets `EOF_BIT`.
    ///
    /// Returns the number of slots that the A-MPDU uses.
    #[cfg(test)]
    pub(crate) fn test_inject_hw_aggregate(
        &mut self,
        first: usize,
        mpdus: &[(&[u8], u8)],
    ) -> usize {
        extern crate alloc;
        let mut stream = alloc::vec![0u8; RX_CTRL_LEN - 4];
        // `rxmatch0` in word 0 and `aggregation` in word 1.
        stream[..4].copy_from_slice(&(1u32 << 28).to_le_bytes());
        stream[4..8].copy_from_slice(&(1u32 << 27).to_le_bytes());
        for (mpdu, rx_state) in mpdus {
            let removed = if mpdu[1] & 0x40 != 0 { 12 } else { 4 };
            let word = (mpdu.len() + removed) as u32 | (u32::from(*rx_state) << 24);
            stream.extend_from_slice(&word.to_le_bytes());
            stream.extend_from_slice(mpdu);
            stream.resize(stream.len().next_multiple_of(4), 0);
        }
        let slots = stream.len().div_ceil(BUF_LEN);
        for (n, part) in stream.chunks(BUF_LEN).enumerate() {
            let idx = (first + n) % N;
            let eof = if n + 1 == slots {
                WifiRxDmaDesc::EOF_BIT
            } else {
                0
            };
            // JUSTIFICATION: Host test helper simulates hardware DMA RX completion.
            // SAFETY: `idx < N` and `self` is exclusively borrowed.
            unsafe {
                let b = &mut (*self.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(idx)).0;
                b[..part.len()].copy_from_slice(part);
                let dptr = self.desc_ptr(idx);
                let word0 =
                    WifiRxDmaDesc::OWNER_HW | eof | ((part.len() as u32) << 12) | BUF_LEN as u32;
                ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), word0);
            }
        }
        slots
    }
}

impl<const N: usize, const BUF_LEN: usize> Default for WifiRxRing<N, BUF_LEN> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Hardware TX DMA slot holding one descriptor and an aligned packet buffer.
///
/// DMA-shared storage is wrapped in `UnsafeCell` and marked `!Unpin`
/// (`PhantomPinned`) to prevent accidental relocation while a TX is in flight.
#[repr(C, align(4))]
pub struct WifiTxSlot<const BUF_LEN: usize> {
    desc: UnsafeCell<WifiTxDmaDesc>,
    buffer: UnsafeCell<DmaBuffer<BUF_LEN>>,
    in_flight: bool,
    _pin: PhantomPinned,
}

impl<const BUF_LEN: usize> WifiTxSlot<BUF_LEN> {
    /// Initializes a `WifiTxSlot` directly inside `slot`, avoiding a large
    /// stack allocation when instantiating inside static or heap storage.
    pub fn init_in_place(slot: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        let _ = |s: &Self| {
            let Self {
                desc: _,
                buffer: _,
                in_flight: _,
                _pin: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `WifiTxSlot` (~1.6 KiB) directly inside
        // a caller-provided `MaybeUninit` slot avoids large stack temporaries.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and every field is initialized before `assume_init_mut`.
        unsafe {
            ptr::addr_of_mut!((*ptr).desc)
                .cast::<WifiTxDmaDesc>()
                .write(WifiTxDmaDesc::new());
            ptr::addr_of_mut!((*ptr).buffer).write_bytes(0, 1);
            ptr::addr_of_mut!((*ptr).in_flight).write(false);
            ptr::addr_of_mut!((*ptr)._pin).write(PhantomPinned);
            slot.assume_init_mut()
        }
    }

    /// Creates an idle TX DMA slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            desc: UnsafeCell::new(WifiTxDmaDesc::new()),
            buffer: UnsafeCell::new(DmaBuffer::new()),
            in_flight: false,
            _pin: PhantomPinned,
        }
    }

    #[inline]
    fn desc_is_owner_hw(&self) -> bool {
        let dptr = self.desc.get();
        // JUSTIFICATION: TX descriptor `ctrl` is cleared asynchronously by
        // hardware; volatile read prevents compiler hoisting.
        // SAFETY: `dptr` points to the valid 4-byte aligned `WifiTxDmaDesc`.
        let ctrl = unsafe { ptr::read_volatile(ptr::addr_of!((*dptr).ctrl)) };
        (ctrl & 0x8000_0000) != 0
    }

    /// Prepares a pinned TX slot for transmission.
    ///
    /// # Safety
    ///
    /// Pinning guarantees address stability until `self` is dropped, but
    /// `WifiTxSlot` does not own the MAC MMIO peripheral and cannot halt TX DMA
    /// on drop. The caller MUST guarantee that `self` is not dropped while
    /// hardware TX DMA is in flight (e.g. by halting/draining TX DMA first or
    /// keeping `self` `'static`).
    // JUSTIFICATION: Hardware TX DMA requires stable physical descriptor and
    // buffer addresses until hardware TX DMA completes or is halted.
    pub unsafe fn tx_prepare_pinned(
        self: Pin<&mut Self>,
        mpdu: &[u8],
    ) -> Result<u32, DmaRingError> {
        // JUSTIFICATION: `tx_prepare` writes payload and arms descriptor
        // in-place; `self: Pin<&mut Self>` enforces address stability.
        // SAFETY: `tx_prepare` never relocates `self`.
        let this = unsafe { self.get_unchecked_mut() };
        // JUSTIFICATION: Caller guarantees pinned address stability and that
        // `self` will not be dropped while TX DMA is in flight.
        // SAFETY: Caller upheld `tx_prepare_pinned` safety contract.
        unsafe { this.tx_prepare(mpdu) }
    }

    /// Shared TX slot preparation helper; when `src` is `Some(ptr)`, copies
    /// `len` bytes from `ptr` into `self.buffer`, otherwise uses bytes `0..len`
    /// already staged in-place inside `self.buffer`.
    ///
    /// # Safety
    ///
    /// Caller guarantees `self` stays pinned while TX DMA is in flight and, if
    /// `src` is `Some(ptr)`, `ptr` is valid for `len` bytes non-overlapping with
    /// `self.buffer`.
    // JUSTIFICATION: Shared pinned TX DMA descriptor/buffer preparation for
    // both copied and in-place MPDU construction.
    unsafe fn tx_prepare_common(
        &mut self,
        src: Option<*const u8>,
        len: usize,
    ) -> Result<u32, DmaRingError> {
        if BUF_LEN == 0 {
            return Err(DmaRingError::BufferTooShort);
        }
        if BUF_LEN > MAX_DMA_BUF_LEN {
            return Err(DmaRingError::BufferTooLarge);
        }
        if (BUF_LEN & 0x3) != 0 {
            return Err(DmaRingError::InvalidAlignment);
        }

        if self.in_flight {
            if self.desc_is_owner_hw() {
                return Err(DmaRingError::TxBusy);
            }
            dma_acquire_barrier();
            self.in_flight = false;
        } else if self.desc_is_owner_hw() {
            return Err(DmaRingError::TxBusy);
        }

        if len == 0 {
            return Err(DmaRingError::BufferTooShort);
        }
        let Some(frame_len) = len.checked_add(4) else {
            return Err(DmaRingError::BufferTooLarge);
        };
        if frame_len > BUF_LEN {
            return Err(DmaRingError::BufferTooLarge);
        }
        let frame_len_u16 = u16::try_from(frame_len).map_err(|_| DmaRingError::BufferTooLarge)?;

        let buf_addr = validate_dma_ptr(self.buffer.get() as usize)?;
        let desc_addr = validate_dma_ptr(self.desc.get() as usize)?;

        // 1. Copy payload if supplied, and zero the 4 trailing FCS bytes so
        //    hardware can fill FCS while SW owns the slot.
        // JUSTIFICATION: Exclusive SW ownership is verified above (`OWNER==0`);
        // raw copy/zero avoids creating a mutable reference over DMA storage.
        // SAFETY: `frame_len = len + 4 <= BUF_LEN`, and any `src` is valid and
        // non-overlapping per caller contract.
        unsafe {
            let dst = self.buffer.get().cast::<u8>();
            if let Some(src_ptr) = src {
                ptr::copy_nonoverlapping(src_ptr, dst, len);
            }
            ptr::write_bytes(dst.add(len), 0, 4);
        }

        // 2. Write `buf_ptr` and `next_desc`, issue Release/`memw`, then
        // publish `ctrl` LAST. Both `size` and `length` match `frame_len`.
        // JUSTIFICATION: Descriptor is SW-owned; `prepare` enforces write
        // ordering and Release barrier before publishing `OWNER_HW`.
        // SAFETY: `self.desc` is uniquely owned and `OWNER_HW == 0`.
        let desc = unsafe { &mut *self.desc.get() };
        desc.prepare(buf_addr, frame_len_u16, frame_len_u16)?;
        self.in_flight = true;

        Ok(desc_addr)
    }

    /// Prepares an MPDU frame for transmission.
    ///
    /// Copies `mpdu` into the aligned buffer, writes descriptor pointers,
    /// executes a Release/`memw` barrier, publishes `OWNER_HW | EOF` last,
    /// marks the slot in-flight, and returns the physical descriptor address
    /// to trigger in the MAC TX queue register.
    ///
    /// Prefer [`Self::tx_prepare_pinned`] when holding a `Pin<&mut Self>`.
    ///
    /// # Safety
    ///
    /// This method writes the physical address of `self.buffer` into `self.desc`
    /// and returns the physical address of `self.desc` for hardware TX DMA.
    /// The caller MUST guarantee that `self` remains pinned at a fixed memory
    /// address while the transmission is in flight.
    // JUSTIFICATION: Hardware TX DMA requires stable physical descriptor and
    // buffer addresses; `unsafe` enforces the pinned-address contract.
    pub unsafe fn tx_prepare(&mut self, mpdu: &[u8]) -> Result<u32, DmaRingError> {
        // JUSTIFICATION: Forward pinned-address contract to `tx_prepare_common`.
        // SAFETY: `mpdu.as_ptr()` is valid for `mpdu.len()` bytes and cannot
        // alias `self.buffer` while `&mut self` is exclusively borrowed.
        unsafe { self.tx_prepare_common(Some(mpdu.as_ptr()), mpdu.len()) }
    }

    /// Prepares an MPDU already staged in `self.buffer[..len]` for hardware
    /// transmission without an extra payload copy.
    ///
    /// # Safety
    ///
    /// Caller MUST guarantee that `self` remains pinned at a fixed memory
    /// address while the transmission is in flight.
    // JUSTIFICATION: Hardware TX DMA requires stable physical descriptor and
    // buffer addresses; `unsafe` enforces the pinned-address contract.
    pub unsafe fn tx_prepare_in_place(&mut self, len: usize) -> Result<u32, DmaRingError> {
        // JUSTIFICATION: Forward pinned-address contract to `tx_prepare_common`.
        // SAFETY: No external source pointer; bytes `0..len` are already in `self.buffer`.
        unsafe { self.tx_prepare_common(None, len) }
    }

    /// Prepares a 2-subframe Classic ESP32 hardware A-MPDU `lldesc_t` chain
    /// matching `libpp.a::ppCalTxAMPDULength` and `ppAssembleAMPDU`.
    ///
    /// Layout inside `self.buffer` (4-byte aligned throughout):
    /// - `[0..f0]`: `mpdu0` + 4 zero FCS bytes (`f0 = mpdu0.len() + 4`)
    /// - `[off_d1..off_d1 + 12]`: secondary `WifiTxDmaDesc` (`desc1`, `OWNER_HW | EOF`)
    /// - `[off_b1..off_b1 + f1]`: `mpdu1` + 4 zero FCS bytes (`f1 = mpdu1.len() + 4`)
    ///
    /// `self.desc` (`desc0`) is armed with `OWNER_HW` (`EOF = 0`) pointing to `desc1`.
    /// Returns `(desc0_addr, mpdu0.len(), total_ampdu_len)` where `total_ampdu_len`
    /// is `align4(4 + f0) + (4 + f1)` for `TX_HTSIG1_REG[23:8]`.
    ///
    /// # Safety
    /// Caller must ensure `self` stays pinned in internal DMA-capable SRAM until
    /// `mark_completed()` runs after hardware TX finishes or drains cleanly.
    pub unsafe fn tx_prepare_ampdu_pair(
        &mut self,
        mpdu0: &[u8],
        _mpdu1: &[u8],
    ) -> Result<(u32, usize, usize), DmaRingError> {
        if BUF_LEN > MAX_DMA_BUF_LEN || (BUF_LEN & 0x3) != 0 {
            return Err(DmaRingError::InvalidAlignment);
        }
        if self.in_flight && self.desc_is_owner_hw() {
            return Err(DmaRingError::TxBusy);
        }
        if self.in_flight {
            dma_acquire_barrier();
            self.in_flight = false;
        } else if self.desc_is_owner_hw() {
            return Err(DmaRingError::TxBusy);
        }
        if mpdu0.is_empty() {
            return Err(DmaRingError::BufferTooShort);
        }
        let f0 = mpdu0
            .len()
            .checked_add(4)
            .ok_or(DmaRingError::BufferTooLarge)?;
        let f1 = _mpdu1
            .len()
            .checked_add(4)
            .ok_or(DmaRingError::BufferTooLarge)?;
        if _mpdu1.is_empty() {
            return Err(DmaRingError::BufferTooShort);
        }
        let sub0_len = f0.checked_add(4).ok_or(DmaRingError::BufferTooLarge)?;
        let sub1_len = f1.checked_add(4).ok_or(DmaRingError::BufferTooLarge)?;
        let desc_sz = core::mem::size_of::<WifiTxDmaDesc>();
        let off_d1 = (sub0_len + 3) & !3;
        let off_b1 = off_d1
            .checked_add(desc_sz)
            .ok_or(DmaRingError::BufferTooLarge)?;
        let buf_end = off_b1
            .checked_add(sub1_len)
            .ok_or(DmaRingError::BufferTooLarge)?;
        if buf_end > BUF_LEN {
            return Err(DmaRingError::BufferTooLarge);
        }
        let f0_u16 = u16::try_from(f0).map_err(|_| DmaRingError::BufferTooLarge)?;
        let f1_u16 = u16::try_from(f1).map_err(|_| DmaRingError::BufferTooLarge)?;
        let sub0_u16 = u16::try_from(sub0_len).map_err(|_| DmaRingError::BufferTooLarge)?;
        let sub1_u16 = u16::try_from(sub1_len).map_err(|_| DmaRingError::BufferTooLarge)?;
        let seq0 = if mpdu0.len() >= 24 {
            (u16::from_le_bytes([mpdu0[22], mpdu0[23]]) >> 4) as u8
        } else {
            0
        };
        let seq1 = if _mpdu1.len() >= 24 {
            (u16::from_le_bytes([_mpdu1[22], _mpdu1[23]]) >> 4) as u8
        } else {
            0
        };
        // Classic ESP32 `libpp.a` 4-byte hardware A-MPDU subframe header:
        // [11:0] = size (mpdu_len + 4 FCS), [18:12] = empty_delims (0),
        // [21:20] = 0, [31:24] = seq_num & 0xFF (`ppProcTxSecFrame` + `ppTxProtoProc`).
        let hw_delim0 = (u32::from(seq0) << 24) | u32::from(f0_u16 & 0x0FFF);
        let hw_delim1 = (u32::from(seq1) << 24) | u32::from(f1_u16 & 0x0FFF);
        let total_ampdu_len = off_d1
            .checked_add(sub1_len)
            .ok_or(DmaRingError::BufferTooLarge)?;
        let base_addr = validate_dma_ptr(self.buffer.get() as usize)?;
        let desc0_addr = validate_dma_ptr(self.desc.get() as usize)?;
        let desc1_addr = base_addr
            .checked_add(off_d1 as u32)
            .ok_or(DmaRingError::BufferTooLarge)?;
        let buf1_addr = base_addr
            .checked_add(off_b1 as u32)
            .ok_or(DmaRingError::BufferTooLarge)?;

        // JUSTIFICATION: True 2-subframe Classic ESP32 hardware A-MPDU `lldesc_t`
        // chain matching `libpp.a::ppProcTxSecFrame`, `ppTxProtoProc`,
        // `ppAdd2AMPDUTail`, and `ppCalTxAMPDULength`.
        // SAFETY: `buf_end <= BUF_LEN`, `off_d1` and `off_b1` are 4-byte aligned,
        // and neither `mpdu0` nor `_mpdu1` aliases `self.buffer`.
        unsafe {
            let base = self.buffer.get().cast::<u8>();
            ptr::copy_nonoverlapping(hw_delim0.to_le_bytes().as_ptr(), base, 4);
            ptr::copy_nonoverlapping(mpdu0.as_ptr(), base.add(4), mpdu0.len());
            ptr::write_bytes(base.add(4 + mpdu0.len()), 0, 4);
            if off_d1 > sub0_len {
                ptr::write_bytes(base.add(sub0_len), 0, off_d1 - sub0_len);
            }

            let d1_ptr = base.add(off_d1).cast::<WifiTxDmaDesc>();
            ptr::write_bytes(base.add(off_d1), 0, desc_sz);
            let b1 = base.add(off_b1);
            ptr::copy_nonoverlapping(hw_delim1.to_le_bytes().as_ptr(), b1, 4);
            ptr::copy_nonoverlapping(_mpdu1.as_ptr(), b1.add(4), _mpdu1.len());
            ptr::write_bytes(b1.add(4 + _mpdu1.len()), 0, 4);

            (*d1_ptr).prepare_with_flags(
                buf1_addr,
                sub1_u16,
                sub1_u16,
                WifiTxDmaDesc::OWNER_HW_BIT | WifiTxDmaDesc::EOF_BIT | WifiTxDmaDesc::SOSF_BIT,
                0,
            )?;
            let desc0 = &mut *self.desc.get();
            desc0.prepare_with_flags(
                base_addr,
                sub0_u16,
                sub0_u16,
                WifiTxDmaDesc::OWNER_HW_BIT | WifiTxDmaDesc::SOSF_BIT,
                desc1_addr,
            )?;
        }
        self.in_flight = true;
        Ok((desc0_addr, mpdu0.len(), total_ampdu_len))
    }

    /// Checks if the TX slot is ready to accept a new packet.
    #[inline]
    pub fn is_ready(&mut self) -> bool {
        if self.in_flight && !self.desc_is_owner_hw() {
            dma_acquire_barrier();
            self.in_flight = false;
        }
        !self.in_flight && !self.desc_is_owner_hw()
    }

    /// Returns `true` if a transmission is currently in flight.
    #[inline]
    #[must_use]
    pub const fn is_in_flight(&self) -> bool {
        self.in_flight
    }

    /// Marks the transmission completed after hardware TX has finished or been
    /// aborted and drained (`TX_ACTIVE == 0`).
    ///
    /// # Safety
    ///
    /// Caller MUST have verified that hardware TX DMA is no longer reading
    /// this slot's descriptor or payload buffer (`TX_DONE` observed or abort
    /// drain confirmed `TX_ACTIVE == 0`).
    // JUSTIFICATION: Reclaiming TX slot ownership requires caller proof that
    // hardware TX DMA has finished or drained cleanly (`M-014` / `M-074`).
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub(crate) unsafe fn mark_completed(&mut self) {
        let dptr = self.desc.get();
        // JUSTIFICATION: Reclaiming TX descriptor ownership after LMAC confirms
        // TX completion or drain requires a volatile clear + Acquire barrier.
        // SAFETY: `dptr` points to the valid, 4-byte aligned TX descriptor and
        // caller verified hardware TX DMA is quiescent.
        unsafe {
            let ctrl = ptr::read_volatile(ptr::addr_of!((*dptr).ctrl));
            ptr::write_volatile(ptr::addr_of_mut!((*dptr).ctrl), ctrl & !0x8000_0000);
        }
        dma_acquire_barrier();
        self.in_flight = false;
    }

    /// Returns a volatile by-value snapshot of the internal TX descriptor,
    /// avoiding forming a shared Rust reference over hardware-mutated DMA
    /// descriptor memory (`M-014`).
    #[inline]
    #[must_use]
    pub fn desc(&self) -> WifiTxDmaDesc {
        let dptr = self.desc.get();
        // JUSTIFICATION: Hardware TX DMA clears descriptor control bits
        // concurrently; field-wise volatile reads capture a snapshot without
        // forming a `&WifiTxDmaDesc` reference over live DMA memory.
        // SAFETY: `dptr` points to the valid 4-byte aligned TX descriptor.
        unsafe {
            WifiTxDmaDesc {
                ctrl: ptr::read_volatile(ptr::addr_of!((*dptr).ctrl)),
                buf_ptr: ptr::read_volatile(ptr::addr_of!((*dptr).buf_ptr)),
                next_desc: ptr::read_volatile(ptr::addr_of!((*dptr).next_desc)),
            }
        }
    }

    /// Returns a mutable reference to the internal TX descriptor if owned by
    /// software (not in flight / not HW-owned).
    #[inline]
    pub fn desc_mut(&mut self) -> Option<&mut WifiTxDmaDesc> {
        if self.in_flight || self.desc_is_owner_hw() {
            return None;
        }
        // JUSTIFICATION: Mutable access is gated on SW ownership.
        // SAFETY: `&mut self` and `OWNER_HW == 0` guarantee exclusive access.
        Some(unsafe { &mut *self.desc.get() })
    }

    /// Returns the physical 32-bit address of the TX descriptor.
    #[inline]
    #[must_use]
    pub fn desc_addr(&self) -> u32 {
        self.desc.get() as usize as u32
    }

    /// Returns an immutable slice of the packet buffer after an Acquire barrier.
    ///
    /// Prefer [`Self::try_buffer_slice`] whenever DMA ownership must be checked.
    ///
    /// # Safety
    ///
    /// The caller MUST guarantee that hardware TX DMA is quiescent and will not
    /// concurrently write to `self.buffer` while the returned slice is alive
    /// (for example, staged before writing `TX_PLCP0_TRIG_REG` or after TX
    /// completion/drain).
    // JUSTIFICATION: Shared read of staged TX buffer contents when hardware TX
    // DMA has not been triggered yet or has already drained.
    #[inline]
    #[must_use]
    pub unsafe fn buffer_slice(&self) -> &[u8] {
        dma_acquire_barrier();
        // JUSTIFICATION: Shared read of TX buffer contents ordered by Acquire barrier.
        // SAFETY: `self.buffer` is valid and initialized.
        unsafe { (*self.buffer.get()).as_slice() }
    }

    /// Returns an immutable slice of the packet buffer if owned by software
    /// (not in flight and not HW-owned), ordered by an Acquire barrier.
    #[inline]
    #[must_use]
    pub fn try_buffer_slice(&self) -> Option<&[u8]> {
        if self.in_flight || self.desc_is_owner_hw() {
            return None;
        }
        dma_acquire_barrier();
        // JUSTIFICATION: Shared read of TX buffer contents is gated on
        // software ownership (`!in_flight && !desc_is_owner_hw()`) and an
        // Acquire barrier so DMA cannot concurrently read or modify the slot.
        // SAFETY: `self.buffer` is valid, initialized, and SW-owned.
        Some(unsafe { (*self.buffer.get()).as_slice() })
    }

    /// Returns a mutable slice of the packet buffer if owned by software
    /// (not in flight / not HW-owned).
    #[inline]
    pub fn buffer_mut_slice(&mut self) -> Option<&mut [u8]> {
        if self.in_flight || self.desc_is_owner_hw() {
            return None;
        }
        // JUSTIFICATION: Mutable buffer access is gated on SW ownership.
        // SAFETY: `&mut self` and `OWNER_HW == 0` prevent DMA aliasing.
        Some(unsafe { (*self.buffer.get()).as_mut_slice() })
    }
}

impl<const BUF_LEN: usize> Default for WifiTxSlot<BUF_LEN> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Multi-slot hardware TX DMA ring (`SLOTS = 5` WMM EDCA/Mgmt queues,
/// `DESC_PER_SLOT = 2` chained `lldesc_t` descriptors for header + payload).
#[repr(C, align(4))]
pub struct WifiTxRing<const SLOTS: usize = 5, const DESC_PER_SLOT: usize = 2> {
    descs: [UnsafeCell<[WifiTxDmaDesc; DESC_PER_SLOT]>; SLOTS],
    hdr_bufs: [UnsafeCell<DmaBuffer<64>>; SLOTS],
    payload_bufs: [UnsafeCell<DmaBuffer<1600>>; SLOTS],
    in_flight: [bool; SLOTS],
    _pin: PhantomPinned,
}

impl<const SLOTS: usize, const DESC_PER_SLOT: usize> WifiTxRing<SLOTS, DESC_PER_SLOT> {
    /// Creates an idle multi-slot TX DMA ring.
    ///
    /// Enforces `DESC_PER_SLOT >= 2` at compile time so chained descriptor
    /// accessors cannot perform out-of-bounds pointer arithmetic.
    #[must_use]
    pub const fn new() -> Self {
        const {
            assert!(DESC_PER_SLOT >= 2, "WifiTxRing requires DESC_PER_SLOT >= 2");
        }
        Self {
            descs: [const { UnsafeCell::new([const { WifiTxDmaDesc::new() }; DESC_PER_SLOT]) };
                SLOTS],
            hdr_bufs: [const { UnsafeCell::new(DmaBuffer::new()) }; SLOTS],
            payload_bufs: [const { UnsafeCell::new(DmaBuffer::new()) }; SLOTS],
            in_flight: [false; SLOTS],
            _pin: PhantomPinned,
        }
    }

    #[inline]
    fn slot_desc_is_owner_hw(&self, slot_idx: usize) -> bool {
        let base = self.descs[slot_idx].get().cast::<WifiTxDmaDesc>();
        for i in 0..DESC_PER_SLOT {
            // JUSTIFICATION: Hardware clears descriptor `ctrl` asynchronously.
            // SAFETY: `base.add(i)` is within the `DESC_PER_SLOT`-element array.
            let ctrl = unsafe { ptr::read_volatile(ptr::addr_of!((*base.add(i)).ctrl)) };
            if (ctrl & WifiTxDmaDesc::OWNER_HW_BIT) != 0 {
                return true;
            }
        }
        false
    }

    /// Prepares a 2-descriptor scatter-gather TX chain (`SOSF=1, EOF=0 ->
    /// next_desc -> SOSF=0, EOF=1`) for `slot`, avoiding header+payload copy
    /// concatenation.
    ///
    /// # Safety
    ///
    /// Caller MUST guarantee that `self` remains pinned at a fixed memory
    /// address while the transmission is in flight on `slot`.
    // JUSTIFICATION: Hardware TX DMA reads physical descriptor/buffer addresses
    // asynchronously until `TX_DONE` or abort drain.
    pub unsafe fn prepare_chained(
        &mut self,
        slot: crate::regs::HwTxSlot,
        hdr: &[u8],
        payload: &[u8],
    ) -> Result<u32, DmaRingError> {
        let idx = slot.index();
        if idx >= SLOTS || DESC_PER_SLOT < 2 {
            return Err(DmaRingError::InvalidRingSize);
        }
        if hdr.is_empty() || payload.is_empty() {
            return Err(DmaRingError::BufferTooShort);
        }
        if hdr.len() > 64 {
            return Err(DmaRingError::BufferTooLarge);
        }
        let Some(payload_fcs_len) = payload.len().checked_add(4) else {
            return Err(DmaRingError::BufferTooLarge);
        };
        if payload_fcs_len > 1600 {
            return Err(DmaRingError::BufferTooLarge);
        }

        if self.in_flight[idx] {
            if self.slot_desc_is_owner_hw(idx) {
                return Err(DmaRingError::TxBusy);
            }
            dma_acquire_barrier();
            self.in_flight[idx] = false;
        } else if self.slot_desc_is_owner_hw(idx) {
            return Err(DmaRingError::TxBusy);
        }

        let hdr_addr = validate_dma_ptr(self.hdr_bufs[idx].get() as usize)?;
        let payload_addr = validate_dma_ptr(self.payload_bufs[idx].get() as usize)?;
        let desc0_ptr = self.descs[idx].get().cast::<WifiTxDmaDesc>();
        // JUSTIFICATION: `DESC_PER_SLOT >= 2` is checked above.
        // SAFETY: `desc0_ptr.add(1)` is within `[WifiTxDmaDesc; DESC_PER_SLOT]`.
        let desc1_ptr = unsafe { desc0_ptr.add(1) };
        let desc0_addr = validate_dma_ptr(desc0_ptr as usize)?;
        let desc1_addr = validate_dma_ptr(desc1_ptr as usize)?;

        // JUSTIFICATION: Exclusive SW ownership is verified above (`OWNER==0`).
        // SAFETY: `hdr.len() <= 64` and `payload.len() + 4 <= 1600`.
        unsafe {
            let hdr_dst = self.hdr_bufs[idx].get().cast::<u8>();
            ptr::copy_nonoverlapping(hdr.as_ptr(), hdr_dst, hdr.len());
            let pay_dst = self.payload_bufs[idx].get().cast::<u8>();
            ptr::copy_nonoverlapping(payload.as_ptr(), pay_dst, payload.len());
            ptr::write_bytes(pay_dst.add(payload.len()), 0, 4);
        }

        let hdr_len_u16 = u16::try_from(hdr.len()).map_err(|_| DmaRingError::BufferTooLarge)?;
        let payload_len_u16 =
            u16::try_from(payload_fcs_len).map_err(|_| DmaRingError::BufferTooLarge)?;

        // Arm tail descriptor first (`SOSF=0, EOF=1, OWNER_HW=1, next_desc=0`),
        // then head descriptor (`SOSF=1, EOF=0, OWNER_HW=1, next_desc=desc1_addr`).
        // JUSTIFICATION: Slot descriptors are SW-owned (`OWNER_HW == 0`).
        // SAFETY: `desc1_ptr` and `desc0_ptr` are valid, aligned, and uniquely owned.
        unsafe {
            (*desc1_ptr).prepare_with_flags(
                payload_addr,
                payload_len_u16,
                payload_len_u16,
                WifiTxDmaDesc::OWNER_HW_BIT | WifiTxDmaDesc::EOF_BIT,
                0,
            )?;
            (*desc0_ptr).prepare_with_flags(
                hdr_addr,
                hdr_len_u16,
                hdr_len_u16,
                WifiTxDmaDesc::OWNER_HW_BIT | WifiTxDmaDesc::SOSF_BIT,
                desc1_addr,
            )?;
        }

        self.in_flight[idx] = true;
        Ok(desc0_addr)
    }

    /// Returns `true` if `slot` is idle and ready for another transmission.
    #[inline]
    pub fn is_slot_ready(&mut self, slot: crate::regs::HwTxSlot) -> bool {
        let idx = slot.index();
        if idx >= SLOTS {
            return false;
        }
        if self.in_flight[idx] && !self.slot_desc_is_owner_hw(idx) {
            dma_acquire_barrier();
            self.in_flight[idx] = false;
        }
        !self.in_flight[idx] && !self.slot_desc_is_owner_hw(idx)
    }

    /// Reclaims `slot` after hardware `TX_DONE` or abort drain.
    ///
    /// # Safety
    ///
    /// Caller MUST have verified hardware TX DMA is no longer accessing `slot`.
    // JUSTIFICATION: Reclaiming TX slot ownership requires hardware quiescence.
    pub unsafe fn mark_slot_completed(&mut self, slot: crate::regs::HwTxSlot) {
        let idx = slot.index();
        if idx >= SLOTS {
            return;
        }
        let base = self.descs[idx].get().cast::<WifiTxDmaDesc>();
        for i in 0..DESC_PER_SLOT {
            // JUSTIFICATION: Clear `OWNER_HW` on completed chain descriptors.
            // SAFETY: `base.add(i)` is within `[WifiTxDmaDesc; DESC_PER_SLOT]`.
            unsafe {
                let dptr = base.add(i);
                let ctrl = ptr::read_volatile(ptr::addr_of!((*dptr).ctrl));
                ptr::write_volatile(
                    ptr::addr_of_mut!((*dptr).ctrl),
                    ctrl & !WifiTxDmaDesc::OWNER_HW_BIT,
                );
            }
        }
        dma_acquire_barrier();
        self.in_flight[idx] = false;
    }

    /// Returns volatile by-value snapshots of the first two descriptors of `slot`.
    #[must_use]
    pub fn slot_descs(&self, slot: crate::regs::HwTxSlot) -> (WifiTxDmaDesc, WifiTxDmaDesc) {
        const {
            assert!(
                SLOTS >= crate::regs::HwTxSlot::COUNT,
                "WifiTxRing::slot_descs requires SLOTS >= HwTxSlot::COUNT"
            );
            assert!(
                DESC_PER_SLOT >= 2,
                "WifiTxRing::slot_descs requires DESC_PER_SLOT >= 2"
            );
        }
        let idx = slot.index();
        let base = self.descs[idx].get().cast::<WifiTxDmaDesc>();
        // JUSTIFICATION: Volatile field-wise read avoids `&WifiTxDmaDesc` over DMA.
        // SAFETY: `base` and `base.add(1)` are guaranteed in-bounds by `const { assert!(DESC_PER_SLOT >= 2) }`.
        unsafe {
            let d0 = base;
            let d1 = base.add(1);
            (
                WifiTxDmaDesc {
                    ctrl: ptr::read_volatile(ptr::addr_of!((*d0).ctrl)),
                    buf_ptr: ptr::read_volatile(ptr::addr_of!((*d0).buf_ptr)),
                    next_desc: ptr::read_volatile(ptr::addr_of!((*d0).next_desc)),
                },
                WifiTxDmaDesc {
                    ctrl: ptr::read_volatile(ptr::addr_of!((*d1).ctrl)),
                    buf_ptr: ptr::read_volatile(ptr::addr_of!((*d1).buf_ptr)),
                    next_desc: ptr::read_volatile(ptr::addr_of!((*d1).next_desc)),
                },
            )
        }
    }

    /// Returns the physical 32-bit addresses `(desc0, desc1)` of `slot`.
    ///
    /// Returns `0` for any descriptor address that fails [`validate_dma_ptr`].
    #[must_use]
    pub fn slot_desc_addrs(&self, slot: crate::regs::HwTxSlot) -> (u32, u32) {
        const {
            assert!(
                SLOTS >= crate::regs::HwTxSlot::COUNT,
                "WifiTxRing::slot_desc_addrs requires SLOTS >= HwTxSlot::COUNT"
            );
            assert!(
                DESC_PER_SLOT >= 2,
                "WifiTxRing::slot_desc_addrs requires DESC_PER_SLOT >= 2"
            );
        }
        let idx = slot.index();
        let base = self.descs[idx].get().cast::<WifiTxDmaDesc>();
        // JUSTIFICATION: Pointer arithmetic within `[WifiTxDmaDesc; DESC_PER_SLOT]`.
        // SAFETY: Guaranteed in-bounds by `const { assert!(DESC_PER_SLOT >= 2) }`.
        let d1 = unsafe { base.add(1) };
        let addr0 = validate_dma_ptr(base as usize).unwrap_or(0);
        let addr1 = validate_dma_ptr(d1 as usize).unwrap_or(0);
        (addr0, addr1)
    }
}

impl<const SLOTS: usize, const DESC_PER_SLOT: usize> Default for WifiTxRing<SLOTS, DESC_PER_SLOT> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Internal-SRAM DMA descriptor rings and payload buffers required by the ESP32
/// Wi-Fi LMAC DMA engine (`~26.8 KiB` with `DEFAULT_RX_SLOTS = 16`).
///
/// On boards with external PSRAM, allocate `WifiDmaBuffers` in internal
/// DMA-capable SRAM (`0x3FFA_E000..=0x3FFF_FFFF`) and pass it to
/// [`crate::controller::WifiController::init_in_place_with_dma`] so the non-DMA
/// MAC controller state can reside in PSRAM.
#[repr(C, align(4))]
pub struct WifiDmaBuffers {
    /// Hardware RX descriptor ring and frame buffers.
    pub rx_ring: WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
    /// Hardware TX descriptor and frame buffer slot.
    pub tx_slot: WifiTxSlot<1600>,
}

impl WifiDmaBuffers {
    /// Creates unlinked, zero-initialized RX DMA ring and TX DMA slot buffers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rx_ring: WifiRxRing::new(),
            tx_slot: WifiTxSlot::new(),
        }
    }

    /// Initializes a [`WifiDmaBuffers`] directly inside `slot`, avoiding a
    /// ~26.8 KiB stack temporary on constrained MCU task stacks.
    pub fn init_in_place(slot: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        let _ = |s: &Self| {
            let Self {
                rx_ring: _,
                tx_slot: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `WifiDmaBuffers` (~26.8 KiB) directly
        // inside a caller-provided `MaybeUninit` slot avoids large stack
        // temporaries on constrained MCU task stacks.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, is non-null,
        // properly aligned, and both fields are initialized before `assume_init_mut`.
        unsafe {
            let rx_slot = &mut *ptr::addr_of_mut!((*ptr).rx_ring)
                .cast::<core::mem::MaybeUninit<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>>();
            let _ = WifiRxRing::init_in_place(rx_slot);
            let tx_slot = &mut *ptr::addr_of_mut!((*ptr).tx_slot)
                .cast::<core::mem::MaybeUninit<WifiTxSlot<1600>>>();
            let _ = WifiTxSlot::init_in_place(tx_slot);
            slot.assume_init_mut()
        }
    }

    /// Returns a shared reference to the RX DMA ring.
    #[inline]
    #[must_use]
    pub const fn rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        &self.rx_ring
    }

    /// Returns a shared reference to the TX DMA slot.
    #[inline]
    #[must_use]
    pub const fn tx_slot(&self) -> &WifiTxSlot<1600> {
        &self.tx_slot
    }

    #[inline]
    pub(crate) fn split_mut(
        &mut self,
    ) -> (
        &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
        &mut WifiTxSlot<1600>,
    ) {
        (&mut self.rx_ring, &mut self.tx_slot)
    }
}

impl Default for WifiDmaBuffers {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Borrow access to a [`WifiRxRing<DEFAULT_RX_SLOTS, 1600>`] stored either inline inside
/// [`crate::controller::WifiController`] or borrowed from external
/// internal-SRAM [`WifiDmaBuffers`].
pub trait RxRingStorage {
    /// Returns a raw mutable pointer to the underlying RX DMA ring without
    /// asserting `&mut` aliasing over the ring storage.
    fn as_rx_ring_ptr(&mut self) -> *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>;
    /// Returns a shared reference to the underlying RX DMA ring.
    fn as_rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600>;
    /// Returns an exclusive reference to the underlying RX DMA ring.
    fn as_rx_ring_mut(&mut self) -> &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>;
}

impl RxRingStorage for WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
    #[inline]
    fn as_rx_ring_ptr(&mut self) -> *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        core::ptr::from_mut(self)
    }

    #[inline]
    fn as_rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self
    }

    #[inline]
    fn as_rx_ring_mut(&mut self) -> &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self
    }
}

impl RxRingStorage for &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
    #[inline]
    fn as_rx_ring_ptr(&mut self) -> *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        core::ptr::from_mut::<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>(*self)
    }

    #[inline]
    fn as_rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self
    }

    #[inline]
    fn as_rx_ring_mut(&mut self) -> &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self
    }
}

impl RxRingStorage for UnsafeCell<WifiRxRing<DEFAULT_RX_SLOTS, 1600>> {
    #[inline]
    fn as_rx_ring_ptr(&mut self) -> *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self.get()
    }

    #[inline]
    fn as_rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        // JUSTIFICATION: Caller guarantees `WifiRxRing` is not concurrently
        // mutated by `wifi_mac_hard_isr` (i.e. `!isr_rx_owned`).
        // SAFETY: `self.get()` points to valid initialized `WifiRxRing`.
        unsafe { &*self.get() }
    }

    #[inline]
    fn as_rx_ring_mut(&mut self) -> &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self.get_mut()
    }
}

/// Raw-pointer handle to an externally allocated [`WifiRxRing<DEFAULT_RX_SLOTS, 1600>`]
/// that avoids holding an active `&'a mut` reference across [`WifiController`](crate::controller::WifiController)
/// while [`wifi_mac_hard_isr`](crate::irq::wifi_mac_hard_isr) owns the ring.
#[derive(Debug)]
pub struct ExternalRxRingPtr<'a> {
    ptr: *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>,
    _marker: core::marker::PhantomData<&'a UnsafeCell<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>>,
}

impl<'a> ExternalRxRingPtr<'a> {
    /// Wraps an externally allocated [`WifiRxRing<DEFAULT_RX_SLOTS, 1600>`] as a raw pointer.
    #[inline]
    #[must_use]
    pub fn from_mut(ring: &'a mut WifiRxRing<DEFAULT_RX_SLOTS, 1600>) -> Self {
        Self {
            ptr: core::ptr::from_mut(ring),
            _marker: core::marker::PhantomData,
        }
    }
}

// JUSTIFICATION: `ExternalRxRingPtr` transfers unique ownership of an
// externally allocated `WifiRxRing` handle across threads without aliasing.
// SAFETY: `from_mut` consumes an exclusive `&'a mut WifiRxRing`, `ExternalRxRingPtr`
// is `!Sync`, and callers guarantee `!isr_rx_owned` before mutating through `self.ptr`.
unsafe impl Send for ExternalRxRingPtr<'_> where WifiRxRing<DEFAULT_RX_SLOTS, 1600>: Send {}

impl RxRingStorage for ExternalRxRingPtr<'_> {
    #[inline]
    fn as_rx_ring_ptr(&mut self) -> *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self.ptr
    }

    #[inline]
    fn as_rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        // JUSTIFICATION: Caller guarantees `WifiRxRing` is not concurrently
        // mutated by `wifi_mac_hard_isr` (i.e. `!isr_rx_owned`).
        // SAFETY: `self.ptr` was constructed from a valid `'a` `WifiRxRing`.
        unsafe { &*self.ptr }
    }

    #[inline]
    fn as_rx_ring_mut(&mut self) -> &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        // JUSTIFICATION: Caller guarantees `WifiRxRing` is not concurrently
        // mutated by `wifi_mac_hard_isr` (i.e. `!isr_rx_owned`).
        // SAFETY: `self.ptr` was constructed from a valid `'a` `WifiRxRing`.
        unsafe { &mut *self.ptr }
    }
}

/// Borrow access to a [`WifiTxSlot<1600>`] stored either inline inside
/// [`crate::controller::WifiController`] or borrowed from external
/// internal-SRAM [`WifiDmaBuffers`].
pub trait TxSlotStorage {
    /// Returns a shared reference to the underlying TX DMA slot.
    fn as_tx_slot(&self) -> &WifiTxSlot<1600>;
    /// Returns an exclusive reference to the underlying TX DMA slot.
    fn as_tx_slot_mut(&mut self) -> &mut WifiTxSlot<1600>;
}

impl TxSlotStorage for WifiTxSlot<1600> {
    #[inline]
    fn as_tx_slot(&self) -> &WifiTxSlot<1600> {
        self
    }

    #[inline]
    fn as_tx_slot_mut(&mut self) -> &mut WifiTxSlot<1600> {
        self
    }
}

impl TxSlotStorage for &mut WifiTxSlot<1600> {
    #[inline]
    fn as_tx_slot(&self) -> &WifiTxSlot<1600> {
        self
    }

    #[inline]
    fn as_tx_slot_mut(&mut self) -> &mut WifiTxSlot<1600> {
        self
    }
}

/// Storage strategy selecting where LMAC DMA buffers ([`WifiRxRing`] and
/// [`WifiTxSlot`]) reside relative to [`crate::controller::WifiController`].
pub trait WifiDmaStorage {
    /// RX DMA ring storage field embedded in `WifiController`.
    type RxRing: RxRingStorage;
    /// TX DMA slot storage field embedded in `DriverTxState`.
    type TxSlot: TxSlotStorage;
}

/// Default DMA storage strategy embedding [`WifiRxRing<DEFAULT_RX_SLOTS, 1600>`] and
/// [`WifiTxSlot<1600>`] inline inside [`crate::controller::WifiController`].
#[derive(Debug, Clone, Copy, Default)]
pub struct InlineWifiDma;

impl WifiDmaStorage for InlineWifiDma {
    type RxRing = UnsafeCell<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>;
    type TxSlot = WifiTxSlot<1600>;
}

/// External DMA storage strategy borrowing [`WifiDmaBuffers`] allocated in
/// internal DMA-capable SRAM so [`crate::controller::WifiController`] can live
/// in external PSRAM without duplicating the ~26.8 KiB DMA buffers inline.
#[derive(Debug, Default)]
pub struct ExternalWifiDma<'a>(core::marker::PhantomData<&'a mut WifiDmaBuffers>);

impl<'a> WifiDmaStorage for ExternalWifiDma<'a> {
    type RxRing = ExternalRxRingPtr<'a>;
    type TxSlot = &'a mut WifiTxSlot<1600>;
}

/// Convenience alias for [`ExternalWifiDma<'static>`] backed by `'static`
/// internal-SRAM [`WifiDmaBuffers`].
pub type StaticWifiDma = ExternalWifiDma<'static>;

pub struct DmaBacking<T: 'static> {
    external: Option<&'static mut T>,
    inline: core::mem::MaybeUninit<T>,
}

impl<T: 'static> DmaBacking<T> {
    /// Creates an inline-backed DMA container from an already-constructed value.
    #[inline]
    #[must_use]
    pub const fn new_inline(val: T) -> Self {
        Self {
            external: None,
            inline: core::mem::MaybeUninit::new(val),
        }
    }

    /// Initializes an inline-backed DMA container directly inside `slot`
    /// without staging `T` on the stack.
    pub fn init_inline_in_place(
        slot: &mut core::mem::MaybeUninit<Self>,
        init_t: impl FnOnce(&mut core::mem::MaybeUninit<T>),
    ) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        // DEVIATION R9-1, R9-2: In-place MaybeUninit initialization avoids large stack temporaries on Xtensa. Approved by user on 2026-12-13.
        // JUSTIFICATION: Initializes `DmaBacking` inline payload directly inside
        // caller's `MaybeUninit` slot without copying `T` through the stack.
        // SAFETY: `ptr` is non-null, properly aligned, `external` is set to `None`,
        // and `init_t` initializes `inline` before `slot.assume_init_mut()`.
        unsafe {
            ptr::addr_of_mut!((*ptr).external).write(None);
            let inline_slot = &mut *ptr::addr_of_mut!((*ptr).inline);
            init_t(inline_slot);
            slot.assume_init_mut()
        }
    }

    /// Initializes an external-backed DMA container directly inside `slot`
    /// pointing to a `'static` internal-DRAM buffer without touching `inline`.
    pub fn init_external_in_place<'a>(
        slot: &'a mut core::mem::MaybeUninit<Self>,
        external: &'static mut T,
    ) -> &'a mut Self {
        let ptr = slot.as_mut_ptr();
        // DEVIATION R9-1, R9-2: In-place MaybeUninit initialization binds external internal-DRAM DMA storage without staging `T` on the stack. Approved by user on 2026-12-13.
        // JUSTIFICATION: Writes only the `Option<&'static mut T>` discriminant
        // and pointer into `slot`, keeping `inline` validly uninitialized.
        // SAFETY: `ptr` is non-null, properly aligned, `external` is initialized
        // to `Some(...)`, and `Drop`/`Deref` never access `inline` when `external` is `Some`.
        unsafe {
            ptr::addr_of_mut!((*ptr).external).write(Some(external));
            slot.assume_init_mut()
        }
    }
}

impl<T: 'static> Drop for DmaBacking<T> {
    fn drop(&mut self) {
        if self.external.is_none() {
            // DEVIATION R9-1: Drop inline MaybeUninit payload when external backing is absent. Approved by user on 2026-12-13.
            // JUSTIFICATION: `external.is_none()` proves `inline` was initialized.
            // SAFETY: `self.inline` is initialized and never read again after drop.
            unsafe {
                self.inline.assume_init_drop();
            }
        }
    }
}

impl<T: 'static> core::ops::Deref for DmaBacking<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        if let Some(ref ext) = self.external {
            ext
        } else {
            // DEVIATION R9-1: Read initialized inline MaybeUninit payload when external backing is absent. Approved by user on 2026-12-13.
            // JUSTIFICATION: `external.is_none()` invariant guarantees `inline` is initialized.
            // SAFETY: `self.inline` was initialized by `new_inline` or `init_inline_in_place`.
            unsafe { self.inline.assume_init_ref() }
        }
    }
}

impl<T: 'static> core::ops::DerefMut for DmaBacking<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        if let Some(ref mut ext) = self.external {
            ext
        } else {
            // DEVIATION R9-1: Mutably borrow initialized inline MaybeUninit payload when external backing is absent. Approved by user on 2026-12-13.
            // JUSTIFICATION: `external.is_none()` invariant guarantees `inline` is initialized.
            // SAFETY: `self.inline` was initialized and uniquely borrowed via `&mut self`.
            unsafe { self.inline.assume_init_mut() }
        }
    }
}

impl RxRingStorage for DmaBacking<WifiRxRing<DEFAULT_RX_SLOTS, 1600>> {
    #[inline]
    fn as_rx_ring_ptr(&mut self) -> *mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        core::ptr::from_mut(&mut **self)
    }

    #[inline]
    fn as_rx_ring(&self) -> &WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self
    }

    #[inline]
    fn as_rx_ring_mut(&mut self) -> &mut WifiRxRing<DEFAULT_RX_SLOTS, 1600> {
        self
    }
}

impl TxSlotStorage for DmaBacking<WifiTxSlot<1600>> {
    #[inline]
    fn as_tx_slot(&self) -> &WifiTxSlot<1600> {
        self
    }

    #[inline]
    fn as_tx_slot_mut(&mut self) -> &mut WifiTxSlot<1600> {
        self
    }
}

/// Runtime inline-or-external DMA storage selector preserving unparameterized
/// [`crate::smoltcp_phy::Esp32StaWifiDriver`] signatures for `klipper-cam-fw`.
pub struct DynamicWifiDma;

impl WifiDmaStorage for DynamicWifiDma {
    type RxRing = DmaBacking<WifiRxRing<DEFAULT_RX_SLOTS, 1600>>;
    type TxSlot = DmaBacking<WifiTxSlot<1600>>;
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use super::*;

    /// Simulates the ESP32 Wi-Fi MAC DMA engine writing a frame into slot `idx`
    /// and transferring ownership back to software (`OWNER_HW = 0`) with the
    /// specified `word0_flags` (`SOF_BIT | EOF_BIT` for single-buffer RX).
    fn simulate_hw_rx<const N: usize, const BUF_LEN: usize>(
        ring: &WifiRxRing<N, BUF_LEN>,
        idx: usize,
        word0_flags: u32,
        sig_len: u32,
        desc_len: u32,
        rssi_byte: u8,
        body: &[u8],
    ) {
        assert!(idx < N);
        // JUSTIFICATION: Test harness simulating hardware DMA write into a
        // hardware-owned slot through `UnsafeCell`.
        // SAFETY: `idx < N`; test is single-threaded and mimics hardware DMA.
        unsafe {
            let b = &mut (*ring.buffers.get().cast::<DmaBuffer<BUF_LEN>>().add(idx)).0;
            let mut words = [0u32; 7];
            words[0] = u32::from(rssi_byte.wrapping_add(RX_CTRL_RSSI_OFFSET));
            words[6] = sig_len;
            for (w_idx, &val) in words.iter().enumerate() {
                let off = w_idx * 4;
                b[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
            let copy_len = body.len().min(BUF_LEN.saturating_sub(RX_CTRL_LEN));
            b[RX_CTRL_LEN..RX_CTRL_LEN + copy_len].copy_from_slice(&body[..copy_len]);

            let dptr = ring.desc_ptr(idx);
            let word0 = (word0_flags & !WifiRxDmaDesc::OWNER_HW)
                | ((desc_len & 0xFFF) << 12)
                | ((BUF_LEN as u32) & 0xFFF);
            dma_release_barrier();
            ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), word0);
        }
    }

    #[test]
    fn test_struct_sizes_and_alignments() {
        assert_eq!(core::mem::size_of::<WifiRxDmaDesc>(), 12);
        assert_eq!(core::mem::align_of::<WifiRxDmaDesc>(), 4);

        assert_eq!(core::mem::size_of::<WifiTxDmaDesc>(), 12);
        assert_eq!(core::mem::align_of::<WifiTxDmaDesc>(), 4);

        assert_eq!(core::mem::size_of::<DmaBuffer<1600>>(), 1600);
        assert_eq!(core::mem::align_of::<DmaBuffer<1600>>(), 4);
    }

    #[test]
    fn test_rx_ctrl_parse() {
        let mut words = [0u32; 7];
        words[0] = 0x0000_8C00 | u32::from(0xC4u8.wrapping_add(RX_CTRL_RSSI_OFFSET));
        words[1] = 0x8800_0087;
        words[2] = 0x0016_04A1;
        words[3] = 1_234_567;
        words[4] = 0;
        words[5] = 0x8000_0000;
        words[6] = 0x0100_01F4;

        let ctrl = WifiRxCtrl::parse(&words);
        assert_eq!(ctrl.rssi, -60);
        assert_eq!(ctrl.rate, 12);
        assert_eq!(ctrl.sig_mode, 2);
        assert_eq!(ctrl.mcs, 7);
        assert!(ctrl.cwb);
        assert!(ctrl.aggregation);
        assert!(ctrl.sgi);
        assert_eq!(ctrl.noise_floor, -95);
        assert_eq!(ctrl.ampdu_cnt, 4);
        assert_eq!(ctrl.channel, 6);
        assert_eq!(ctrl.secondary_channel, 1);
        assert_eq!(ctrl.timestamp_us, 1_234_567);
        assert_eq!(ctrl.ant, 1);
        assert_eq!(ctrl.sig_len, 500);
        assert_eq!(ctrl.rx_state, 0x01);
    }

    #[cfg(not(any(
        feature = "esp32s2",
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c6",
    )))]
    #[test]
    fn test_rx_ctrl_live_silicon_rssi_offset() {
        let mut words = [0u32; 7];
        words[0] = 33;
        assert_eq!(WifiRxCtrl::parse(&words).rssi, -63);
        words[0] = 38;
        assert_eq!(WifiRxCtrl::parse(&words).rssi, -58);
    }

    #[test]
    fn test_rx_ring_lifecycle_and_recycling_zeroes_buffer() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<4, 256>::new();
        assert!(!ring.is_armed());

        // JUSTIFICATION: Local test ring is never moved after arming.
        // SAFETY: `ring` stays at a fixed stack address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        assert!(ring.is_armed());

        // Armed HW-owned slots must deny mutable CPU accessors (M-014).
        assert!(ring.desc_mut(0).is_none());
        assert!(ring.raw_buffer_mut(0).is_none());
        assert!(ring.current_desc_mut().is_none());
        // JUSTIFICATION: Re-arm rejection test on fixed local ring.
        // SAFETY: `ring` stays pinned in place.
        assert_eq!(unsafe { ring.arm_ring() }, Err(DmaRingError::RingBusy));

        for i in 0..4 {
            let desc = ring.desc(i);
            assert!(desc.is_some());
            if let Some(d) = desc {
                assert!(d.is_owner_hw());
                assert_eq!(d.buffer_cap(), 256);
                assert_ne!(d.buf_ptr, 0);
                if i == 3 {
                    assert_eq!(d.next_desc, 0);
                } else {
                    assert_ne!(d.next_desc, 0);
                }
            }
        }

        assert_eq!(ring.peek_received(), RxPop::Empty);
        assert_eq!(ring.recycle_current(), Err(DmaRingError::RingEmpty));

        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
            4,
            32,
            0xC4,
            &[0x08, 0x00, 0x12, 0x34],
        );

        let rx = ring.pop_received();
        assert!(matches!(rx, RxPop::Frame(_, _)));
        if let RxPop::Frame(ctrl, payload) = rx {
            assert_eq!(ctrl.rssi, -60);
            assert_eq!(payload, &[0x08, 0x00, 0x12, 0x34]);
        }

        assert_eq!(ring.recycle_current(), Ok(0));
        assert_eq!(ring.head_index(), 1);

        if let Some(d) = ring.desc(0) {
            assert!(d.is_owner_hw());
        }

        // Verify slot 0 was zeroed on recycle via raw pointer inspection.
        // JUSTIFICATION: Test verifies recycle scrubbed prior payload bytes.
        // SAFETY: Single-threaded test inspection of slot 0 buffer.
        unsafe {
            let b = &(*ring.buffers.get().cast::<DmaBuffer<256>>()).0;
            assert_eq!(&b[..32], &[0u8; 32]);
        }
    }

    #[test]
    fn test_rx_ring_rejects_invalid_n_and_buf_len_over_0xffc() {
        let mut zero_n = WifiRxRing::<0, 256>::new();
        // JUSTIFICATION: Testing error path of arm_ring on local stack ring.
        // SAFETY: `zero_n` is never moved while armed (and arm fails).
        let zero_res = unsafe { zero_n.arm_ring() };
        assert_eq!(zero_res, Err(DmaRingError::InvalidRingSize));
        // M-163: must return None/Empty without panicking when N == 0.
        assert!(zero_n.current_desc().is_none());
        assert!(zero_n.current_desc_mut().is_none());
        assert_eq!(zero_n.peek_received(), RxPop::Empty);

        let mut too_small = WifiRxRing::<2, 24>::new();
        // JUSTIFICATION: Testing error path of arm_ring on local stack ring.
        // SAFETY: `too_small` is never moved.
        let small_res = unsafe { too_small.arm_ring() };
        assert_eq!(small_res, Err(DmaRingError::BufferTooShort));

        let mut unaligned = WifiRxRing::<2, 30>::new();
        // JUSTIFICATION: Testing error path of arm_ring on local stack ring.
        // SAFETY: `unaligned` is never moved.
        let unaligned_res = unsafe { unaligned.arm_ring() };
        assert_eq!(unaligned_res, Err(DmaRingError::InvalidAlignment));

        // M-070: Reject BUF_LEN > 0xFFC instead of 12-bit truncation.
        let mut trunc_4096 = WifiRxRing::<2, 4096>::new();
        // JUSTIFICATION: Testing error path of arm_ring on local stack ring.
        // SAFETY: `trunc_4096` is never moved.
        let trunc_res = unsafe { trunc_4096.arm_ring() };
        assert_eq!(trunc_res, Err(DmaRingError::BufferTooLarge));

        let mut unaligned_max = WifiRxRing::<2, 0xFFE>::new();
        // JUSTIFICATION: Testing error path of arm_ring on local stack ring.
        // SAFETY: `unaligned_max` is never moved.
        let max_res = unsafe { unaligned_max.arm_ring() };
        assert_eq!(max_res, Err(DmaRingError::BufferTooLarge));

        let mut tx_4096 = WifiTxSlot::<4096>::new();
        // JUSTIFICATION: Testing error path of tx_prepare on local stack slot.
        // SAFETY: `tx_4096` is never moved.
        let tx_res = unsafe { tx_4096.tx_prepare(&[1, 2, 3, 4]) };
        assert_eq!(tx_res, Err(DmaRingError::BufferTooLarge));
    }

    #[test]
    fn test_tx_slot_prepare_and_completion() {
        let mut slot = WifiTxSlot::<256>::new();
        assert!(slot.is_ready());
        assert!(!slot.is_in_flight());

        // M-070: empty payload rejected.
        // JUSTIFICATION: Testing tx_prepare validation on fixed local slot.
        // SAFETY: `slot` is never moved during this test.
        let empty_res = unsafe { slot.tx_prepare(&[]) };
        assert_eq!(empty_res, Err(DmaRingError::BufferTooShort));

        // Pre-seed stale bytes in the FCS tail to verify zeroing.
        if let Some(buf) = slot.buffer_mut_slice() {
            buf[5..9].copy_from_slice(&[0xFF; 4]);
        }

        let payload = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        // JUSTIFICATION: Preparing local stack slot for unit test inspection.
        // SAFETY: `slot` stays pinned in place and no real DMA runs.
        let prep_res = unsafe { slot.tx_prepare(&payload) };
        assert!(prep_res.is_ok());
        if let Ok(desc_addr) = prep_res {
            assert_eq!(desc_addr, slot.desc_addr());
        }

        assert!(slot.is_in_flight());
        assert!(!slot.is_ready());
        // M-014: mutable accessors denied while in flight.
        assert!(slot.desc_mut().is_none());
        assert!(slot.buffer_mut_slice().is_none());

        let d = slot.desc();
        assert!(d.is_owner_hw());
        assert_eq!(d.payload_len(), 9);
        assert_eq!(d.buffer_cap(), 9);
        assert_eq!(d.ctrl, 0xC000_0000 | (9 << 12) | 9);
        // JUSTIFICATION: Simulated host unit test before DMA trigger.
        // SAFETY: No hardware DMA runs in unit tests.
        unsafe {
            assert_eq!(&slot.buffer_slice()[..5], &payload);
            assert_eq!(&slot.buffer_slice()[5..9], &[0u8; 4]);
        }

        // JUSTIFICATION: Verifying TxBusy guard on in-flight slot.
        // SAFETY: `slot` stays pinned in place.
        let busy_res = unsafe { slot.tx_prepare(&payload) };
        assert_eq!(busy_res, Err(DmaRingError::TxBusy));

        // JUSTIFICATION: Simulated TX completion in host unit test.
        // SAFETY: No hardware DMA is active in unit tests.
        unsafe {
            slot.mark_completed();
        }
        assert!(!slot.is_in_flight());
        assert!(slot.is_ready());
        assert!(slot.desc_mut().is_some());
        assert!(slot.buffer_mut_slice().is_some());

        // 253 + 4 = 257 > 256 must fail with BufferTooLarge.
        let boundary_oversized = [0u8; 253];
        // JUSTIFICATION: Testing FCS boundary overflow on fixed slot.
        // SAFETY: `slot` stays pinned in place.
        let boundary_res = unsafe { slot.tx_prepare(&boundary_oversized) };
        assert_eq!(boundary_res, Err(DmaRingError::BufferTooLarge));

        let oversized = [0u8; 300];
        // JUSTIFICATION: Testing oversized payload rejection on fixed slot.
        // SAFETY: `slot` stays pinned in place.
        let over_res = unsafe { slot.tx_prepare(&oversized) };
        assert_eq!(over_res, Err(DmaRingError::BufferTooLarge));
    }

    #[test]
    fn test_rx_desc_arm_validates_capacity() {
        let mut d = WifiRxDmaDesc::new();
        assert_eq!(d.arm(1600), Ok(()));
        assert_eq!(d.word0, 0x8000_0000 | (1600 << 12) | 1600);
        assert_eq!(d.buffer_cap(), 1600);
        assert!(d.is_owner_hw());
        assert!(!d.is_eof());

        assert_eq!(d.arm(4096), Err(DmaRingError::BufferTooLarge));
        assert_eq!(d.arm(16), Err(DmaRingError::BufferTooShort));
        assert_eq!(d.arm(30), Err(DmaRingError::InvalidAlignment));
    }

    #[test]
    fn test_rx_desc_reads_length_from_bits_23_12_and_size_from_bits_11_0() {
        let mut d = WifiRxDmaDesc::new();
        d.word0 = WifiRxDmaDesc::EOF_BIT | (0x123 << 12) | 0x640;
        assert_eq!(d.payload_len(), 0x123);
        assert_eq!(d.buffer_cap(), 0x640);
    }

    #[test]
    fn test_tx_desc_prepare_uses_lldesc_bit_layout_and_validates() {
        let mut d = WifiTxDmaDesc::new();
        assert_eq!(d.prepare(0x3FFB_0000, 45, 45), Ok(()));
        assert_eq!(d.ctrl, 0xC000_0000 | (45 << 12) | 45);
        assert_eq!(d.ctrl & (1 << 29), 0);
        assert_eq!(d.payload_len(), 45);
        assert_eq!(d.buffer_cap(), 45);
        assert_eq!(d.buf_ptr, 0x3FFB_0000);
        assert_eq!(d.next_desc, 0);

        assert_eq!(
            d.prepare(0x3FFB_0000, 1600, 0),
            Err(DmaRingError::BufferTooShort)
        );
        assert_eq!(
            d.prepare(0x3FFB_0000, 1600, 1601),
            Err(DmaRingError::BufferTooLarge)
        );
        assert_eq!(
            d.prepare(0x3FFB_0000, 4096, 42),
            Err(DmaRingError::BufferTooLarge)
        );
        assert_eq!(
            d.prepare(0x3FFB_0002, 1600, 42),
            Err(DmaRingError::InvalidAlignment)
        );
    }

    #[test]
    fn test_peek_received_prefers_sig_len_over_padded_descriptor_length() {
        let mut ring = WifiRxRing::<2, 256>::new();
        // JUSTIFICATION: Stack-pinned local test ring never moved.
        // SAFETY: `ring` stays at a fixed address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
            6,
            36,
            0xC4,
            &[1, 2, 3, 4, 5, 6, 0xEE, 0xEE],
        );

        let rx = ring.peek_received();
        assert!(matches!(rx, RxPop::Frame(_, _)));
        if let RxPop::Frame(ctrl, payload) = rx {
            assert_eq!(ctrl.sig_len, 6);
            assert_eq!(payload, &[1, 2, 3, 4, 5, 6]);
        }
    }

    #[test]
    fn test_peek_received_falls_back_to_descriptor_length_when_sig_len_is_zero() {
        let mut ring = WifiRxRing::<2, 256>::new();
        // JUSTIFICATION: Stack-pinned local test ring never moved.
        // SAFETY: `ring` stays at a fixed address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
            0,
            28 + 8,
            0xC4,
            &[1, 2, 3, 4, 5, 6, 7, 8],
        );

        let rx = ring.peek_received();
        assert!(matches!(rx, RxPop::Frame(_, _)));
        if let RxPop::Frame(_, payload) = rx {
            assert_eq!(payload, &[1, 2, 3, 4, 5, 6, 7, 8]);
        }
    }

    #[test]
    fn test_peek_received_caps_sig_len_to_dma_payload_len_not_full_desc_len() {
        let mut ring = WifiRxRing::<2, 256>::new();
        // JUSTIFICATION: Stack-pinned local test ring never moved.
        // SAFETY: `ring` stays at a fixed address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        // M-071: DMA wrote 36 bytes (28 rx_ctrl + 8 payload).
        // sig_len == 36 exceeds dma_payload_len (8) so it must fall back to 8.
        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
            36,
            36,
            0xC4,
            &[9; 8],
        );

        let rx = ring.peek_received();
        assert!(matches!(rx, RxPop::Frame(_, _)));
        if let RxPop::Frame(_, payload) = rx {
            assert_eq!(payload, &[9; 8]);
        }
    }

    #[test]
    fn test_peek_received_rejects_short_desc_len_and_missing_eof() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<2, 256>::new();
        // JUSTIFICATION: Stack-pinned local test ring never moved.
        // SAFETY: `ring` stays at a fixed address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        // Armed HW-owned ring reports Empty (distinct from Malformed).
        assert_eq!(ring.peek_received(), RxPop::Empty);

        // M-071/M-089: desc_len < RX_CTRL_LEN must return Malformed, not Empty.
        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
            0xFFF,
            0,
            0xC4,
            &[9; 8],
        );
        assert_eq!(ring.peek_received(), RxPop::Malformed);
        assert_eq!(ring.recycle_current(), Ok(0));

        // Real ESP32 Wi-Fi silicon leaves SOF_BIT == 0 and sets EOF_BIT == 1
        // (`has_data`) upon frame completion; this must be accepted as Frame.
        simulate_hw_rx(&ring, 1, WifiRxDmaDesc::EOF_BIT, 8, 36, 0xC4, &[7; 8]);
        assert!(matches!(
            ring.peek_received(),
            RxPop::Frame(_, payload) if payload == [7; 8]
        ));
        assert_eq!(ring.recycle_current(), Ok(1));

        // Missing EOF with OWNER_HW == 0 (malformed mock) must return
        // Malformed.
        simulate_hw_rx(&ring, 0, WifiRxDmaDesc::SOF_BIT, 8, 36, 0xC4, &[5; 8]);
        assert_eq!(ring.peek_received(), RxPop::Malformed);
        assert_eq!(ring.recycle_current(), Ok(0));
        assert_eq!(ring.peek_received(), RxPop::Empty);
    }

    #[test]
    fn test_peek_received_accepts_real_silicon_word0_and_recycles_to_armed() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<2, 1600>::new();
        // JUSTIFICATION: Stack-pinned local test ring never moved.
        // SAFETY: `ring` stays at a fixed address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        let expected_payload = [0xA5u8; 56];
        // JUSTIFICATION: Test harness simulates real ESP32 Wi-Fi RX silicon
        // DMA write where OWNER_HW (bit 31) stays 1, EOF_BIT (bit 30) is set
        // to 1 (`has_data`), and SOF_BIT (bit 29) stays 0.
        // SAFETY: `ring` is pinned on stack and single-threaded test owns it.
        unsafe {
            let b = &mut (*ring.buffers.get().cast::<DmaBuffer<1600>>()).0;
            let mut words = [0u32; 7];
            words[0] = u32::from(0xC4u8.wrapping_add(RX_CTRL_RSSI_OFFSET));
            words[6] = 56;
            for (w_idx, &val) in words.iter().enumerate() {
                let off = w_idx * 4;
                b[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
            b[RX_CTRL_LEN..RX_CTRL_LEN + 56].copy_from_slice(&expected_payload);

            let dptr = ring.desc_ptr(0);
            let silicon_word0 = 0xC000_0000 | (84 << 12) | (1600 & 0xFFF);
            assert_eq!(
                silicon_word0 & WifiRxDmaDesc::OWNER_HW,
                WifiRxDmaDesc::OWNER_HW
            );
            assert_eq!(
                silicon_word0 & WifiRxDmaDesc::EOF_BIT,
                WifiRxDmaDesc::EOF_BIT
            );
            assert_eq!(silicon_word0 & WifiRxDmaDesc::SOF_BIT, 0);
            dma_release_barrier();
            ptr::write_volatile(ptr::addr_of_mut!((*dptr).word0), silicon_word0);
        }

        let rx = ring.peek_received();
        assert!(matches!(rx, RxPop::Frame(_, _)));
        if let RxPop::Frame(ctrl, payload) = rx {
            assert_eq!(ctrl.rssi, -60);
            assert_eq!(ctrl.sig_len, 56);
            assert_eq!(payload, &expected_payload);
        }

        assert!(ring.raw_buffer(0).is_some());
        assert_eq!(ring.recycle_current(), Ok(0));
        assert_eq!(ring.head_index(), 1);

        let desc_opt = ring.desc(0);
        assert!(desc_opt.is_some());
        if let Some(recycled) = desc_opt {
            assert_eq!(recycled.word0, 0x8064_0640);
            assert_eq!(recycled.word0 & WifiRxDmaDesc::EOF_BIT, 0);
            assert!(recycled.is_owner_hw());
        }
        assert_eq!(ring.peek_received(), RxPop::Empty);
    }

    #[test]
    fn test_rx_ctrl_parse_slice_and_short_buffer() {
        let mut bytes = [0u8; RX_CTRL_LEN + 4];
        let words: [u32; 7] = [
            0x0000_8C00 | (0xC4 & 0xFF),
            0x8800_0087,
            0x0016_04A1,
            1_234_567,
            0xDEAD_BEEF, // w4 is unused and must be ignored
            0x8000_0000,
            0x0100_01F4,
        ];
        for (i, w) in words.iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }

        assert_eq!(
            WifiRxCtrl::parse_slice(&bytes[..RX_CTRL_LEN - 1]),
            Err(DmaRingError::BufferTooShort)
        );
        let ctrl = WifiRxCtrl::parse_slice(&bytes);
        assert_eq!(ctrl, Ok(WifiRxCtrl::parse(&words)));
    }

    #[test]
    fn test_tx_slot_try_buffer_slice_guards_in_flight_and_hw_owner() {
        let mut slot = WifiTxSlot::<256>::new();
        assert!(slot.try_buffer_slice().is_some());

        let payload = [0x11, 0x22, 0x33, 0x44];
        // JUSTIFICATION: Preparing local stack slot to test try_buffer_slice gating.
        // SAFETY: `slot` stays pinned on stack and no real DMA runs.
        assert!(unsafe { slot.tx_prepare(&payload) }.is_ok());
        assert!(slot.try_buffer_slice().is_none());
        // JUSTIFICATION: Verifying unsafe buffer_slice remains readable while DMA is quiescent in host test.
        // SAFETY: No hardware TX DMA runs in host unit tests.
        assert_eq!(&unsafe { slot.buffer_slice() }[..4], &payload);

        // JUSTIFICATION: Simulated TX completion in host unit test.
        // SAFETY: No hardware DMA is active in unit tests.
        unsafe {
            slot.mark_completed();
        }
        let slice = slot.try_buffer_slice();
        assert!(slice.is_some());
        if let Some(buf) = slice {
            assert_eq!(&buf[..4], &payload);
        }

        // Even with in_flight == false, OWNER_HW set in descriptor must deny access.
        if let Some(d) = slot.desc_mut() {
            d.ctrl = 0x8000_0000;
        }
        assert!(slot.try_buffer_slice().is_none());
    }

    #[test]
    fn test_rx_ring_recycle_unaligned_desc_len_rounds_up_safely() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<2, 256>::new();
        // JUSTIFICATION: Stack-pinned local test ring never moved.
        // SAFETY: `ring` stays at a fixed address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
            5,
            33,
            0xC4,
            &[0xAA; 16],
        );
        assert_eq!(ring.recycle_current(), Ok(0));

        // JUSTIFICATION: Verify 33-byte desc_len rounded up to 36-byte word boundary.
        // SAFETY: Single-threaded test inspection of recycled slot 0 buffer.
        unsafe {
            let b = &(*ring.buffers.get().cast::<DmaBuffer<256>>()).0;
            assert_eq!(&b[..36], &[0u8; 36]);
        }
    }

    #[test]
    fn test_pinned_arm_and_tx_prepare_work_under_miri() {
        let mut ring = WifiRxRing::<2, 256>::new();
        // JUSTIFICATION: Stack-pinned local test value never moved after Pin.
        // SAFETY: `ring` is shadowed and never moved before drop.
        let pinned_ring = unsafe { Pin::new_unchecked(&mut ring) };
        // SAFETY: Test-only pinned ring; no hardware DMA is active before drop.
        assert_eq!(unsafe { pinned_ring.arm_ring_pinned() }, Ok(()));

        let mut slot = WifiTxSlot::<256>::new();
        // JUSTIFICATION: Stack-pinned local test value never moved after Pin.
        // SAFETY: `slot` is shadowed and never moved before drop.
        let pinned_slot = unsafe { Pin::new_unchecked(&mut slot) };
        // SAFETY: Test-only pinned slot; no hardware DMA is active before drop.
        assert!(unsafe { pinned_slot.tx_prepare_pinned(&[1, 2, 3, 4]) }.is_ok());
    }

    #[test]
    fn test_tx_prepare_in_place_and_bounds() {
        let mut slot = WifiTxSlot::<64>::new();
        {
            let buf = slot.buffer_mut_slice().expect("sw owned");
            buf[..6].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
            buf[6..10].copy_from_slice(&[0xFF; 4]);
        }
        // JUSTIFICATION: Local test slot remains pinned on stack.
        // SAFETY: `slot` is never moved during simulated TX.
        let r_short = unsafe { slot.tx_prepare_in_place(0) };
        assert_eq!(r_short, Err(DmaRingError::BufferTooShort));
        // JUSTIFICATION: Local test slot remains pinned on stack.
        // SAFETY: `slot` is never moved during simulated TX.
        let r_large = unsafe { slot.tx_prepare_in_place(61) };
        assert_eq!(r_large, Err(DmaRingError::BufferTooLarge));
        // JUSTIFICATION: Local test slot remains pinned on stack.
        // SAFETY: `slot` is never moved during simulated TX.
        assert!(unsafe { slot.tx_prepare_in_place(6) }.is_ok());
        assert!(slot.is_in_flight());
        // JUSTIFICATION: Local test slot remains pinned on stack.
        // SAFETY: `slot` is never moved during simulated TX.
        let r_busy = unsafe { slot.tx_prepare_in_place(6) };
        assert_eq!(r_busy, Err(DmaRingError::TxBusy));
        // JUSTIFICATION: Simulated TX completion in host unit test.
        // SAFETY: No hardware DMA is active in unit tests.
        unsafe {
            slot.mark_completed();
        }
        let buf = slot.try_buffer_slice().expect("reclaimed");
        assert_eq!(&buf[..6], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(&buf[6..10], &[0, 0, 0, 0]);
        assert_eq!(slot.desc().payload_len(), 10);
    }

    #[test]
    fn test_rx_ring_wraparound_burst_and_full_overrun() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<4, 256>::new();
        // JUSTIFICATION: Stack-pinned local test ring never moved after arming.
        // SAFETY: `ring` stays at a fixed stack address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        // Advance consumer head to index 2 by delivering and recycling slots 0 and 1.
        for slot in 0..2usize {
            let tag = [0xA0 + slot as u8; 8];
            simulate_hw_rx(
                &ring,
                slot,
                WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
                8,
                (RX_CTRL_LEN + 8) as u32,
                0xC4,
                &tag,
            );
            assert!(matches!(ring.pop_received(), RxPop::Frame(_, p) if p == tag));
            assert_eq!(ring.recycle_current(), Ok(slot));
        }
        assert_eq!(ring.head_index(), 2);

        // Full N-slot wrap-around burst starting at head == 2: slots 2, 3, 0, 1.
        for step in 0..4usize {
            let slot = (2 + step) % 4;
            let payload = [0x10 + step as u8; 12];
            simulate_hw_rx(
                &ring,
                slot,
                WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
                12,
                (RX_CTRL_LEN + 12) as u32,
                0xC8,
                &payload,
            );
        }
        for step in 0..4usize {
            let expected_slot = (2 + step) % 4;
            let expected_payload = [0x10 + step as u8; 12];
            match ring.pop_received() {
                RxPop::Frame(ctrl, payload) => {
                    assert_eq!(ctrl.rssi, -56);
                    assert_eq!(payload, &expected_payload);
                }
                other => panic!("expected frame at wrap step {step}, got {other:?}"),
            }
            assert_eq!(ring.recycle_current(), Ok(expected_slot));
        }
        assert_eq!(ring.head_index(), 2);
        assert_eq!(ring.pop_received(), RxPop::Empty);
        assert_eq!(ring.recycle_current(), Err(DmaRingError::RingEmpty));

        // Full-ring overrun: hardware completes all N slots (with OWNER_HW | EOF_BIT
        // as on ESP32 RX silicon) before software drains any slot.
        for step in 0..4usize {
            let slot = (2 + step) % 4;
            let payload = [0x70 + step as u8; 10];
            simulate_hw_rx(
                &ring,
                slot,
                WifiRxDmaDesc::OWNER_HW | WifiRxDmaDesc::EOF_BIT,
                10,
                (RX_CTRL_LEN + 10) as u32,
                0xC4,
                &payload,
            );
            // Restore silicon OWNER_HW = 1 alongside EOF_BIT = 1.
            // JUSTIFICATION: Simulating ESP32 RX silicon descriptor state where
            // OWNER_HW stays 1 when EOF_BIT signals completion.
            // SAFETY: `slot < 4`, single-threaded test owns `ring`.
            unsafe {
                let dptr = ring.desc_ptr(slot);
                let cur = ptr::read_volatile(ptr::addr_of!((*dptr).word0));
                ptr::write_volatile(
                    ptr::addr_of_mut!((*dptr).word0),
                    cur | WifiRxDmaDesc::OWNER_HW,
                );
            }
        }
        // Zero free armed (EOF==0) slots remain; re-arming is rejected as RingBusy.
        for slot in 0..4usize {
            let desc = ring.desc(slot).expect("desc");
            assert!(desc.is_eof());
            assert!(desc.is_owner_hw());
        }
        // JUSTIFICATION: Testing re-arm rejection during full-ring overrun.
        // SAFETY: `ring` stays pinned in place.
        assert_eq!(unsafe { ring.arm_ring() }, Err(DmaRingError::RingBusy));

        // Draining all N frames returns every descriptor back to HW-armed state.
        for step in 0..4usize {
            let expected_slot = (2 + step) % 4;
            let expected_payload = [0x70 + step as u8; 10];
            assert!(matches!(
                ring.pop_received(),
                RxPop::Frame(_, p) if p == expected_payload
            ));
            assert_eq!(ring.recycle_current(), Ok(expected_slot));
            let recycled = ring.desc(expected_slot).expect("recycled desc");
            assert!(recycled.is_owner_hw());
            assert!(!recycled.is_eof());
        }
        assert_eq!(ring.head_index(), 2);
        assert_eq!(ring.pop_received(), RxPop::Empty);
    }

    #[test]
    fn test_recycle_current_scrub_flag_controls_zeroing() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring: WifiRxRing<2, 128> = WifiRxRing::new();
        // JUSTIFICATION: `ring` stays pinned in place for the duration of the test.
        // SAFETY: `arm_ring` initializes descriptor links to `ring`'s own buffers.
        unsafe {
            ring.arm_ring().expect("arm_ring");
        }

        // Slot 0: populate payload and recycle with `scrub = false`.
        let payload = [0xABu8; 16];
        let mut ctrl = [0u8; RX_CTRL_LEN];
        ctrl[0] = 0x5A;
        let total_len = RX_CTRL_LEN + payload.len();
        // JUSTIFICATION: Simulating hardware DMA completion on slot 0.
        // SAFETY: Slot 0 is valid (`0 < 2`) and test has exclusive access to `ring`.
        unsafe {
            let buf = &mut (*ring.buffers.get())[0].0;
            buf[..RX_CTRL_LEN].copy_from_slice(&ctrl);
            buf[RX_CTRL_LEN..total_len].copy_from_slice(&payload);
            let dptr = ring.desc_ptr(0);
            ptr::write_volatile(
                ptr::addr_of_mut!((*dptr).word0),
                WifiRxDmaDesc::EOF_BIT | ((total_len as u32) << 12) | 128,
            );
        }

        assert_eq!(ring.recycle_current_scrub(false), Ok(()));
        let desc0 = ring.desc(0).expect("desc0");
        assert!(desc0.is_owner_hw());
        assert!(!desc0.is_eof());
        // JUSTIFICATION: Inspecting buffer contents after non-scrubbed recycle.
        // SAFETY: Slot 0 is valid (`0 < 2`) and no hardware DMA is active.
        unsafe {
            let buf = &(*ring.buffers.get())[0].0;
            assert_eq!(buf[0], 0x5A);
            assert_eq!(&buf[RX_CTRL_LEN..total_len], &payload);
        }

        // Slot 1: populate payload and recycle with `scrub = true`.
        // JUSTIFICATION: Simulating hardware DMA completion on slot 1.
        // SAFETY: Slot 1 is valid (`1 < 2`) and test has exclusive access to `ring`.
        unsafe {
            let buf = &mut (*ring.buffers.get())[1].0;
            buf[..RX_CTRL_LEN].copy_from_slice(&ctrl);
            buf[RX_CTRL_LEN..total_len].copy_from_slice(&payload);
            let dptr = ring.desc_ptr(1);
            ptr::write_volatile(
                ptr::addr_of_mut!((*dptr).word0),
                WifiRxDmaDesc::EOF_BIT | ((total_len as u32) << 12) | 128,
            );
        }

        assert_eq!(ring.recycle_current_scrub(true), Ok(()));
        let desc1 = ring.desc(1).expect("desc1");
        assert!(desc1.is_owner_hw());
        assert!(!desc1.is_eof());
        // JUSTIFICATION: Inspecting buffer contents after scrubbed recycle.
        // SAFETY: Slot 1 is valid (`1 < 2`) and no hardware DMA is active.
        unsafe {
            let buf = &(*ring.buffers.get())[1].0;
            assert!(buf[..total_len].iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn test_tx_desc_prepare_with_flags_rejects_invalid_flag_bits() {
        let mut d = WifiTxDmaDesc::new();
        assert_eq!(
            d.prepare_with_flags(0x3FFB_0000, 64, 32, WifiTxDmaDesc::CTRL_FLAGS | 0x00FF, 0),
            Err(DmaRingError::InvalidFlags)
        );
        assert_eq!(
            d.prepare_with_flags(0x3FFB_0000, 64, 32, 1 << 24, 0),
            Err(DmaRingError::InvalidFlags)
        );
        assert_eq!(
            d.prepare_with_flags(
                0x3FFB_0000,
                64,
                32,
                WifiTxDmaDesc::OWNER_HW_BIT | WifiTxDmaDesc::SOSF_BIT,
                0x3FFB_0040
            ),
            Ok(())
        );
    }

    #[test]
    fn test_rx_ring_desc_mut_denied_when_armed_even_after_eof() {
        let mut ring = WifiRxRing::<2, 256>::new();
        // Unarmed ring allows mutable descriptor access.
        assert!(ring.desc_mut(0).is_some());
        assert!(ring.current_desc_mut().is_some());

        // JUSTIFICATION: Stack-pinned local test ring never moved.
        // SAFETY: `ring` stays at a fixed address for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::EOF_BIT,
            8,
            (RX_CTRL_LEN + 8) as u32,
            0xC4,
            &[0x11; 8],
        );
        // Even after hardware completion (`EOF_BIT == 1`), safe callers cannot
        // mutate raw `buf_ptr` / `next_desc` while the ring is armed.
        assert!(ring.desc_mut(0).is_none());
        assert!(ring.current_desc_mut().is_none());
    }

    #[test]
    fn test_tx_slot_is_ready_checks_owner_hw_when_not_in_flight() {
        let mut slot = WifiTxSlot::<256>::new();
        assert!(slot.is_ready());
        if let Some(d) = slot.desc_mut() {
            d.ctrl = WifiTxDmaDesc::OWNER_HW_BIT;
        }
        assert!(!slot.is_in_flight());
        assert!(!slot.is_ready());
    }

    #[test]
    fn test_tx_ring_slot_descs_and_addrs_with_valid_chain() {
        let mut ring = WifiTxRing::<5, 2>::new();
        assert!(ring.is_slot_ready(crate::regs::HwTxSlot::AcVo));
        // JUSTIFICATION: Stack-pinned local ring for unit test.
        // SAFETY: `ring` is not moved while prepared.
        let head_addr =
            unsafe { ring.prepare_chained(crate::regs::HwTxSlot::AcVo, &[0x08; 24], &[0xAA; 16]) }
                .expect("prepare_chained");
        let (addr0, addr1) = ring.slot_desc_addrs(crate::regs::HwTxSlot::AcVo);
        assert_eq!(head_addr, addr0);
        assert_ne!(addr0, addr1);
        let (d0, d1) = ring.slot_descs(crate::regs::HwTxSlot::AcVo);
        assert_eq!(d0.next_desc, addr1);
        assert_eq!(d1.next_desc, 0);
        assert!(!ring.is_slot_ready(crate::regs::HwTxSlot::AcVo));
        // JUSTIFICATION: Simulated TX completion in host unit test.
        // SAFETY: No hardware DMA is active.
        unsafe {
            ring.mark_slot_completed(crate::regs::HwTxSlot::AcVo);
        }
        assert!(ring.is_slot_ready(crate::regs::HwTxSlot::AcVo));
    }

    #[test]
    fn test_tx_ring_slot_descs_and_addrs_all_hw_slots() {
        let mut ring = WifiTxRing::<6, 3>::new();
        for slot in crate::regs::HwTxSlot::ALL {
            assert!(ring.is_slot_ready(slot));
            // JUSTIFICATION: Stack-pinned local ring for unit test.
            // SAFETY: `ring` is not moved while prepared.
            let head_addr = unsafe { ring.prepare_chained(slot, &[0x08; 24], &[0x5A; 16]) }
                .expect("prepare_chained");
            let (addr0, addr1) = ring.slot_desc_addrs(slot);
            assert_ne!(addr0, 0);
            assert_ne!(addr1, 0);
            assert_eq!(addr0 & 0x3, 0);
            assert_eq!(addr1 & 0x3, 0);
            assert_eq!(head_addr, addr0);
            let (d0, d1) = ring.slot_descs(slot);
            assert_eq!(d0.next_desc, addr1);
            assert_eq!(d1.next_desc, 0);
            // JUSTIFICATION: Simulated TX completion in host unit test.
            // SAFETY: No hardware DMA is active.
            unsafe {
                ring.mark_slot_completed(slot);
            }
            assert!(ring.is_slot_ready(slot));
        }
    }

    #[test]
    fn test_wifi_dma_buffers_size_and_init_in_place() {
        assert!(
            core::mem::size_of::<WifiDmaBuffers>() <= 28_672,
            "WifiDmaBuffers must fit in <= 28 KiB internal SRAM, got {} B",
            core::mem::size_of::<WifiDmaBuffers>()
        );
        assert!(core::mem::align_of::<WifiDmaBuffers>() >= 4);

        let mut slot = core::mem::MaybeUninit::<WifiDmaBuffers>::uninit();
        let dma = WifiDmaBuffers::init_in_place(&mut slot);
        assert!(!dma.rx_ring().is_armed());
        assert!(!dma.tx_slot().is_in_flight());
        assert_ne!(dma.rx_ring().base_desc_addr(), 0);
        assert_ne!(dma.tx_slot().desc_addr(), 0);
    }

    #[test]
    fn test_rx_ring_null_terminated_tail_and_append_order() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring: WifiRxRing<DEFAULT_RX_SLOTS, 1600> = WifiRxRing::new();
        // JUSTIFICATION: Fixed local test ring remains at a stable stack address.
        // SAFETY: `ring` is not moved or dropped while armed in this host unit test.
        unsafe {
            ring.arm_ring().expect("arm_ring");
        }
        let last = DEFAULT_RX_SLOTS - 1;
        for i in 0..last {
            assert_ne!(ring.desc(i).expect("desc").next_desc, 0);
        }
        assert_eq!(ring.desc(last).expect("desc last").next_desc, 0);

        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::SOF_BIT | WifiRxDmaDesc::EOF_BIT,
            4,
            32,
            0xC4,
            &[0x08, 0x00, 0x12, 0x34],
        );
        ring.recycle_current_scrub(true).expect("recycle slot 0");
        assert_eq!(ring.desc(0).expect("desc 0").next_desc, 0);
        assert_eq!(
            ring.desc(last).expect("desc last").next_desc,
            ring.base_desc_addr()
        );
    }

    #[test]
    fn test_rx_ring_disarm_clears_descriptors_and_allows_rearm() {
        let mut ring: WifiRxRing<DEFAULT_RX_SLOTS, 1600> = WifiRxRing::new();
        // JUSTIFICATION: Fixed local test ring remains at a stable stack address.
        // SAFETY: `ring` is not moved or dropped while armed in this host unit test.
        unsafe {
            ring.arm_ring().expect("arm_ring");
        }
        simulate_hw_rx(
            &ring,
            0,
            WifiRxDmaDesc::EOF_BIT,
            4,
            32,
            0xC4,
            &[0x08, 0x00, 0x12, 0x34],
        );
        assert!(ring.is_armed());
        assert!(ring.desc(0).expect("desc 0").is_eof());
        assert_ne!(ring.desc(0).expect("desc 0").next_desc, 0);

        // JUSTIFICATION: No hardware DMA is active in this host unit test.
        // SAFETY: Test owns `ring` exclusively with no concurrent DMA access.
        unsafe {
            ring.disarm();
        }
        assert!(!ring.is_armed());
        for i in 0..DEFAULT_RX_SLOTS {
            let d = ring.desc(i).expect("desc");
            assert!(!d.is_owner_hw(), "desc {i} OWNER_HW must be cleared");
            assert!(!d.is_eof(), "desc {i} EOF_BIT must be cleared");
            assert_eq!(d.next_desc, 0, "desc {i} next_desc must be cleared");
        }

        // JUSTIFICATION: Fixed local test ring remains at a stable stack address.
        // SAFETY: `ring` is not moved or dropped while armed in this host unit test.
        unsafe {
            ring.arm_ring().expect("re-arm after disarm");
        }
        assert!(ring.is_armed());
        assert!(ring.desc(0).expect("desc 0").is_owner_hw());
    }

    #[test]
    fn test_recycle_skipped_non_eof_head_scrubs_ctrl_and_rechecks_toctou() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<DEFAULT_RX_SLOTS, 1600>::new();
        if let Some(buf0) = ring.raw_buffer_mut(0) {
            buf0[..RX_CTRL_LEN].fill(0xA5);
        }
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));

        // Leave slot 0 empty (`EOF_BIT == 0`) with dirty `rx_ctrl` bytes while slot 1 has `EOF_BIT == 1`.
        ring.test_inject_hw_rx_frame(1, 32, &[0x08u8; 32]);

        let head_addr = ring.head_desc_addr();
        let mut calls = 0usize;
        // Simulate TOCTOU race: first read is downstream, second read (under lock) catches up to `head_addr`.
        let raced = ring
            .recycle_skipped_non_eof_head(|| {
                calls += 1;
                if calls == 1 {
                    0x3FF0_0000
                } else {
                    head_addr
                }
            })
            .expect("recheck should succeed");
        assert!(
            !raced,
            "Recycling must abort when rx_next_dscr equals curr_addr on lock re-check"
        );
        assert_eq!(ring.head_index(), 0);
        assert_ne!(ring.desc(0).expect("desc 0").next_desc, 0);

        // Now allow recycling to proceed with `rx_next_dscr != curr_addr` and verify `RX_CTRL_LEN` scrub.
        let recycled = ring
            .recycle_skipped_non_eof_head(|| 0x3FF0_0000)
            .expect("recycle should succeed");
        assert!(recycled);
        assert_eq!(ring.head_index(), 1);
        assert_eq!(ring.desc(0).expect("desc 0").next_desc, 0);
        // SAFETY: Test owns `ring` exclusively with no concurrent DMA access.
        unsafe {
            ring.disarm();
        }
        let buf0 = ring.raw_buffer_mut(0).expect("buf0");
        assert!(
            buf0[..RX_CTRL_LEN].iter().all(|&b| b == 0),
            "RX_CTRL_LEN bytes of recycled skipped head must be scrubbed to zero"
        );
    }

    /// Builds a protected QoS data MPDU without MIC and FCS.
    fn aggregate_mpdu(seq: u8, len: usize) -> Vec<u8> {
        let mut mpdu: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(seq)).collect();
        mpdu[0] = 0x88;
        mpdu[1] = 0x42;
        mpdu[22] = seq;
        mpdu
    }

    /// Pops every frame that is ready and keeps those with a good `rx_state`.
    fn drain_good<const N: usize, const B: usize>(
        ring: &mut WifiRxRing<N, B>,
    ) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        for _ in 0..4 * N {
            match ring.pop_received() {
                RxPop::Empty => break,
                RxPop::Malformed => {}
                RxPop::Frame(ctrl, payload) => {
                    if ctrl.rx_state == 0 {
                        out.push((ctrl.sig_len, payload.to_vec()));
                    }
                }
            }
            assert_eq!(ring.recycle_current_scrub(true), Ok(()));
        }
        out
    }

    fn assert_mpdus(got: &[(u16, Vec<u8>)], want: &[Vec<u8>]) {
        assert_eq!(got.len(), want.len(), "each MPDU must arrive once");
        for ((sig_len, payload), mpdu) in got.iter().zip(want) {
            assert_eq!(usize::from(*sig_len), mpdu.len() + 12);
            assert_eq!(&payload[..mpdu.len()], &mpdu[..]);
        }
    }

    /// Silicon measurement of 2026-12-25: with a BlockAck session, only the
    /// first MPDU of each received A-MPDU arrived, and the peer did not send
    /// the others again because the hardware had acknowledged them.
    #[test]
    fn test_aggregate_in_one_buffer_gives_every_mpdu() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<4, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        let mpdus: Vec<_> = (1u8..=5)
            .map(|n| aggregate_mpdu(n, 90 + usize::from(n)))
            .collect();
        let parts: Vec<_> = mpdus.iter().map(|m| (&m[..], 0u8)).collect();
        assert_eq!(ring.test_inject_hw_aggregate(0, &parts), 1);

        assert_mpdus(&drain_good(&mut ring), &mpdus);
        assert_eq!(ring.head_index(), 1, "the buffer returns to the hardware");
        assert_eq!(ring.pop_received(), RxPop::Empty);
    }

    /// A full-size burst fills more than one buffer, and an MPDU can start in
    /// one buffer and end in the next one.
    #[test]
    fn test_aggregate_chain_joins_mpdus_across_buffers() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        for len in [700usize, 1000, 1396, 1534, 1564, 1568] {
            let mut ring = WifiRxRing::<16, 1600>::new();
            // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
            // SAFETY: `ring` stays pinned on stack for the test lifetime.
            assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
            // Three rounds make the chain also cross the end of the ring.
            for round in 0u8..3 {
                let mpdus: Vec<_> = (1u8..=8)
                    .map(|n| aggregate_mpdu(n + 8 * round, len))
                    .collect();
                let parts: Vec<_> = mpdus.iter().map(|m| (&m[..], 0u8)).collect();
                let head = ring.head_index();
                let slots = ring.test_inject_hw_aggregate(head, &parts);
                assert!(slots > 1);

                assert_mpdus(&drain_good(&mut ring), &mpdus);
                assert_eq!(ring.head_index(), (head + slots) % 16);
                assert_eq!(ring.pop_received(), RxPop::Empty);
            }
        }
    }

    #[test]
    fn test_aggregate_keeps_good_mpdus_around_a_damaged_one() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut ring = WifiRxRing::<4, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: `ring` stays pinned on stack for the test lifetime.
        assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
        let mpdus: Vec<_> = (1u8..=3).map(|n| aggregate_mpdu(n, 101)).collect();
        let parts = [(&mpdus[0][..], 0u8), (&mpdus[1][..], 1), (&mpdus[2][..], 0)];
        let _ = ring.test_inject_hw_aggregate(0, &parts);

        let want = [mpdus[0].clone(), mpdus[2].clone()];
        assert_mpdus(&drain_good(&mut ring), &want);
    }

    /// A damaged length word must not stop the ring or give stale bytes.
    #[test]
    fn test_aggregate_with_bad_length_word_drops_the_rest_only() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        for bad in [0u32, 5, 0xFFF] {
            let mut ring = WifiRxRing::<8, 1600>::new();
            // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
            // SAFETY: `ring` stays pinned on stack for the test lifetime.
            assert_eq!(unsafe { ring.arm_ring() }, Ok(()));
            let mpdus: Vec<_> = (1u8..=4).map(|n| aggregate_mpdu(n, 1000)).collect();
            let parts: Vec<_> = mpdus.iter().map(|m| (&m[..], 0u8)).collect();
            let slots = ring.test_inject_hw_aggregate(0, &parts);
            let next = aggregate_mpdu(9, 100);
            let _ = ring.test_inject_hw_aggregate(slots, &[(&next, 0)]);
            // The second MPDU starts after the header, one word, and 1000 bytes.
            // JUSTIFICATION: The test damages one simulated DMA word.
            // SAFETY: The offset is inside slot 0 and the ring has one owner.
            unsafe {
                let base = ring.buffers.get().cast::<u32>();
                ptr::write_volatile(base.add((24 + 4 + 1000) / 4), bad);
            }

            let want = [mpdus[0].clone(), next];
            assert_mpdus(&drain_good(&mut ring), &want);
        }
    }

    #[test]
    fn test_ampdu_chain_pool_links_eight_subframes_and_bounds() {
        let mut slot = core::mem::MaybeUninit::<AmpduChainPool<8>>::uninit();
        let pool = AmpduChainPool::init_in_place(&mut slot);
        let mut frames = [[0u8; 64]; 8];
        for (i, frame) in frames.iter_mut().enumerate() {
            frame[0] = 0x88;
            frame[1] = 0x01;
            let seq = (10u16 + i as u16) << 4;
            frame[22..24].copy_from_slice(&seq.to_le_bytes());
            frame[24..].fill(i as u8);
        }
        let slices: [&[u8]; 8] = core::array::from_fn(|i| frames[i].as_slice());

        // Reject fewer than 2 subframes.
        assert_eq!(
            // JUSTIFICATION: Host test validates error path without arming DMA.
            // SAFETY: Host test pool stays pinned for the duration of this call.
            unsafe { pool.tx_prepare_chain(&slices[..1], 0) },
            Err(DmaRingError::BufferTooShort)
        );
        // Reject oversized MPDU (> 1592 B + 4 delim + 4 FCS = 1600 B).
        let big = [0x88u8; 1593];
        assert_eq!(
            // JUSTIFICATION: Host test validates error path without arming DMA.
            // SAFETY: Host test pool stays pinned for the duration of this call.
            unsafe { pool.tx_prepare_chain(&[slices[0], &big], 0) },
            Err(DmaRingError::BufferTooLarge)
        );

        // Prepare an 8-subframe chain and check descriptor flags, links, pointers, and payload.
        // JUSTIFICATION: Host test exercises 8-subframe A-MPDU descriptor setup.
        // SAFETY: Host test pool stays pinned and idle until `mark_completed()`.
        let (desc0_addr, first_mpdu_len, total_len) =
            unsafe { pool.tx_prepare_chain(&slices, 2) }.expect("8-subframe chain");
        assert!(pool.is_in_flight());
        assert_eq!(desc0_addr & 3, 0);
        assert_eq!(desc0_addr, pool.entries[0].desc.get() as usize as u32);
        assert_eq!(first_mpdu_len, 64);
        // Seven intermediate subframes add `2 * 4` empty-delimiter padding bytes each
        // (`libpp.a::ppCalTxAMPDULength`); the final subframe excludes trailing empty delimiters.
        assert_eq!(total_len, 7 * (4 + 64 + 4 + 2 * 4) + (4 + 64 + 4));

        for (i, frame) in frames.iter().enumerate() {
            // JUSTIFICATION: Host test inspects descriptors after preparation.
            // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
            let desc = unsafe { ptr::read_volatile(pool.entries[i].desc.get()) };
            assert_eq!(desc.buf_ptr & 3, 0);
            assert_eq!(desc.buf_ptr, pool.entries[i].buffer.get() as usize as u32);
            assert_eq!(desc.ctrl & 0x0FFF, 72);
            assert_eq!((desc.ctrl >> 12) & 0x0FFF, 72);
            assert_ne!(desc.ctrl & WifiTxDmaDesc::OWNER_HW_BIT, 0);
            assert_ne!(desc.ctrl & WifiTxDmaDesc::SOSF_BIT, 0);
            if i == 7 {
                assert_ne!(desc.ctrl & WifiTxDmaDesc::EOF_BIT, 0);
                assert_eq!(desc.next_desc, 0);
            } else {
                assert_eq!(desc.ctrl & WifiTxDmaDesc::EOF_BIT, 0);
                assert_eq!(
                    desc.next_desc,
                    pool.entries[i + 1].desc.get() as usize as u32
                );
            }
            // JUSTIFICATION: Host test verifies delimiter, MPDU payload, and zero FCS bytes.
            // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
            let buf = unsafe { (*pool.entries[i].buffer.get()).as_slice() };
            let delim = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            assert_eq!(delim & 0x0FFF, 68);
            assert_eq!((delim >> 12) & 0x7F, 2);
            assert_eq!((delim >> 24) as u8, (10 + i) as u8);
            assert_eq!(&buf[4..68], frame.as_slice());
            assert_eq!(&buf[68..72], &[0u8; 4]);
        }

        // Reject re-preparation while active descriptors still hold OWNER_HW_BIT.
        assert_eq!(
            // JUSTIFICATION: Host test verifies TxBusy rejection while in flight.
            // SAFETY: Host test pool stays pinned for the duration of this call.
            unsafe { pool.tx_prepare_chain(&slices[..2], 0) },
            Err(DmaRingError::TxBusy)
        );

        // JUSTIFICATION: Host test simulates DMA completion on single-threaded pool.
        // SAFETY: Host test confirms no hardware DMA owns `pool`.
        unsafe { pool.mark_completed() };
        assert!(!pool.is_in_flight());
        for i in 0..8 {
            // JUSTIFICATION: Host test verifies OWNER_HW_BIT cleared across all entries.
            // SAFETY: Host test exclusively owns `pool`.
            let desc = unsafe { ptr::read_volatile(pool.entries[i].desc.get()) };
            assert_eq!(desc.ctrl & WifiTxDmaDesc::OWNER_HW_BIT, 0);
        }
    }

    #[test]
    fn test_ampdu_chain_pool_errors_odd_padding_and_partial_reclaim() {
        let mut slot = core::mem::MaybeUninit::<AmpduChainPool<8>>::uninit();
        let pool = AmpduChainPool::init_in_place(&mut slot);
        let mut odd = [0x5Au8; 65];
        odd[0] = 0x88;
        odd[1] = 0x01;
        let seq = 20u16 << 4;
        odd[22..24].copy_from_slice(&seq.to_le_bytes());

        // Reject cnt > N.
        let nine: [&[u8]; 9] = [odd.as_slice(); 9];
        assert_eq!(
            // JUSTIFICATION: Host test validates cnt > N error path.
            // SAFETY: Host test pool stays pinned for the duration of this call.
            unsafe { pool.tx_prepare_chain(&nine, 0) },
            Err(DmaRingError::BufferTooLarge)
        );

        // Reject empty_delims > 0x7F without arming descriptors or mutating buffers.
        assert_eq!(
            // JUSTIFICATION: Host test validates empty_delims > 0x7F rejection.
            // SAFETY: Host test pool stays pinned for the duration of this call.
            unsafe { pool.tx_prepare_chain(&[odd.as_slice(), odd.as_slice()], 0x80) },
            Err(DmaRingError::BufferTooLarge)
        );
        assert!(!pool.is_in_flight());

        // Reject empty MPDU in non-first position without mutating entries[0].
        assert_eq!(
            // JUSTIFICATION: Host test validates empty MPDU rejection.
            // SAFETY: Host test pool stays pinned for the duration of this call.
            unsafe { pool.tx_prepare_chain(&[odd.as_slice(), &[]], 0) },
            Err(DmaRingError::BufferTooShort)
        );
        // JUSTIFICATION: Host test checks entries[0] buffer remained zeroed.
        // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
        let buf0_after_err = unsafe { (*pool.entries[0].buffer.get()).as_slice() };
        assert!(buf0_after_err[..73].iter().all(|&b| b == 0));

        // Reject idle pool when a non-zero entry retains OWNER_HW_BIT.
        // JUSTIFICATION: Host test simulates stale OWNER_HW_BIT on entry 1.
        // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
        unsafe {
            let d1 = pool.entries[1].desc.get();
            ptr::write_volatile(ptr::addr_of_mut!((*d1).ctrl), WifiTxDmaDesc::OWNER_HW_BIT);
        }
        assert_eq!(
            // JUSTIFICATION: Host test verifies idle check covers all entries.
            // SAFETY: Host test pool stays pinned for the duration of this call.
            unsafe { pool.tx_prepare_chain(&[odd.as_slice(), odd.as_slice()], 0) },
            Err(DmaRingError::TxBusy)
        );
        // JUSTIFICATION: Host test clears simulated stale OWNER_HW_BIT on entry 1.
        // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
        unsafe {
            let d1 = pool.entries[1].desc.get();
            ptr::write_volatile(ptr::addr_of_mut!((*d1).ctrl), 0);
        }

        // Verify odd-length MPDU padding and partial-chain (3-subframe) mark_completed().
        let subframes = [odd.as_slice(), odd.as_slice(), odd.as_slice()];
        // JUSTIFICATION: Host test exercises 3-subframe odd-length chain setup.
        // SAFETY: Host test pool stays pinned and idle until `mark_completed()`.
        let (desc0_addr, first_mpdu_len, total_len) =
            unsafe { pool.tx_prepare_chain(&subframes, 0) }.expect("3-subframe odd chain");
        assert_eq!(desc0_addr & 3, 0);
        assert_eq!(first_mpdu_len, 65);
        // Intermediate subframes (4 + 65 + 4 = 73 B) pad to 76 B; final subframe stays 73 B.
        assert_eq!(total_len, 76 + 76 + 73);
        for i in 0..3 {
            // JUSTIFICATION: Host test verifies odd-length descriptor and buffer layout.
            // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
            let desc = unsafe { ptr::read_volatile(pool.entries[i].desc.get()) };
            assert_eq!(desc.ctrl & 0x0FFF, 73);
            assert_eq!((desc.ctrl >> 12) & 0x0FFF, 73);
            assert_eq!(desc.buf_ptr, pool.entries[i].buffer.get() as usize as u32);
            // JUSTIFICATION: Host test verifies odd-length delimiter, payload, and FCS.
            // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
            let buf = unsafe { (*pool.entries[i].buffer.get()).as_slice() };
            let delim = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            assert_eq!(delim & 0x0FFF, 69);
            assert_eq!(&buf[4..69], odd.as_slice());
            assert_eq!(&buf[69..73], &[0u8; 4]);
        }

        // JUSTIFICATION: Host test simulates DMA completion for partial 3-subframe chain.
        // SAFETY: Host test confirms no hardware DMA owns `pool`.
        unsafe { pool.mark_completed() };
        assert!(!pool.is_in_flight());
        for i in 0..8 {
            // JUSTIFICATION: Host test checks all entries remain SW-owned after partial reclaim.
            // SAFETY: Host test exclusively owns `pool`.
            let desc = unsafe { ptr::read_volatile(pool.entries[i].desc.get()) };
            assert_eq!(desc.ctrl & WifiTxDmaDesc::OWNER_HW_BIT, 0);
        }
    }

    #[test]
    fn test_ampdu_chain_empty_delims_matches_libpp_length() {
        let mut slot = core::mem::MaybeUninit::<AmpduChainPool<8>>::uninit();
        let pool = AmpduChainPool::init_in_place(&mut slot);
        let mut odd = [0x5Au8; 65];
        odd[0] = 0x88;
        odd[1] = 0x01;
        let seq = 20u16 << 4;
        odd[22..24].copy_from_slice(&seq.to_le_bytes());

        let subframes = [odd.as_slice(), odd.as_slice(), odd.as_slice()];
        // `libpp.a::ppCalTxAMPDULength`: intermediate subframes include
        // `roundup4(f_len) + 4 * (empty_delims + 1)`; final subframe excludes
        // `pad4(last) + 4 * empty_delims` via `ppEmptyDelimiterLength`.
        // JUSTIFICATION: Host test verifies non-zero empty_delims total_ampdu_len formula.
        // SAFETY: Host test pool stays pinned and idle until `mark_completed()`.
        let (_desc0_addr, first_mpdu_len, total_len) =
            unsafe { pool.tx_prepare_chain(&subframes, 17) }.expect("3-subframe delim17 chain");
        assert_eq!(first_mpdu_len, 65);
        assert_eq!(total_len, (76 + 17 * 4) + (76 + 17 * 4) + 73);
        for i in 0..3 {
            // JUSTIFICATION: Host test checks delimiter empty_delims field across all entries.
            // SAFETY: Host test exclusively owns `pool` with no hardware DMA running.
            let buf = unsafe { (*pool.entries[i].buffer.get()).as_slice() };
            let delim = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            assert_eq!((delim >> 12) & 0x7F, 17);
        }
        // JUSTIFICATION: Host test simulates DMA completion on single-threaded pool.
        // SAFETY: Host test confirms no hardware DMA owns `pool`.
        unsafe { pool.mark_completed() };
    }

    #[test]
    fn test_recycle_current_scrub_returns_ring_busy_on_lock_contention() {
        let _phy_guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut contend_ring = WifiRxRing::<2, 64>::new();
        // JUSTIFICATION: Host test arms a local single-threaded mock RX ring.
        // SAFETY: No hardware DMA is running in host unit tests.
        unsafe { contend_ring.arm_ring() }.expect("arm contend ring");
        simulate_hw_rx(
            &contend_ring,
            0,
            WifiRxDmaDesc::OWNER_HW | WifiRxDmaDesc::EOF_BIT,
            12,
            40,
            1,
            &[0xA5u8; 12],
        );
        let word0_before = contend_ring.read_desc_word0(0);
        let contended =
            crate::phy_bridge::with_mmio_rmw_lock(|| contend_ring.recycle_current_scrub(true));
        assert_eq!(contended, Err(DmaRingError::RingBusy));
        assert_eq!(contend_ring.head_index(), 0);
        assert_eq!(contend_ring.tail, 1);
        assert_eq!(contend_ring.read_desc_word0(0), word0_before);
        // JUSTIFICATION: Host test verifies buffer byte was not scrubbed on contention.
        // SAFETY: Test owns `contend_ring` exclusively with no hardware DMA running.
        let b0 = unsafe { (*contend_ring.buffers.get().cast::<DmaBuffer<64>>()).0 };
        assert_eq!(b0[RX_CTRL_LEN], 0xA5);
        // JUSTIFICATION: Host test disarms the local mock RX ring before drop.
        // SAFETY: Test owns `contend_ring` exclusively with no hardware DMA running.
        unsafe {
            contend_ring.disarm();
        }
    }
}
