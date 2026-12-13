//! Deterministic 32-byte camera settings persistence codec and
//! `#![no_std]` [`CameraSettingsStore`] abstraction (`esp_camera_save_to_nvs` /
//! `esp_camera_load_from_nvs` in `driver/esp_camera.c`).

#![forbid(unsafe_code)]

use esp32_cam_types::{CameraError, CameraStatus, FrameSize, GainCeiling, PixelFormat};

/// Fixed wire size in bytes for a CRC32-protected [`SavedCameraSettings`]
/// record (`28`-byte payload + `4`-byte IEEE CRC32).
pub const SAVED_CAMERA_SETTINGS_BYTES: usize = 32;

/// Maximum ASCII byte length of a [`CameraSettingsStore`] namespace key.
pub const MAX_NAMESPACE_BYTES: usize = 32;

const SETTINGS_FORMAT_VERSION: u8 = 1;
const PAYLOAD_BYTES: usize = 28;
const RESERVED_START: usize = 18;
const RESERVED_FLAG_BIT: u16 = 1 << 15;

#[inline]
fn ensure_store(condition: bool, error: CameraError) -> Result<(), CameraError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Computes standard reflected IEEE 802.3 CRC32 over the 28-byte settings
/// payload.
fn crc32_ieee(data: &[u8; PAYLOAD_BYTES]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8usize {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn validate_namespace(namespace: &str) -> Result<&[u8], CameraError> {
    let bytes = namespace.as_bytes();
    ensure_store(!bytes.is_empty(), CameraError::InvalidArg)?;
    ensure_store(bytes.len() <= MAX_NAMESPACE_BYTES, CameraError::InvalidArg)?;
    ensure_store(namespace.is_ascii(), CameraError::InvalidArg)?;
    ensure_store(!bytes.contains(&0), CameraError::InvalidArg)?;
    Ok(bytes)
}

fn decode_status(
    buf: &[u8; SAVED_CAMERA_SETTINGS_BYTES],
    framesize: FrameSize,
    flags: u16,
) -> Result<CameraStatus, CameraError> {
    ensure_store(
        buf[3] <= CameraStatus::MAX_QUALITY,
        CameraError::CorruptedFrame,
    )?;
    ensure_store(
        buf[9] <= CameraStatus::MAX_SPECIAL_EFFECT,
        CameraError::CorruptedFrame,
    )?;
    ensure_store(
        buf[10] <= CameraStatus::MAX_WB_MODE,
        CameraError::CorruptedFrame,
    )?;
    ensure_store(
        GainCeiling::from_u8(buf[15]).is_some(),
        CameraError::CorruptedFrame,
    )?;

    Ok(CameraStatus {
        framesize,
        scale: (flags & (1 << 0)) != 0,
        binning: (flags & (1 << 1)) != 0,
        quality: buf[3],
        brightness: i8::from_ne_bytes([buf[4]]),
        contrast: i8::from_ne_bytes([buf[5]]),
        saturation: i8::from_ne_bytes([buf[6]]),
        sharpness: i8::from_ne_bytes([buf[7]]),
        denoise: buf[8],
        special_effect: buf[9],
        wb_mode: buf[10],
        awb: (flags & (1 << 2)) != 0,
        awb_gain: (flags & (1 << 3)) != 0,
        aec: (flags & (1 << 4)) != 0,
        aec2: (flags & (1 << 5)) != 0,
        ae_level: i8::from_ne_bytes([buf[11]]),
        aec_value: u16::from_le_bytes([buf[12], buf[13]]),
        agc: (flags & (1 << 6)) != 0,
        agc_gain: buf[14],
        gainceiling: buf[15],
        bpc: (flags & (1 << 7)) != 0,
        wpc: (flags & (1 << 8)) != 0,
        raw_gma: (flags & (1 << 9)) != 0,
        lenc: (flags & (1 << 10)) != 0,
        hmirror: (flags & (1 << 11)) != 0,
        vflip: (flags & (1 << 12)) != 0,
        dcw: (flags & (1 << 13)) != 0,
        colorbar: (flags & (1 << 14)) != 0,
    })
}

/// Persisted camera state record (`esp_camera_save_to_nvs` /
/// `esp_camera_load_from_nvs` in `driver/esp_camera.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedCameraSettings {
    pub status: CameraStatus,
    pub pixformat: PixelFormat,
}

impl SavedCameraSettings {
    /// Serializes this record into a deterministic 32-byte layout protected by
    /// a trailing 4-byte IEEE CRC32.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SAVED_CAMERA_SETTINGS_BYTES] {
        let st = self.status;
        let flags: u16 = u16::from(st.scale)
            | (u16::from(st.binning) << 1)
            | (u16::from(st.awb) << 2)
            | (u16::from(st.awb_gain) << 3)
            | (u16::from(st.aec) << 4)
            | (u16::from(st.aec2) << 5)
            | (u16::from(st.agc) << 6)
            | (u16::from(st.bpc) << 7)
            | (u16::from(st.wpc) << 8)
            | (u16::from(st.raw_gma) << 9)
            | (u16::from(st.lenc) << 10)
            | (u16::from(st.hmirror) << 11)
            | (u16::from(st.vflip) << 12)
            | (u16::from(st.dcw) << 13)
            | (u16::from(st.colorbar) << 14);
        let aec = st.aec_value.to_le_bytes();
        let fl = flags.to_le_bytes();
        let payload: [u8; PAYLOAD_BYTES] = [
            SETTINGS_FORMAT_VERSION,
            self.pixformat.as_u8(),
            st.framesize.as_u8(),
            st.quality,
            st.brightness.to_ne_bytes()[0],
            st.contrast.to_ne_bytes()[0],
            st.saturation.to_ne_bytes()[0],
            st.sharpness.to_ne_bytes()[0],
            st.denoise,
            st.special_effect,
            st.wb_mode,
            st.ae_level.to_ne_bytes()[0],
            aec[0],
            aec[1],
            st.agc_gain,
            st.gainceiling,
            fl[0],
            fl[1],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let crc = crc32_ieee(&payload).to_le_bytes();
        let mut out = [0u8; SAVED_CAMERA_SETTINGS_BYTES];
        out[..PAYLOAD_BYTES].copy_from_slice(&payload);
        out[PAYLOAD_BYTES..].copy_from_slice(&crc);
        out
    }

    /// Validates version, enum discriminants, reserved bytes, and IEEE CRC32,
    /// returning [`CameraError::CorruptedFrame`] on any mismatch.
    pub fn from_bytes(buf: &[u8; SAVED_CAMERA_SETTINGS_BYTES]) -> Result<Self, CameraError> {
        let mut payload = [0u8; PAYLOAD_BYTES];
        payload.copy_from_slice(&buf[..PAYLOAD_BYTES]);
        let stored_crc = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
        ensure_store(
            buf[0] == SETTINGS_FORMAT_VERSION,
            CameraError::CorruptedFrame,
        )?;
        ensure_store(
            crc32_ieee(&payload) == stored_crc,
            CameraError::CorruptedFrame,
        )?;

        let pixformat_opt = PixelFormat::from_u8(buf[1]);
        ensure_store(pixformat_opt.is_some(), CameraError::CorruptedFrame)?;
        let framesize_opt = FrameSize::from_u8(buf[2]);
        ensure_store(framesize_opt.is_some(), CameraError::CorruptedFrame)?;

        let flags = u16::from_le_bytes([buf[16], buf[17]]);
        ensure_store(
            (flags & RESERVED_FLAG_BIT) == 0,
            CameraError::CorruptedFrame,
        )?;

        let mut reserved_zero = true;
        for &byte in &payload[RESERVED_START..] {
            if byte != 0 {
                reserved_zero = false;
            }
        }
        ensure_store(reserved_zero, CameraError::CorruptedFrame)?;

        let Some(pixformat) = pixformat_opt else {
            return Err(CameraError::CorruptedFrame);
        };
        let Some(framesize) = framesize_opt else {
            return Err(CameraError::CorruptedFrame);
        };
        let status = decode_status(buf, framesize, flags)?;
        Ok(Self { status, pixformat })
    }
}

/// Hardware-agnostic persistence backend for [`SavedCameraSettings`]
/// (replacing ESP-IDF NVS handles in `esp_camera_save_to_nvs` /
/// `esp_camera_load_from_nvs`).
pub trait CameraSettingsStore {
    /// Persists `settings` under `namespace`.
    fn save(&mut self, namespace: &str, settings: &SavedCameraSettings) -> Result<(), CameraError>;

    /// Loads previously persisted settings from `namespace`.
    fn load(&self, namespace: &str) -> Result<SavedCameraSettings, CameraError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SettingsSlot {
    occupied: bool,
    ns_len: usize,
    namespace: [u8; MAX_NAMESPACE_BYTES],
    encoded: [u8; SAVED_CAMERA_SETTINGS_BYTES],
}

impl SettingsSlot {
    const EMPTY: Self = Self {
        occupied: false,
        ns_len: 0,
        namespace: [0u8; MAX_NAMESPACE_BYTES],
        encoded: [0u8; SAVED_CAMERA_SETTINGS_BYTES],
    };
}

/// Fixed-capacity `#![no_std]` in-memory [`CameraSettingsStore`] backed by the
/// 32-byte CRC32 wire representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InMemorySettingsStore<const SLOTS: usize> {
    slots: [SettingsSlot; SLOTS],
}

impl<const SLOTS: usize> InMemorySettingsStore<SLOTS> {
    /// Creates an empty store with `SLOTS` available namespace slots.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [SettingsSlot::EMPTY; SLOTS],
        }
    }
}

impl<const SLOTS: usize> Default for InMemorySettingsStore<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> CameraSettingsStore for InMemorySettingsStore<SLOTS> {
    fn save(&mut self, namespace: &str, settings: &SavedCameraSettings) -> Result<(), CameraError> {
        ensure_store(!self.slots.is_empty(), CameraError::NoMem)?;
        let ns = validate_namespace(namespace)?;

        let mut target: Option<usize> = None;
        let mut first_free: Option<usize> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.occupied && slot.ns_len == ns.len() && &slot.namespace[..slot.ns_len] == ns {
                target = Some(idx);
                break;
            }
            if !slot.occupied && first_free.is_none() {
                first_free = Some(idx);
            }
        }
        let chosen = target.or(first_free);
        ensure_store(chosen.is_some(), CameraError::NoMem)?;
        let Some(slot_idx) = chosen else {
            return Err(CameraError::NoMem);
        };
        ensure_store(slot_idx < self.slots.len(), CameraError::NoMem)?;

        let encoded = settings.to_bytes();
        let dst = &mut self.slots[slot_idx];
        ensure_store(ns.len() <= dst.namespace.len(), CameraError::InvalidArg)?;
        dst.namespace.fill(0);
        dst.namespace[..ns.len()].copy_from_slice(ns);
        dst.ns_len = ns.len();
        dst.encoded = encoded;
        dst.occupied = true;
        ensure_store(dst.ns_len == ns.len(), CameraError::InvalidState)?;
        Ok(())
    }

    fn load(&self, namespace: &str) -> Result<SavedCameraSettings, CameraError> {
        ensure_store(!self.slots.is_empty(), CameraError::InvalidState)?;
        let ns = validate_namespace(namespace)?;

        let mut found: Option<usize> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.occupied && slot.ns_len == ns.len() && &slot.namespace[..slot.ns_len] == ns {
                found = Some(idx);
                break;
            }
        }
        ensure_store(found.is_some(), CameraError::InvalidState)?;
        let Some(slot_idx) = found else {
            return Err(CameraError::InvalidState);
        };
        ensure_store(slot_idx < self.slots.len(), CameraError::InvalidState)?;
        let slot = &self.slots[slot_idx];
        ensure_store(slot.occupied, CameraError::InvalidState)?;
        ensure_store(slot.ns_len == ns.len(), CameraError::CorruptedFrame)?;
        SavedCameraSettings::from_bytes(&slot.encoded)
    }
}
