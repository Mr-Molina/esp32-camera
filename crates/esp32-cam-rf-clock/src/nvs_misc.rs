//! Miscellaneous NVS/log globals, pre-GC compatibility stubs, and anchor.
//!
//! Symbol ownership boundary: this module intentionally does NOT define or
//! export `g_misc_nvs`, `misc_nvs_init`, `misc_nvs_deinit`, `misc_nvs_restore`,
//! `g_log_level`, `putchar`, `_putchar`, `esp_dport_access_reg_read`, or
//! `__esp_radio_printf`. Those symbols are already provided by `esp-radio`,
//! `esp-phy`, and `esp-wifi-sys-esp32`.

use core::cell::UnsafeCell;
use core::hint;

use crate::regulatory::{ESPNOW_USER_OUI, REGDOMAIN_TABLE, REGULATORY_DATA};

/// Byte size of the `g_log_mod` BSS array in `libcore.a:misc_nvs.o`.
pub const LOG_MOD_SIZE: usize = 24;

/// Byte size of the `g_mt` BSS array in `libespnow.a:manatick.o`.
pub const MT_SIZE: usize = 4;

/// NVS key used for persisted ESP32 RF calibration data.
pub const PHY_CAL_NVS_KEY: &str = "phy_cal";

/// Magic tag (`"PHYC"`) for CRC32-validated RF calibration NVS records.
pub const PHY_CAL_MAGIC: u32 = 0x5048_5943;

/// Byte length of the serialized [`PhyCalHeader`].
pub const PHY_CAL_HEADER_LEN: usize = 24;

/// Byte size of `esp_phy_calibration_data_t` (`version[4] + mac[6] + opaque[1894]`).
pub const PHY_CAL_RAW_LEN: usize = 1904;

/// Maximum serialized NVS record size (`header + cal_bytes`).
pub const PHY_CAL_RECORD_MAX_LEN: usize = PHY_CAL_HEADER_LEN + PHY_CAL_RAW_LEN;

/// Persistent key-value blob backend for ESP32 NVS RF calibration storage.
pub trait NvsBackend {
    /// Reads the blob for `key` into `out`, returning the number of bytes read.
    fn read_blob(&mut self, key: &str, out: &mut [u8]) -> Option<usize>;

    /// Writes `data` for `key`, returning `true` on success.
    fn write_blob(&mut self, key: &str, data: &[u8]) -> bool;

    /// Erases `key` from persistent storage, returning `true` on success.
    fn erase_blob(&mut self, key: &str) -> bool;
}

/// Computes the IEEE 802.3 CRC32 checksum over `data`.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Validated 24-byte header prepended to persisted RF calibration payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhyCalHeader {
    /// Magic identifier (`PHY_CAL_MAGIC`).
    pub magic: u32,
    /// Station MAC address bound to this calibration record.
    pub mac: [u8; 6],
    /// PHY library calibration format version.
    pub phy_version: u32,
    /// Byte length of the trailing `cal_bytes` payload.
    pub cal_len: u32,
    /// IEEE 802.3 CRC32 over `[magic..cal_len, cal_bytes]`.
    pub crc32: u32,
}

impl PhyCalHeader {
    /// Encodes the header into the first 24 bytes of `out`.
    fn encode(&self, out: &mut [u8; PHY_CAL_HEADER_LEN]) {
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..10].copy_from_slice(&self.mac);
        out[10..12].copy_from_slice(&[0, 0]);
        out[12..16].copy_from_slice(&self.phy_version.to_le_bytes());
        out[16..20].copy_from_slice(&self.cal_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.crc32.to_le_bytes());
    }

    /// Decodes a header from the first 24 bytes of `raw`.
    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PHY_CAL_HEADER_LEN {
            return None;
        }
        Some(Self {
            magic: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            mac: [raw[4], raw[5], raw[6], raw[7], raw[8], raw[9]],
            phy_version: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            cal_len: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            crc32: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// CRC32-, MAC-, and version-validated RF calibration store backed by [`NvsBackend`].
///
/// Owns an internal staging buffer so [`load_cal_bytes`](Self::load_cal_bytes)
/// and [`save_cal_bytes`](Self::save_cal_bytes) avoid allocating ~2 KiB on the
/// caller's stack in `#![no_std]` firmware.
pub struct NvsPhyCalStore<B: NvsBackend> {
    backend: B,
    expected_mac: [u8; 6],
    expected_phy_version: u32,
    scratch: [u8; PHY_CAL_RECORD_MAX_LEN],
}

impl<B: NvsBackend> NvsPhyCalStore<B> {
    /// Creates a new NVS calibration store bound to `expected_mac` and `expected_phy_version`.
    #[must_use]
    pub const fn new(backend: B, expected_mac: [u8; 6], expected_phy_version: u32) -> Self {
        Self {
            backend,
            expected_mac,
            expected_phy_version,
            scratch: [0u8; PHY_CAL_RECORD_MAX_LEN],
        }
    }

    /// Returns a shared reference to the underlying [`NvsBackend`].
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a mutable reference to the underlying [`NvsBackend`].
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Loads and validates `cal_bytes` from NVS, returning `None` on missing or corrupt data.
    pub fn load_cal_bytes(&mut self, cal_bytes: &mut [u8]) -> Option<usize> {
        let total_len = self.backend.read_blob(PHY_CAL_NVS_KEY, &mut self.scratch)?;
        if !(PHY_CAL_HEADER_LEN..=PHY_CAL_RECORD_MAX_LEN).contains(&total_len) {
            return None;
        }
        let header = PhyCalHeader::decode(&self.scratch[..PHY_CAL_HEADER_LEN])?;
        if header.magic != PHY_CAL_MAGIC
            || header.mac != self.expected_mac
            || header.phy_version != self.expected_phy_version
        {
            return None;
        }
        let cal_len = header.cal_len as usize;
        if cal_len > cal_bytes.len() || PHY_CAL_HEADER_LEN + cal_len != total_len {
            return None;
        }
        let computed_crc = Self::compute_record_crc(
            &self.scratch[..20],
            &self.scratch[PHY_CAL_HEADER_LEN..total_len],
        );
        if computed_crc != header.crc32 {
            return None;
        }
        cal_bytes[..cal_len].copy_from_slice(&self.scratch[PHY_CAL_HEADER_LEN..total_len]);
        Some(cal_len)
    }

    /// Encodes `cal_bytes` with a CRC32-validated header and writes it to NVS.
    pub fn save_cal_bytes(&mut self, cal_bytes: &[u8]) -> bool {
        if cal_bytes.len() > PHY_CAL_RAW_LEN {
            return false;
        }
        let mut hdr_bytes = [0u8; PHY_CAL_HEADER_LEN];
        let mut header = PhyCalHeader {
            magic: PHY_CAL_MAGIC,
            mac: self.expected_mac,
            phy_version: self.expected_phy_version,
            cal_len: cal_bytes.len() as u32,
            crc32: 0,
        };
        header.encode(&mut hdr_bytes);
        header.crc32 = Self::compute_record_crc(&hdr_bytes[..20], cal_bytes);
        header.encode(&mut hdr_bytes);

        let total_len = PHY_CAL_HEADER_LEN + cal_bytes.len();
        self.scratch[..PHY_CAL_HEADER_LEN].copy_from_slice(&hdr_bytes);
        self.scratch[PHY_CAL_HEADER_LEN..total_len].copy_from_slice(cal_bytes);
        self.backend
            .write_blob(PHY_CAL_NVS_KEY, &self.scratch[..total_len])
    }

    /// Erases any stored calibration record from NVS.
    pub fn erase(&mut self) -> bool {
        self.backend.erase_blob(PHY_CAL_NVS_KEY)
    }

    fn compute_record_crc(hdr_prefix: &[u8], cal_bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in hdr_prefix.iter().chain(cal_bytes.iter()) {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
}

/// 4-byte aligned, `UnsafeCell`-backed zero-initialized byte buffer for C `.bss` ABI.
///
/// The inner `UnsafeCell<[u8; N]>` is private so safe Rust cannot form shared
/// `&[u8; N]` references to C-mutated `.bss` storage.
#[repr(C, align(4))]
pub struct SyncBytes<const N: usize>(UnsafeCell<[u8; N]>);

impl<const N: usize> SyncBytes<N> {
    /// Creates a zero-initialized C `.bss` byte buffer.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self(UnsafeCell::new([0; N]))
    }

    /// Returns a raw mutable pointer to the underlying C-owned byte storage.
    #[must_use]
    pub const fn as_mut_ptr(&self) -> *mut u8 {
        self.0.get().cast::<u8>()
    }
}

// JUSTIFICATION: C static `.bss` globals require a `Sync` wrapper around
// `UnsafeCell<[u8; N]>` in `#![no_std]` Rust so LLVM does not treat C-written
// `.bss` symbols as immutable.
// SAFETY: The inner `UnsafeCell` is private and never exposed as `&[u8; N]` to
// safe Rust; C radio blobs own all runtime reads and writes to these symbols.
unsafe impl<const N: usize> Sync for SyncBytes<N> {}

/// ESP-IDF `ESP_ERR_NOT_SUPPORTED` (`0x106`) returned by pre-GC compatibility
/// stubs so any unexpected runtime call fails closed instead of returning
/// `ESP_OK` (`0`).
#[cfg(any(target_arch = "xtensa", test))]
const ESP_ERR_NOT_SUPPORTED: i32 = 0x106;

#[cfg(target_arch = "xtensa")]
#[export_name = "g_log_mod"]
#[link_section = ".bss.g_log_mod"]
/// Pre-GC `.bss` compatibility symbol from `libcore.a:misc_nvs.o`.
pub static G_LOG_MOD: SyncBytes<LOG_MOD_SIZE> = SyncBytes::zeroed();

#[cfg(target_arch = "xtensa")]
#[export_name = "g_mt"]
#[link_section = ".bss.g_mt"]
/// Pre-GC `.bss` compatibility symbol from `libespnow.a:manatick.o`.
pub static G_MT: SyncBytes<MT_SIZE> = SyncBytes::zeroed();

/// Pre-GC stub for `libespnow.a:manatick.o` (`mt_get_peer_info`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mt_get_peer_info"]
pub extern "C" fn mt_get_peer_info() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`ieee80211_init_mesh_assoc_ie`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.ieee80211_init_mesh_assoc_ie"]
pub extern "C" fn ieee80211_init_mesh_assoc_ie() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`ieee80211_vnd_mesh_quick_get`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.ieee80211_vnd_mesh_quick_get"]
pub extern "C" fn ieee80211_vnd_mesh_quick_get() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`ieee80211_vnd_mesh_quick_set`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.ieee80211_vnd_mesh_quick_set"]
pub extern "C" fn ieee80211_vnd_mesh_quick_set() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`ieee80211_vnd_mesh_roots_get`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.ieee80211_vnd_mesh_roots_get"]
pub extern "C" fn ieee80211_vnd_mesh_roots_get() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`ieee80211_vnd_mesh_roots_set`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.ieee80211_vnd_mesh_roots_set"]
pub extern "C" fn ieee80211_vnd_mesh_roots_set() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`mesh_clear_parent_candidate`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_clear_parent_candidate"]
pub extern "C" fn mesh_clear_parent_candidate() {}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`mesh_get_parent_candidate`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_get_parent_candidate"]
pub extern "C" fn mesh_get_parent_candidate() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o`
/// (`mesh_get_parent_monitor_config`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_get_parent_monitor_config"]
pub extern "C" fn mesh_get_parent_monitor_config() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`mesh_get_rssi_threshold`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_get_rssi_threshold"]
pub extern "C" fn mesh_get_rssi_threshold() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`mesh_set_ie_crypto_config`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_set_ie_crypto_config"]
pub extern "C" fn mesh_set_ie_crypto_config() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`mesh_set_parent_candidate`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_set_parent_candidate"]
pub extern "C" fn mesh_set_parent_candidate() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o`
/// (`mesh_set_parent_monitor_config`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_set_parent_monitor_config"]
pub extern "C" fn mesh_set_parent_monitor_config() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Pre-GC stub for `libmesh.a:mesh_quick.o` (`mesh_set_rssi_threshold`).
#[cfg(target_arch = "xtensa")]
#[no_mangle]
#[link_section = ".text.mesh_set_rssi_threshold"]
pub extern "C" fn mesh_set_rssi_threshold() -> i32 {
    ESP_ERR_NOT_SUPPORTED
}

/// Anchors live `esp32-cam-rf-clock` regulatory symbols so the linker retains
/// the crate's object files before `--gc-sections`.
#[must_use]
pub fn link_anchor() -> usize {
    let reg_table = hint::black_box(&raw const REGDOMAIN_TABLE as usize);
    let reg_data = hint::black_box(&raw const REGULATORY_DATA as usize);
    let oui = hint::black_box(&raw const ESPNOW_USER_OUI as usize);
    reg_table ^ reg_data ^ oui
}

#[cfg(test)]
mod tests {
    use core::mem;

    use super::*;

    #[test]
    fn sync_bytes_layout_meets_4_byte_alignment() {
        assert_eq!(
            mem::size_of::<SyncBytes<LOG_MOD_SIZE>>(),
            24,
            "SyncBytes<24> size must be 24"
        );
        assert!(
            mem::align_of::<SyncBytes<LOG_MOD_SIZE>>() >= 4,
            "SyncBytes<24> align must be >= 4"
        );
        assert_eq!(
            mem::size_of::<SyncBytes<MT_SIZE>>(),
            4,
            "SyncBytes<4> size must be 4"
        );
        assert!(
            mem::align_of::<SyncBytes<MT_SIZE>>() >= 4,
            "SyncBytes<4> align must be >= 4"
        );

        let zero_mod = SyncBytes::<LOG_MOD_SIZE>::zeroed();
        let zero_mt = SyncBytes::<MT_SIZE>::zeroed();
        // SAFETY: Exclusive local test instances with no concurrent readers/writers.
        unsafe {
            assert_eq!(
                *zero_mod.0.get(),
                [0_u8; 24],
                "SyncBytes<24> must zero-init"
            );
            assert_eq!(*zero_mt.0.get(), [0_u8; 4], "SyncBytes<4> must zero-init");
        }
        assert!(!zero_mod.as_mut_ptr().is_null());
        assert_eq!(ESP_ERR_NOT_SUPPORTED, 0x106);
    }

    struct MemNvsBackend {
        blob: [u8; PHY_CAL_RECORD_MAX_LEN],
        len: usize,
        present: bool,
        write_calls: usize,
    }

    impl MemNvsBackend {
        fn empty() -> Self {
            Self {
                blob: [0; PHY_CAL_RECORD_MAX_LEN],
                len: 0,
                present: false,
                write_calls: 0,
            }
        }
    }

    impl NvsBackend for MemNvsBackend {
        fn read_blob(&mut self, key: &str, out: &mut [u8]) -> Option<usize> {
            if !self.present || key != PHY_CAL_NVS_KEY {
                return None;
            }
            let n = out.len().min(self.len);
            out[..n].copy_from_slice(&self.blob[..n]);
            Some(n)
        }

        fn write_blob(&mut self, key: &str, data: &[u8]) -> bool {
            if key != PHY_CAL_NVS_KEY || data.len() > self.blob.len() {
                return false;
            }
            self.write_calls += 1;
            self.blob[..data.len()].copy_from_slice(data);
            self.len = data.len();
            self.present = true;
            true
        }

        fn erase_blob(&mut self, key: &str) -> bool {
            if key != PHY_CAL_NVS_KEY {
                return false;
            }
            self.present = false;
            self.len = 0;
            true
        }
    }

    #[test]
    fn nvs_phy_cal_store_cold_warm_and_corrupted_crc_lifecycle() {
        let mac = [0x24, 0x6F, 0x28, 0xAA, 0xBB, 0xCC];
        let phy_version = 0x0001_0002;
        let mut store = NvsPhyCalStore::new(MemNvsBackend::empty(), mac, phy_version);

        // Cold boot: empty store returns None.
        let mut buf = [0u8; PHY_CAL_RAW_LEN];
        assert_eq!(store.load_cal_bytes(&mut buf), None);

        // Save calibration bytes.
        let mut cal = [0x3Cu8; PHY_CAL_RAW_LEN];
        cal[0..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        assert!(store.save_cal_bytes(&cal));
        assert_eq!(store.backend().write_calls, 1);

        // Warm boot: valid CRC32/MAC/version header loads exact bytes.
        let loaded = store.load_cal_bytes(&mut buf);
        assert_eq!(loaded, Some(PHY_CAL_RAW_LEN));
        assert_eq!(buf, cal);

        // Corrupt CRC byte in backend and verify load returns None, then overwrite.
        store.backend_mut().blob[20] ^= 0xFF;
        assert_eq!(store.load_cal_bytes(&mut buf), None);

        let updated = [0x7Eu8; PHY_CAL_RAW_LEN];
        assert!(store.save_cal_bytes(&updated));
        assert_eq!(store.load_cal_bytes(&mut buf), Some(PHY_CAL_RAW_LEN));
        assert_eq!(buf, updated);
    }

    #[test]
    fn link_anchor_is_deterministic_xor_of_live_addresses() {
        let anchor = link_anchor();
        let expected = (&raw const REGDOMAIN_TABLE as usize)
            ^ (&raw const REGULATORY_DATA as usize)
            ^ (&raw const ESPNOW_USER_OUI as usize);
        assert_eq!(anchor, expected, "link_anchor address XOR mismatch");
    }
}
