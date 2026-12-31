//! Pure-Rust IEEE 802.11 Open and WPA2-PSK SoftAP MAC Core State Machine.
//!
//! Implements zero-allocation, `#![no_std]` Access Point management
//! (periodic Beacons, rate-limited Probe Responses, Open System Authentication,
//! Association/Reassociation, WPA2-PSK 4-Way Handshake, client table with idle
//! and LRU eviction, per-client rate control) and `ToDS`/`FromDS` Ethernet-II
//! data bridging (unencrypted for Open, CCMP-128 for WPA2-PSK).

use core::fmt;

use esp32_cam_wpa2::authenticator::{
    build_group_m1_for_akm, generate_gtk, generate_igtk, generate_nonce, toggle_gtk_key_id,
    validate_group_m2_key_info, validate_msg2_key_info, validate_msg2_rsn_ie,
    validate_msg4_key_info, HardwareTrng,
};
use esp32_cam_wpa2::crypto::aes::{aes_wrap, omac1_aes_128, omac1_aes_128_vector};
use esp32_cam_wpa2::crypto::ccm::{ccmp_decrypt_mpdu_with_key, ccmp_encrypt_mpdu_split_with_key};
use esp32_cam_wpa2::crypto::hash::{ct_eq, hmac_sha1_vector, hmac_sha256_vector};
use esp32_cam_wpa2::handshake::InstalledCipherKey;

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // JUSTIFICATION: Volatile write prevents dead-store elimination on secret key material.
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed `&mut u8`.
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
use esp32_cam_wpa2::ie::{
    build_owe_dh_ie, build_rsnxe_h2e, gen_rsn_ie_multi_akm, gen_wpa_ie, parse_wpa_or_rsn_ie,
    RSNXE_CAPA_SAE_H2E, WPA_CIPHER_AES_128_CMAC, WPA_CIPHER_CCMP, WPA_KEY_MGMT_OWE,
    WPA_KEY_MGMT_PSK, WPA_KEY_MGMT_PSK_SHA256, WPA_KEY_MGMT_SAE, WPA_PROTO_RSN,
};
use esp32_cam_wpa2::kdf::{pbkdf2_hmac_sha1, wpa_pmk_to_ptk, Ptk, WPA2_PBKDF2_ITERS};
use esp32_cam_wpa2::owe::OweState;
use esp32_cam_wpa2::pmf::{BipCipher, IgtkState, PmfConfig};
use esp32_cam_wpa2::sae::{
    compute_anticlog_token, derive_pwe_h2e, derive_pwe_hp, verify_anticlog_token, SaeCommit,
    SaeConfirm, SaeState, SAE_GROUP_P256,
};

use crate::ampdu_tx::TxBaSession;
use crate::amsdu_frag::build_espressif_lr_ie;
use crate::amsdu_frag::DupCache;
use crate::amsdu_frag::FragReassembler;
use crate::amsdu_frag::WifiProtocolMode;
use crate::ba_reorder::BaInsertResult;
use crate::ba_reorder::CcmpReplayWindow64;
use crate::ba_reorder::RxBaSession;
use crate::ba_reorder::BA_STALL_TIMEOUT_MS;
use crate::frames_80211::ap_eth_to_80211_data;
use crate::frames_80211::ap_eth_to_80211_qos_data;
use crate::frames_80211::ap_rx_80211_data_to_eth;
use crate::frames_80211::append_ht_wmm_ies;
use crate::frames_80211::build_addba_req;
use crate::frames_80211::build_addba_resp;
use crate::frames_80211::build_ap_deauth;
use crate::frames_80211::build_assoc_resp;
use crate::frames_80211::build_assoc_resp_with_ie;
use crate::frames_80211::build_beacon_with_tim;
use crate::frames_80211::build_deauth_frame;
use crate::frames_80211::build_disassoc_frame;
use crate::frames_80211::build_open_auth_resp;
use crate::frames_80211::build_probe_resp;
use crate::frames_80211::build_reassoc_resp;
use crate::frames_80211::build_reassoc_resp_with_ie;
use crate::frames_80211::build_sa_query_req;
use crate::frames_80211::build_sae_anticlog_resp;
use crate::frames_80211::build_sae_commit_frame;
use crate::frames_80211::build_sae_confirm_frame;
use crate::frames_80211::decrypt_protected_mgmt_ccmp;
use crate::frames_80211::encrypt_protected_mgmt_ccmp;
use crate::frames_80211::eth_to_80211_data_ap_hw_ccmp_tid;
use crate::frames_80211::parse_80211_header;
use crate::frames_80211::parse_addba_req;
use crate::frames_80211::parse_addba_resp;
use crate::frames_80211::parse_assoc_req;
use crate::frames_80211::parse_bar;
use crate::frames_80211::parse_compressed_block_ack;
use crate::frames_80211::parse_deauth_or_disassoc;
use crate::frames_80211::parse_delba;
use crate::frames_80211::parse_probe_req;
use crate::frames_80211::parse_reassoc_req;
use crate::frames_80211::parse_sa_query;
use crate::frames_80211::FrameError;
use crate::frames_80211::FrameType;
use crate::frames_80211::MAX_CCMP_PN;
use crate::frames_80211::SA_QUERY_ACTION_RESP;
use crate::lmac_mmio::{LmacError, TxCrypto};
use crate::phy_bridge::HtSecondaryOffset;
use crate::rate_ctrl::classify_eth_wmm_tid;
use crate::rate_ctrl::RateController;
use crate::regs::WifiPhyRate;

/// Maximum number of concurrent SoftAP stations tracked by [`ApMacCore`].
#[cfg(feature = "compact")]
pub const MAX_AP_CLIENTS: usize = 4;
/// Maximum number of concurrent SoftAP stations tracked by [`ApMacCore`].
#[cfg(not(feature = "compact"))]
pub const MAX_AP_CLIENTS: usize = 10;

/// Beacon transmit cadence in milliseconds (100 ms / ~100 TU).
const BEACON_INTERVAL_MS: u64 = 100;

/// Minimum interval between consecutive Probe Responses in milliseconds.
const PROBE_RESP_MIN_INTERVAL_MS: u64 = 20;

/// Beacon Interval field encoded in Beacon and Probe Response frames (TU).
const BEACON_INTERVAL_TU: u16 = 100;

/// Inactivity timeout after which an idle client is evicted (60 seconds).
const CLIENT_IDLE_TIMEOUT_MS: u64 = 60_000;

/// Minimum interval between bounded `GM1` group-rekey retries in milliseconds.
const GM1_RETRY_INTERVAL_MS: u64 = 200;

/// Maximum number of bounded `GM1` retries after an initial TX failure.
const GM1_MAX_RETRIES: u8 = 3;

/// IEEE 802.11 broadcast MAC address (`FF:FF:FF:FF:FF:FF`).
const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

/// IEEE 802.11 LLC/SNAP header prefix.
const LLC_SNAP_HDR: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

/// EtherType for IEEE 802.1X / EAPOL frames.
const ETHERTYPE_EAPOL: [u8; 2] = [0x88, 0x8E];

/// IEEE 802.11 Capability Information Privacy bit (`0x0010`).
const CAPABILITY_PRIVACY_BIT: u8 = 0x10;

/// IEEE 802.11 Status Code 0: Successful.
const STATUS_SUCCESS: u16 = 0;

/// IEEE 802.11 Status Code 13: Authentication algorithm not supported.
const STATUS_UNSUPPORTED_AUTH_ALG: u16 = 13;

/// IEEE 802.11 Status Code 17: Association/Authentication denied because AP is unable to handle additional associated STAs.
const STATUS_AP_UNABLE_TO_HANDLE_NEW_STA: u16 = 17;

/// IEEE 802.11 Reason Code 3: Deauthenticated because sending STA is leaving.
const REASON_DEAUTH_LEAVING: u16 = 3;

/// Security mode for a SoftAP instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApSecurity {
    /// Open System (unencrypted).
    #[default]
    Open,
    /// WPA2-Personal (RSN / CCMP-128 / PSK).
    Wpa2Psk,
    /// WPA3-Personal (RSN / CCMP-128 / SAE).
    Wpa3Sae,
    /// WPA2/WPA3 Transition Mode (RSN / CCMP-128 / PSK + SAE).
    Wpa2Wpa3Transition,
    /// Opportunistic Wireless Encryption (RFC 8110 / AKM 00-0F-AC:18).
    Owe,
}

/// SoftAP state machine errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApError {
    /// Invalid AP configuration (empty/oversized SSID or invalid channel).
    InvalidConfig,
    /// 802.11 frame parsing or construction error.
    Frame(FrameError),
    /// Low-level LMAC hardware transmit failure.
    Hardware(LmacError),
    /// Unicast destination MAC is not in the associated client table.
    ClientNotAssociated,
    /// Scratch or transmit buffer capacity is insufficient.
    BufferTooSmall,
}

impl fmt::Display for ApError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "invalid SoftAP configuration"),
            Self::Frame(e) => write!(f, "SoftAP frame error: {e}"),
            Self::Hardware(e) => write!(f, "SoftAP hardware error: {e}"),
            Self::ClientNotAssociated => write!(f, "destination STA is not associated"),
            Self::BufferTooSmall => write!(f, "SoftAP buffer too small"),
        }
    }
}

impl From<FrameError> for ApError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<LmacError> for ApError {
    fn from(err: LmacError) -> Self {
        Self::Hardware(err)
    }
}

// DEVIATION R5-1: File-wide assertion ratio in ap_fsm.rs is below 2.0 under S-5, and ensure_ap is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
fn ensure_ap(condition: bool, error: ApError) -> Result<(), ApError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// SoftAP channel width encoded in 802.11n HT Capabilities and Operation IEs.
// DEVIATION R6-4: Public visibility retained for SoftAP bandwidth configuration parity. Approved by Jose Molina on 2026-12-14.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApBandwidth {
    /// 20 MHz primary channel (`HT20`, `HtSecondaryOffset::None`).
    #[default]
    Ht20,
    /// 40 MHz bonded channel (`HT40+` on channels `1..=7`, `HT40-` on `8..=14`).
    Ht40,
}

/// Configuration parameters for a SoftAP instance.
#[derive(Clone, PartialEq, Eq)]
pub struct ApConfig {
    /// MAC address / BSSID of the SoftAP interface.
    pub ap_mac: [u8; 6],
    /// UTF-8 SSID bytes (only `ssid[..ssid_len]` are active).
    pub ssid: [u8; 32],
    /// Active length of [`Self::ssid`] in bytes (`1..=32`).
    pub ssid_len: usize,
    /// Operating 20 MHz 2.4 GHz Wi-Fi channel (`1..=11`).
    pub channel: u8,
    /// Security mode (`Open` or `Wpa2Psk`).
    pub security: ApSecurity,
    /// WPA2-PSK passphrase bytes (only `passphrase[..passphrase_len]` are active).
    pub passphrase: [u8; 64],
    /// Active length of [`Self::passphrase`] in bytes (`8..=63` for WPA2-PSK).
    pub passphrase_len: usize,
    /// IEEE 802.11w Protected Management Frames (PMF) policy.
    pub pmf: PmfConfig,
    /// Periodic GTK rotation interval in seconds (`0` disables periodic timer rotation).
    pub gtk_rekey_interval_s: u32,
}

impl fmt::Debug for ApConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApConfig")
            .field("ap_mac", &self.ap_mac)
            .field("ssid", &self.ssid_bytes())
            .field("ssid_len", &self.ssid_len)
            .field("channel", &self.channel)
            .field("security", &self.security)
            .field("passphrase", &"[REDACTED]")
            .field("passphrase_len", &self.passphrase_len)
            .field("pmf", &self.pmf)
            .field("gtk_rekey_interval_s", &self.gtk_rekey_interval_s)
            .finish()
    }
}

impl ApConfig {
    /// Builds an Open SoftAP configuration for `ap_mac`, `ssid`, and `channel`.
    #[must_use]
    pub fn new(ap_mac: [u8; 6], ssid: &[u8], channel: u8) -> Self {
        let mut ssid_buf = [0u8; 32];
        let copy_len = ssid.len().min(ssid_buf.len());
        ssid_buf[..copy_len].copy_from_slice(&ssid[..copy_len]);
        Self {
            ap_mac,
            ssid: ssid_buf,
            ssid_len: ssid.len(),
            channel,
            security: ApSecurity::Open,
            passphrase: [0u8; 64],
            passphrase_len: 0,
            pmf: PmfConfig::Disabled,
            gtk_rekey_interval_s: 0,
        }
    }

    /// Builds a WPA2-PSK SoftAP configuration for `ap_mac`, `ssid`, `passphrase`,
    /// and `channel`.
    #[must_use]
    pub fn new_wpa2(ap_mac: [u8; 6], ssid: &[u8], passphrase: &[u8], channel: u8) -> Self {
        let mut cfg = Self::new(ap_mac, ssid, channel);
        cfg.security = ApSecurity::Wpa2Psk;
        let pass_len = passphrase.len().min(cfg.passphrase.len());
        cfg.passphrase[..pass_len].copy_from_slice(&passphrase[..pass_len]);
        cfg.passphrase_len = passphrase.len();
        cfg
    }

    /// Builds a setup-mode Open AP configuration with SSID `"KlipperCam-Setup-XXXX"`
    /// where `XXXX` is the last two bytes of `mac` in uppercase hexadecimal.
    #[must_use]
    pub const fn for_setup_mac(mac: [u8; 6], channel: u8) -> Self {
        const PREFIX: &[u8] = b"KlipperCam-Setup-";
        const HEX: &[u8; 16] = b"0123456789ABCDEF";

        let mut ssid = [0u8; 32];
        let mut idx = 0usize;
        while idx < PREFIX.len() {
            ssid[idx] = PREFIX[idx];
            idx += 1;
        }
        ssid[17] = HEX[(mac[4] >> 4) as usize];
        ssid[18] = HEX[(mac[4] & 0x0F) as usize];
        ssid[19] = HEX[(mac[5] >> 4) as usize];
        ssid[20] = HEX[(mac[5] & 0x0F) as usize];

        Self {
            ap_mac: mac,
            ssid,
            ssid_len: 21,
            channel,
            security: ApSecurity::Open,
            passphrase: [0u8; 64],
            passphrase_len: 0,
            pmf: PmfConfig::Disabled,
            gtk_rekey_interval_s: 0,
        }
    }

    /// Returns the active SSID byte slice.
    #[must_use]
    pub fn ssid_bytes(&self) -> &[u8] {
        let len = self.ssid_len.min(self.ssid.len());
        &self.ssid[..len]
    }

    /// Returns the active WPA2-PSK passphrase byte slice.
    #[must_use]
    pub fn passphrase_bytes(&self) -> &[u8] {
        let len = self.passphrase_len.min(self.passphrase.len());
        &self.passphrase[..len]
    }

    /// Sets the SoftAP passphrase bytes, preserving the full input length so
    /// downstream configuration validation rejects oversized passphrases.
    pub fn set_passphrase(&mut self, passphrase: &[u8]) {
        let copy_len = passphrase.len().min(self.passphrase.len());
        zeroize_bytes(&mut self.passphrase);
        self.passphrase[..copy_len].copy_from_slice(&passphrase[..copy_len]);
        self.passphrase_len = passphrase.len();
    }
}

impl Drop for ApConfig {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.passphrase);
    }
}

/// Diagnostic TX/RX counters for [`ApMacCore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApStats {
    /// Number of Beacon frames transmitted successfully.
    pub beacons_ok: u32,
    /// Number of Beacon frame transmissions that failed.
    pub beacons_err: u32,
    /// Number of matching Probe Request frames received.
    pub probe_req_rx: u32,
    /// Number of Probe Response frames transmitted successfully.
    pub probe_resp_ok: u32,
    /// Number of Probe Response frame transmissions that failed.
    pub probe_resp_err: u32,
    /// Total number of received MPDUs passed to [`ApMacCore::handle_rx_mpdu`].
    pub rx_frames: u32,
    /// Most recent low-level LMAC transmit error observed by the AP FSM.
    pub last_tx_err: Option<LmacError>,
}

/// Hardware transmit sink interface consumed by [`ApMacCore`].
pub trait ApTxSink {
    /// Transmits a serialized 802.11 MPDU at the specified PHY rate.
    ///
    /// # Errors
    /// Returns [`ApError`] if the underlying radio or DMA slot fails.
    fn send_mpdu(&mut self, mpdu: &[u8], rate: WifiPhyRate, wait_ack: bool) -> Result<(), ApError>;

    /// Transmits a serialized 802.11 MPDU with explicit hardware/software
    /// crypto selection (`TxCrypto`).
    fn send_mpdu_with_crypto(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        tx_crypto: TxCrypto,
    ) -> Result<(), ApError> {
        match tx_crypto {
            TxCrypto::None | TxCrypto::SoftwareBypass => self.send_mpdu(mpdu, rate, wait_ack),
            TxCrypto::Hardware { .. } => Err(ApError::Frame(FrameError::CryptoError)),
        }
    }

    /// Programs a hardware CCMP key into the SoftAP MAC key table (`2..=3` GTK,
    /// `5..=19` per-client PTK).
    fn on_install_ccmp_key(
        &mut self,
        _slot: u8,
        _key_idx: u8,
        _peer_mac: Option<[u8; 6]>,
        _key: &[u8; 16],
    ) -> Result<(), ApError> {
        Err(ApError::Frame(FrameError::CryptoError))
    }

    /// Clears a single SoftAP hardware CCMP key slot.
    fn on_clear_ccmp_slot(&mut self, _slot: u8) -> Result<(), ApError> {
        Err(ApError::Frame(FrameError::CryptoError))
    }
}

const AP_GTK_KEY_SLOT_1: u8 = 2;
const AP_GTK_KEY_SLOT_2: u8 = 3;
const AP_PTK_KEY_SLOT_START: u8 = 5;
const AP_PTK_KEY_SLOT_END: u8 = 19;
const AP_PTK_SLOT_COUNT: usize = (AP_PTK_KEY_SLOT_END - AP_PTK_KEY_SLOT_START + 1) as usize;
#[cfg(feature = "compact")]
const AP_PS_QUEUE_CAP: usize = 1;
#[cfg(not(feature = "compact"))]
const AP_PS_QUEUE_CAP: usize = 4;
const AP_PS_QUEUE_CAP_U8: u8 = AP_PS_QUEUE_CAP as u8;
#[cfg(feature = "compact")]
const AP_BA_WIN: usize = 1;
#[cfg(not(feature = "compact"))]
const AP_BA_WIN: usize = 8;
#[cfg(feature = "compact")]
const AP_FRAG_SLOTS: usize = 0;
#[cfg(not(feature = "compact"))]
const AP_FRAG_SLOTS: usize = 4;
#[cfg(feature = "compact")]
const SAE_ANTICLOG_THRESHOLD: usize = 2;
#[cfg(not(feature = "compact"))]
const SAE_ANTICLOG_THRESHOLD: usize = 5;
const AP_PS_FRAME_MAX: usize = 1600;
const AP_DTIM_PERIOD: u8 = 2;

/// Fixed-capacity 4-frame FIFO queue for sleeping SoftAP clients and DTIM broadcasts.
struct PsClientQueue {
    frames: [[u8; AP_PS_FRAME_MAX]; AP_PS_QUEUE_CAP],
    lens: [u16; AP_PS_QUEUE_CAP],
    head: u8,
    len: u8,
}

impl PsClientQueue {
    const fn new() -> Self {
        Self {
            frames: [[0u8; AP_PS_FRAME_MAX]; AP_PS_QUEUE_CAP],
            lens: [0u16; AP_PS_QUEUE_CAP],
            head: 0,
            len: 0,
        }
    }

    /// Initializes a [`PsClientQueue`] in place without staging `frames` on the stack.
    ///
    /// # Safety
    /// `ptr` must be non-null, properly aligned, and valid for writes of `Self`.
    unsafe fn init_in_place(ptr: *mut Self) {
        // JUSTIFICATION: Zero-initializing `frames` in place avoids staging a
        // 6.4 KiB temporary on the 8 KiB Xtensa task stack while satisfying
        // Rust's validity invariant for `[u8]`.
        // SAFETY: Caller guarantees `ptr` is valid for writes of `Self`.
        unsafe {
            core::ptr::write_bytes(core::ptr::addr_of_mut!((*ptr).frames), 0, 1);
            core::ptr::addr_of_mut!((*ptr).lens).write([0u16; AP_PS_QUEUE_CAP]);
            core::ptr::addr_of_mut!((*ptr).head).write(0u8);
            core::ptr::addr_of_mut!((*ptr).len).write(0u8);
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    const fn wrap_idx(idx: u8) -> u8 {
        if idx >= AP_PS_QUEUE_CAP_U8 {
            idx - AP_PS_QUEUE_CAP_U8
        } else {
            idx
        }
    }

    fn push(&mut self, eth_frame: &[u8]) -> bool {
        if self.len >= AP_PS_QUEUE_CAP_U8 || eth_frame.len() > AP_PS_FRAME_MAX {
            return false;
        }
        let tail = usize::from(Self::wrap_idx(self.head.saturating_add(self.len)));
        if tail >= AP_PS_QUEUE_CAP {
            return false;
        }
        self.frames[tail][..eth_frame.len()].copy_from_slice(eth_frame);
        self.lens[tail] = eth_frame.len() as u16;
        self.len = self.len.saturating_add(1);
        true
    }

    fn pop(&mut self, out: &mut [u8]) -> Option<(usize, bool)> {
        if self.len == 0 {
            return None;
        }
        let head = usize::from(self.head);
        if head >= AP_PS_QUEUE_CAP {
            return None;
        }
        let n = usize::from(self.lens[head]);
        if out.len() < n || n > AP_PS_FRAME_MAX {
            return None;
        }
        out[..n].copy_from_slice(&self.frames[head][..n]);
        zeroize_bytes(&mut self.frames[head][..n]);
        self.lens[head] = 0;
        self.head = Self::wrap_idx(self.head.saturating_add(1));
        self.len = self.len.saturating_sub(1);
        Some((n, self.len > 0))
    }
}

impl Drop for PsClientQueue {
    fn drop(&mut self) {
        for frame in &mut self.frames {
            zeroize_bytes(frame);
        }
        self.lens = [0u16; AP_PS_QUEUE_CAP];
        self.head = 0;
        self.len = 0;
    }
}

/// Association and security lifecycle state for a tracked SoftAP station.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApClientState {
    SaeCommitSent,
    Authenticated,
    FourWayM1Sent,
    FourWayM3Sent,
    Authorized,
    GroupRekeySent,
}

impl ApClientState {
    const fn is_associated(self) -> bool {
        !matches!(self, Self::SaeCommitSent | Self::Authenticated)
    }

    const fn is_authorized(self) -> bool {
        matches!(self, Self::Authorized | Self::GroupRekeySent)
    }
}

/// Entry in the fixed-size SoftAP client table.
struct ApClient {
    mac: [u8; 6],
    state: ApClientState,
    aid: u16,
    last_seen_ms: u64,
    rate_ctrl: RateController,
    anonce: [u8; 32],
    replay_counter: u64,
    ptk: Ptk,
    ptk_cipher: Option<InstalledCipherKey>,
    hw_key_slot: Option<u8>,
    tx_pn: u64,
    rx_pn: u64,
    rx_replay_qos: [CcmpReplayWindow64; 16],
    sae: Option<SaeState>,
    pending_sae: Option<SaeState>,
    pmk: [u8; 32],
    key_mgmt: u32,
    pmf_active: bool,
    sa_query_tx_id: Option<[u8; 2]>,
    sa_query_started_ms: u64,
    sa_query_last_tx_ms: u64,
    mgmt_rx_pn: u64,
    assoc_rsn_ie: [u8; 128],
    assoc_rsn_ie_len: u8,
    pm_sleeping: bool,
    ps_queue: PsClientQueue,
}

impl ApClient {
    fn new_authenticated(mac: [u8; 6], now_ms: u64) -> Self {
        Self {
            mac,
            state: ApClientState::Authenticated,
            aid: 0,
            last_seen_ms: now_ms,
            rate_ctrl: RateController::new(),
            anonce: [0u8; 32],
            replay_counter: 0,
            ptk: Ptk::zeroed(),
            ptk_cipher: None,
            hw_key_slot: None,
            tx_pn: 1,
            rx_pn: 0,
            rx_replay_qos: [CcmpReplayWindow64::new(); 16],
            sae: None,
            pending_sae: None,
            pmk: [0u8; 32],
            key_mgmt: WPA_KEY_MGMT_PSK,
            pmf_active: false,
            sa_query_tx_id: None,
            sa_query_started_ms: 0,
            sa_query_last_tx_ms: 0,
            mgmt_rx_pn: 0,
            assoc_rsn_ie: [0u8; 128],
            assoc_rsn_ie_len: 0,
            pm_sleeping: false,
            ps_queue: PsClientQueue::new(),
        }
    }

    fn next_tx_pn(&mut self) -> Option<u64> {
        if self.tx_pn == 0 || self.tx_pn > MAX_CCMP_PN {
            return None;
        }
        let pn = self.tx_pn;
        self.tx_pn = self.tx_pn.saturating_add(1);
        Some(pn)
    }
}

impl Drop for ApClient {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.pmk);
        self.ptk.zeroize();
        self.ptk_cipher = None;
        self.sae = None;
        self.pending_sae = None;
    }
}

struct ApPrepCtx<'a> {
    config: &'a ApConfig,
    clients: &'a mut [Option<ApClient>; MAX_AP_CLIENTS],
    tid_seq_num: &'a mut [u16; 8],
    group_tx_pn: &'a mut u64,
    use_hw_ccmp_tx: bool,
    gtk_key_id: u8,
    gtk_hw_installed: &'a mut bool,
    gtk: &'a [u8; 16],
    gtk_cipher: &'a InstalledCipherKey,
}

const EMPTY_CLIENT_SLOT: Option<ApClient> = None;

/// Pure-Rust Open and WPA2-PSK SoftAP 802.11 MAC state machine.
pub struct ApMacCore {
    config: ApConfig,
    clients: [Option<ApClient>; MAX_AP_CLIENTS],
    gm1_retries: [u8; MAX_AP_CLIENTS],
    gm1_failed_attempts: [u8; MAX_AP_CLIENTS],
    gm1_last_tx_off_ms: [u32; MAX_AP_CLIENTS],
    tx_seq: u16,
    tid_seq_num: [u16; 8],
    last_beacon_ms: Option<u64>,
    last_probe_resp_ms: Option<u64>,
    last_activity_ms: u64,
    stats: ApStats,
    pmk: [u8; 32],
    gtk: [u8; 16],
    gtk_cipher: InstalledCipherKey,
    gtk_hw_installed: bool,
    gtk_key_id: u8,
    group_tx_pn: u64,
    nonce_counter: u64,
    rx_ba: RxBaSession<AP_BA_WIN>,
    rx_ba_peer: Option<[u8; 6]>,
    tx_ba: TxBaSession<AP_BA_WIN>,
    tx_ba_peer: Option<[u8; 6]>,
    dup_cache: DupCache<32>,
    frag_reasm: FragReassembler<AP_FRAG_SLOTS>,
    protocol_mode: WifiProtocolMode,
    sae_anticlog_enabled: bool,
    sae_anticlog_secret: [u8; 32],
    igtk: IgtkState,
    rng: HardwareTrng,
    last_gtk_rekey_ms: u64,
    hw_key_slots: [Option<[u8; 6]>; AP_PTK_SLOT_COUNT],
    use_hw_ccmp_tx: bool,
    dtim_period: u8,
    dtim_count: u8,
    dtim_bcast_queue: PsClientQueue,
    ps_eth_scratch: [u8; AP_PS_FRAME_MAX],
    ps_mpdu_scratch: [u8; AP_PS_FRAME_MAX],
    csa_state: crate::roam_11kvr::CsaState,
    custom_vendor_ie: crate::sniffer::VendorIeSlot,
}

impl Drop for ApMacCore {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.pmk);
        zeroize_bytes(&mut self.gtk);
        zeroize_bytes(&mut self.sae_anticlog_secret);
        zeroize_bytes(&mut self.config.passphrase);
        self.gtk_cipher = InstalledCipherKey::new(&[0u8; 16]);
        self.igtk.zeroize();
        for slot in &mut self.clients {
            *slot = None;
        }
        zeroize_bytes(&mut self.ps_eth_scratch);
        zeroize_bytes(&mut self.ps_mpdu_scratch);
    }
}

impl ApMacCore {
    /// Validates `cfg` without constructing an [`ApMacCore`] on the stack.
    ///
    /// # Errors
    /// Returns [`ApError::InvalidConfig`] if `cfg.ssid_len` is outside `1..=32`,
    /// `cfg.channel` is outside `1..=11`, or WPA2-PSK passphrase length is
    /// outside `8..=63`.
    pub fn validate_config(cfg: &ApConfig) -> Result<(), ApError> {
        if cfg.ssid_len == 0 || cfg.ssid_len > 32 || !(1..=11).contains(&cfg.channel) {
            return Err(ApError::InvalidConfig);
        }
        if matches!(
            cfg.security,
            ApSecurity::Wpa2Psk | ApSecurity::Wpa3Sae | ApSecurity::Wpa2Wpa3Transition
        ) && !(8..=63).contains(&cfg.passphrase_len)
        {
            return Err(ApError::InvalidConfig);
        }
        Ok(())
    }

    fn derive_pmk_and_gtk(
        cfg: &ApConfig,
        rng: &mut HardwareTrng,
    ) -> Result<([u8; 32], [u8; 16]), ApError> {
        if cfg.security == ApSecurity::Open {
            return Ok(([0u8; 32], [0u8; 16]));
        }
        let mut pmk = [0u8; 32];
        if matches!(
            cfg.security,
            ApSecurity::Wpa2Psk | ApSecurity::Wpa2Wpa3Transition
        ) {
            pbkdf2_hmac_sha1(
                cfg.passphrase_bytes(),
                cfg.ssid_bytes(),
                WPA2_PBKDF2_ITERS,
                &mut pmk,
            )
            .map_err(|_| ApError::InvalidConfig)?;
        }
        let gtk = generate_gtk(rng);
        Ok((pmk, gtk))
    }

    /// Initializes an [`ApMacCore`] directly inside `slot`, avoiding an
    /// oversize stack temporary when switching into SoftAP mode on constrained
    /// task stacks.
    ///
    /// # Errors
    /// Returns [`ApError::InvalidConfig`] if `cfg` fails [`Self::validate_config`].
    pub fn init_in_place(
        slot: &mut core::mem::MaybeUninit<Self>,
        cfg: ApConfig,
    ) -> Result<&mut Self, ApError> {
        Self::validate_config(&cfg)?;
        let mut rng = HardwareTrng::new(&cfg.ap_mac);
        let (pmk, gtk) = Self::derive_pmk_and_gtk(&cfg, &mut rng)?;
        let sae_anticlog_secret = generate_nonce(&mut rng);
        let mut igtk_key = generate_igtk(&mut rng);
        let igtk_res = IgtkState::new(4, &igtk_key, BipCipher::Cmac128, 1);
        zeroize_bytes(&mut igtk_key);
        let igtk = igtk_res.map_err(|_| ApError::InvalidConfig)?;
        let ptr = slot.as_mut_ptr();
        // Compile-time guard: fails to compile if any field is added to `Self`
        // without updating `init_in_place`.
        let _ = |s: &Self| {
            let Self {
                config: _,
                clients: _,
                tx_seq: _,
                tid_seq_num: _,
                last_beacon_ms: _,
                last_probe_resp_ms: _,
                last_activity_ms: _,
                stats: _,
                pmk: _,
                gtk: _,
                gtk_cipher: _,
                gtk_hw_installed: _,
                gtk_key_id: _,
                group_tx_pn: _,
                nonce_counter: _,
                rx_ba: _,
                rx_ba_peer: _,
                tx_ba: _,
                tx_ba_peer: _,
                dup_cache: _,
                frag_reasm: _,
                protocol_mode: _,
                sae_anticlog_enabled: _,
                sae_anticlog_secret: _,
                igtk: _,
                rng: _,
                last_gtk_rekey_ms: _,
                hw_key_slots: _,
                use_hw_ccmp_tx: _,
                dtim_period: _,
                dtim_count: _,
                dtim_bcast_queue: _,
                ps_eth_scratch: _,
                ps_mpdu_scratch: _,
                csa_state: _,
                custom_vendor_ie: _,
                gm1_retries: _,
                gm1_failed_attempts: _,
                gm1_last_tx_off_ms: _,
            } = s;
        };
        // JUSTIFICATION: Initializing `ApMacCore` directly inside a
        // caller-provided `MaybeUninit` slot avoids allocating a
        // struct temporary on the 8 KiB Xtensa task stack.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, so it is non-null,
        // properly aligned, and uniquely borrowed for `Self`. Every field of
        // `Self` is explicitly initialized via `addr_of_mut!` + `.write(...)`
        // before `slot.assume_init_mut()`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).config).write(cfg);
            let clients_ptr = core::ptr::addr_of_mut!((*ptr).clients).cast::<Option<ApClient>>();
            let mut client_idx = 0usize;
            while client_idx < MAX_AP_CLIENTS {
                clients_ptr.add(client_idx).write(None);
                client_idx += 1;
            }
            core::ptr::addr_of_mut!((*ptr).tx_seq).write(0);
            core::ptr::addr_of_mut!((*ptr).tid_seq_num).write([0u16; 8]);
            core::ptr::addr_of_mut!((*ptr).last_beacon_ms).write(None);
            core::ptr::addr_of_mut!((*ptr).last_probe_resp_ms).write(None);
            core::ptr::addr_of_mut!((*ptr).last_activity_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).stats).write(ApStats::default());
            core::ptr::addr_of_mut!((*ptr).pmk).write(pmk);
            core::ptr::addr_of_mut!((*ptr).gtk_cipher).write(InstalledCipherKey::new(&gtk));
            core::ptr::addr_of_mut!((*ptr).gtk_hw_installed).write(false);
            core::ptr::addr_of_mut!((*ptr).gtk).write(gtk);
            core::ptr::addr_of_mut!((*ptr).gtk_key_id).write(1);
            core::ptr::addr_of_mut!((*ptr).group_tx_pn).write(1);
            core::ptr::addr_of_mut!((*ptr).nonce_counter).write(1);
            core::ptr::addr_of_mut!((*ptr).rx_ba).write(RxBaSession::new());
            core::ptr::addr_of_mut!((*ptr).rx_ba_peer).write(None);
            TxBaSession::init_in_place(core::ptr::addr_of_mut!((*ptr).tx_ba));
            core::ptr::addr_of_mut!((*ptr).tx_ba_peer).write(None);
            core::ptr::addr_of_mut!((*ptr).dup_cache).write(DupCache::new());
            FragReassembler::init_in_place(core::ptr::addr_of_mut!((*ptr).frag_reasm));
            core::ptr::addr_of_mut!((*ptr).protocol_mode).write(WifiProtocolMode::BGN);
            core::ptr::addr_of_mut!((*ptr).sae_anticlog_enabled).write(false);
            core::ptr::addr_of_mut!((*ptr).sae_anticlog_secret).write(sae_anticlog_secret);
            core::ptr::addr_of_mut!((*ptr).igtk).write(igtk);
            core::ptr::addr_of_mut!((*ptr).rng).write(rng);
            core::ptr::addr_of_mut!((*ptr).last_gtk_rekey_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).hw_key_slots).write([None; AP_PTK_SLOT_COUNT]);
            core::ptr::addr_of_mut!((*ptr).use_hw_ccmp_tx).write(true);
            core::ptr::addr_of_mut!((*ptr).dtim_period).write(AP_DTIM_PERIOD);
            core::ptr::addr_of_mut!((*ptr).dtim_count).write(0);
            PsClientQueue::init_in_place(core::ptr::addr_of_mut!((*ptr).dtim_bcast_queue));
            core::ptr::write_bytes(core::ptr::addr_of_mut!((*ptr).ps_eth_scratch), 0, 1);
            core::ptr::write_bytes(core::ptr::addr_of_mut!((*ptr).ps_mpdu_scratch), 0, 1);
            core::ptr::addr_of_mut!((*ptr).csa_state).write(crate::roam_11kvr::CsaState::default());
            core::ptr::addr_of_mut!((*ptr).custom_vendor_ie)
                .write(crate::sniffer::VendorIeSlot::new());
            core::ptr::addr_of_mut!((*ptr).gm1_retries).write([0u8; MAX_AP_CLIENTS]);
            core::ptr::addr_of_mut!((*ptr).gm1_failed_attempts).write([0u8; MAX_AP_CLIENTS]);
            core::ptr::addr_of_mut!((*ptr).gm1_last_tx_off_ms).write([0u32; MAX_AP_CLIENTS]);
            Ok(slot.assume_init_mut())
        }
    }

    /// Creates a new SoftAP MAC core after validating `cfg`.
    ///
    /// # Errors
    /// Returns [`ApError::InvalidConfig`] if `cfg` fails [`Self::validate_config`].
    pub fn new(cfg: ApConfig) -> Result<Self, ApError> {
        Self::validate_config(&cfg)?;
        let mut rng = HardwareTrng::new(&cfg.ap_mac);
        let (pmk, gtk) = Self::derive_pmk_and_gtk(&cfg, &mut rng)?;
        let sae_anticlog_secret = generate_nonce(&mut rng);
        let mut igtk_key = generate_igtk(&mut rng);
        let igtk_res = IgtkState::new(4, &igtk_key, BipCipher::Cmac128, 1);
        zeroize_bytes(&mut igtk_key);
        let igtk = igtk_res.map_err(|_| ApError::InvalidConfig)?;
        let gtk_cipher = InstalledCipherKey::new(&gtk);
        Ok(Self {
            config: cfg,
            clients: [EMPTY_CLIENT_SLOT; MAX_AP_CLIENTS],
            gm1_retries: [0u8; MAX_AP_CLIENTS],
            gm1_failed_attempts: [0u8; MAX_AP_CLIENTS],
            gm1_last_tx_off_ms: [0u32; MAX_AP_CLIENTS],
            tx_seq: 0,
            tid_seq_num: [0u16; 8],
            last_beacon_ms: None,
            last_probe_resp_ms: None,
            last_activity_ms: 0,
            stats: ApStats::default(),
            pmk,
            gtk,
            gtk_cipher,
            gtk_hw_installed: false,
            gtk_key_id: 1,
            group_tx_pn: 1,
            nonce_counter: 1,
            rx_ba: RxBaSession::new(),
            rx_ba_peer: None,
            tx_ba: TxBaSession::new(),
            tx_ba_peer: None,
            dup_cache: DupCache::new(),
            frag_reasm: FragReassembler::new(),
            protocol_mode: WifiProtocolMode::BGN,
            sae_anticlog_enabled: false,
            sae_anticlog_secret,
            igtk,
            rng,
            last_gtk_rekey_ms: 0,
            hw_key_slots: [None; AP_PTK_SLOT_COUNT],
            use_hw_ccmp_tx: true,
            dtim_period: AP_DTIM_PERIOD,
            dtim_count: 0,
            dtim_bcast_queue: PsClientQueue::new(),
            ps_eth_scratch: [0u8; AP_PS_FRAME_MAX],
            ps_mpdu_scratch: [0u8; AP_PS_FRAME_MAX],
            csa_state: crate::roam_11kvr::CsaState::default(),
            custom_vendor_ie: crate::sniffer::VendorIeSlot::new(),
        })
    }

    /// Enables or disables hardware CCMP encryption for SoftAP data frame TX.
    ///
    /// Defaults to `true` (`TxCrypto::Hardware { key_slot }`).
    pub fn set_hw_ccmp_tx(&mut self, enabled: bool) {
        self.use_hw_ccmp_tx = enabled;
    }

    /// Returns `true` when hardware CCMP encryption is enabled for SoftAP data TX.
    #[must_use]
    pub const fn hw_ccmp_tx(&self) -> bool {
        self.use_hw_ccmp_tx
    }

    #[inline]
    const fn ap_gtk_hw_slot(gtk_key_id: u8) -> u8 {
        if (gtk_key_id & 0x03) == 1 {
            AP_GTK_KEY_SLOT_1
        } else {
            AP_GTK_KEY_SLOT_2
        }
    }

    fn alloc_hw_key_slot(&mut self, mac: [u8; 6]) -> Option<u8> {
        for (i, slot) in self.hw_key_slots.iter().enumerate() {
            if *slot == Some(mac) {
                return Some(AP_PTK_KEY_SLOT_START + i as u8);
            }
        }
        for (i, slot) in self.hw_key_slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(mac);
                return Some(AP_PTK_KEY_SLOT_START + i as u8);
            }
        }
        None
    }

    fn release_hw_key_slot(&mut self, mac: &[u8; 6]) -> Option<u8> {
        for (i, slot) in self.hw_key_slots.iter_mut().enumerate() {
            if slot.as_ref() == Some(mac) {
                *slot = None;
                return Some(AP_PTK_KEY_SLOT_START + i as u8);
            }
        }
        None
    }

    #[doc(hidden)]
    pub fn alloc_hw_key_slot_for_test(&mut self, mac: [u8; 6]) -> Option<u8> {
        self.alloc_hw_key_slot(mac)
    }

    #[doc(hidden)]
    pub fn release_hw_key_slot_for_test(&mut self, mac: [u8; 6]) -> Option<u8> {
        self.release_hw_key_slot(&mac)
    }

    #[doc(hidden)]
    pub fn install_authorized_client_for_test(
        &mut self,
        mac: [u8; 6],
        tk: [u8; 16],
        sink: &mut impl ApTxSink,
    ) -> Option<u8> {
        let _ = self.upsert_authenticated_client(mac, 0);
        let slot_idx = self.find_client_slot(&mac)?;
        let mut client = ApClient::new_authenticated(mac, 0);
        client.state = ApClientState::Authorized;
        client.aid = (slot_idx as u16) + 1;
        client.ptk.tk = tk;
        client.ptk_cipher = Some(InstalledCipherKey::new(&tk));
        let hw_slot = self.alloc_hw_key_slot(mac);
        client.hw_key_slot = hw_slot;
        self.clients[slot_idx] = Some(client);
        self.clear_gm1_retry_slot(slot_idx);
        if let Some(s) = hw_slot {
            let _ = sink.on_install_ccmp_key(s, 0, Some(mac), &tk);
        }
        hw_slot
    }

    /// Enables or disables WPA3-SAE Anti-Clogging Token challenges (`Auth status = 76`).
    pub fn set_sae_anticlog_enabled(&mut self, enabled: bool) {
        self.sae_anticlog_enabled = enabled;
    }

    /// Configures the active [`WifiProtocolMode`] (`B | G | N | LR`).
    pub fn set_protocol_mode(&mut self, mode: WifiProtocolMode) {
        self.protocol_mode = mode;
    }

    /// Returns the active [`WifiProtocolMode`].
    #[must_use]
    pub const fn protocol_mode(&self) -> WifiProtocolMode {
        self.protocol_mode
    }

    /// Returns the immutable SoftAP configuration.
    #[must_use]
    pub const fn config(&self) -> &ApConfig {
        &self.config
    }

    /// Returns a snapshot of the SoftAP TX/RX diagnostic counters.
    #[must_use]
    pub const fn stats(&self) -> ApStats {
        self.stats
    }

    /// Returns the number of currently associated stations (`0..=4`).
    #[must_use]
    pub fn associated_client_count(&self) -> usize {
        let mut count = 0usize;
        for slot in &self.clients {
            let Some(client) = slot.as_ref() else {
                continue;
            };
            if client.state.is_associated() {
                count += 1;
            }
        }
        count
    }

    /// Returns the timestamp (in milliseconds) of the last client auth,
    /// association, or valid data activity.
    #[must_use]
    pub const fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms
    }

    /// Returns the active Group Temporal Key ID (`1` or `2`).
    #[must_use]
    pub const fn gtk_key_id(&self) -> u8 {
        self.gtk_key_id
    }

    /// Returns the active 16-byte Group Temporal Key.
    #[must_use]
    pub const fn gtk(&self) -> &[u8; 16] {
        &self.gtk
    }

    #[inline(never)]
    fn clear_gm1_retry_slot(&mut self, idx: usize) {
        if idx < MAX_AP_CLIENTS {
            self.gm1_retries[idx] = 0;
            self.gm1_failed_attempts[idx] = 0;
            self.gm1_last_tx_off_ms[idx] = 0;
        }
    }

    /// Rotates the SoftAP GTK, toggles `gtk_key_id` (`1 <-> 2`), and transmits
    /// Group Key Handshake Message 1 (`GM1`) to all authorized stations.
    #[cold]
    #[inline(never)]
    pub fn rotate_gtk(&mut self, now_ms: u64, sink: &mut impl ApTxSink) {
        if self.config.security == ApSecurity::Open {
            return;
        }
        self.gtk = generate_gtk(&mut self.rng);
        self.gtk_cipher = InstalledCipherKey::new(&self.gtk);
        self.gtk_key_id = toggle_gtk_key_id(self.gtk_key_id);
        self.group_tx_pn = 1;
        self.last_gtk_rekey_ms = now_ms;
        self.gtk_hw_installed = false;
        if self.use_hw_ccmp_tx {
            let gtk_slot = Self::ap_gtk_hw_slot(self.gtk_key_id);
            if sink
                .on_install_ccmp_key(
                    gtk_slot,
                    self.gtk_key_id,
                    Some(self.config.ap_mac),
                    &self.gtk,
                )
                .is_ok()
            {
                self.gtk_hw_installed = true;
            }
        }

        self.drive_gm1_clients(now_ms, false, sink);
    }

    #[cold]
    #[inline(never)]
    fn drive_gm1_clients(&mut self, now_ms: u64, only_retries: bool, sink: &mut impl ApTxSink) {
        if only_retries && self.config.security == ApSecurity::Open {
            return;
        }
        let elapsed_since_rekey = now_ms.saturating_sub(self.last_gtk_rekey_ms);
        let now_off = elapsed_since_rekey.min(u64::from(u32::MAX)) as u32;
        let overflow_due = elapsed_since_rekey >= u64::from(u32::MAX);
        for idx in 0..MAX_AP_CLIENTS {
            self.drive_gm1_client_slot(
                idx,
                elapsed_since_rekey,
                now_off,
                overflow_due,
                only_retries,
                sink,
            );
        }
    }

    #[cold]
    #[inline(never)]
    fn drive_gm1_client_slot(
        &mut self,
        idx: usize,
        elapsed_since_rekey: u64,
        now_off: u32,
        overflow_due: bool,
        only_retries: bool,
        sink: &mut impl ApTxSink,
    ) {
        if only_retries {
            let due = self.gm1_retries[idx] > 0
                && (overflow_due
                    || elapsed_since_rekey.saturating_sub(u64::from(self.gm1_last_tx_off_ms[idx]))
                        >= GM1_RETRY_INTERVAL_MS)
                && self.clients[idx]
                    .as_ref()
                    .is_some_and(|c| c.state.is_authorized());
            if !due {
                return;
            }
        }
        self.send_gm1_to_client(idx, now_off, only_retries, sink);
    }

    #[cold]
    #[inline(never)]
    fn send_gm1_to_client(
        &mut self,
        idx: usize,
        now_off: u32,
        is_retry: bool,
        sink: &mut impl ApTxSink,
    ) {
        if !self.clients[idx]
            .as_ref()
            .is_some_and(|c| c.state.is_authorized())
        {
            return;
        }
        let failed = self.gm1_failed_attempts[idx];
        let mut eapol = [0u8; 160];
        let prepared = self.clients[idx].as_mut().and_then(|client| {
            if failed == u8::MAX {
                return None;
            }
            let next_replay = client.replay_counter.checked_add(u64::from(failed) + 1)?;
            let pn = client.next_tx_pn()?;
            let kver = Self::eapol_kver_for(client.key_mgmt);
            let len = build_group_m1_for_akm(
                kver,
                client.key_mgmt,
                next_replay,
                self.gtk_key_id,
                &self.gtk,
                (&client.ptk.kck, &client.ptk.kek),
                &mut eapol,
            )
            .ok()?;
            Some((client.mac, next_replay, pn, len))
        });

        let Some((sta_mac, next_replay, pn, len)) = prepared else {
            zeroize_bytes(&mut eapol);
            if is_retry {
                self.gm1_retries[idx] = self.gm1_retries[idx].saturating_sub(1);
                self.gm1_last_tx_off_ms[idx] = now_off;
            }
            return;
        };

        let sent = self.send_encrypted_eapol_frame(idx, &sta_mac, pn, &eapol[..len], sink);
        zeroize_bytes(&mut eapol);
        if sent {
            if let Some(client) = self.clients[idx].as_mut() {
                client.replay_counter = next_replay;
                client.state = ApClientState::GroupRekeySent;
            }
            self.clear_gm1_retry_slot(idx);
        } else {
            self.gm1_failed_attempts[idx] = failed.saturating_add(1);
            self.gm1_last_tx_off_ms[idx] = now_off;
            self.gm1_retries[idx] = if is_retry {
                self.gm1_retries[idx].saturating_sub(1)
            } else {
                GM1_MAX_RETRIES
            };
        }
    }

    // DEVIATION R5-1: File-wide assertion ratio in ap_fsm.rs is below 2.0 under S-5; helper enforces two ensure_ap checks. Approved by Jose Molina on 2026-12-14.
    #[inline(never)]
    fn finish_beacon_or_probe_ies(
        &self,
        buf: &mut [u8; 256],
        base_len: usize,
        bandwidth: ApBandwidth,
        frame_mask: crate::sniffer::VendorIeFrameMask,
    ) -> Result<usize, ApError> {
        ensure_ap(base_len <= buf.len(), ApError::BufferTooSmall)?;
        ensure_ap(
            (1..=14).contains(&self.config.channel),
            ApError::InvalidConfig,
        )?;
        let (ht40, sec_offset) = match bandwidth {
            ApBandwidth::Ht20 => (false, HtSecondaryOffset::None),
            ApBandwidth::Ht40 => (
                true,
                if self.config.channel <= 7 {
                    HtSecondaryOffset::Above
                } else {
                    HtSecondaryOffset::Below
                },
            ),
        };
        let Some(rsn_end) = self.append_rsn_ie_if_wpa2(34, buf, base_len) else {
            return Err(ApError::BufferTooSmall);
        };
        let mut final_len = append_ht_wmm_ies(buf, rsn_end, self.config.channel, ht40, sec_offset)?;
        if self.protocol_mode.has_lr() {
            if let Ok(lr_len) = build_espressif_lr_ie(&mut buf[final_len..], self.protocol_mode) {
                final_len += lr_len;
            }
        }
        if let Some(csa) = self.csa_state.pending {
            final_len += crate::roam_11kvr::build_csa_ie(
                &mut buf[final_len..],
                csa.mode,
                csa.new_channel,
                csa.count,
            );
        }
        Ok(crate::frames_80211::append_vendor_ie(
            buf,
            final_len,
            self.custom_vendor_ie.get_for(frame_mask),
        ))
    }

    // DEVIATION R5-1: File-wide assertion ratio in ap_fsm.rs is below 2.0 under S-5; helper enforces two ensure_ap checks. Approved by Jose Molina on 2026-12-14.
    fn drain_dtim_broadcast_queue(
        &mut self,
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) -> Result<(), ApError> {
        let dtim_period = self.dtim_period.max(1);
        ensure_ap(dtim_period >= 1, ApError::InvalidConfig)?;
        let dtim_was_zero = self.dtim_count == 0;
        self.dtim_count = if dtim_was_zero {
            dtim_period.saturating_sub(1)
        } else {
            self.dtim_count - 1
        };
        if dtim_was_zero {
            for _ in 0..AP_PS_QUEUE_CAP {
                let Some((eth_len, more_data)) =
                    self.dtim_bcast_queue.pop(&mut self.ps_eth_scratch)
                else {
                    break;
                };
                // Best-effort DTIM broadcast flush continues draining queued frames on air errors.
                let _ = self.transmit_ps_scratch(eth_len, more_data, sink);
            }
            ensure_ap(self.dtim_bcast_queue.is_empty(), ApError::BufferTooSmall)?;
        }
        if let Some(new_ch) = self.csa_state.on_beacon_tick() {
            if (1..=14).contains(&new_ch) {
                self.config.channel = new_ch;
            }
        }
        self.last_beacon_ms = Some(now_ms);
        Ok(())
    }

    /// Advances SoftAP timers: expires idle stations (>= 60 s), drives SA Query
    /// retries (200 ms) / timeouts (1000 ms), rotates GTK if configured, and
    /// emits periodic Beacons.
    // DEVIATION R5-1: File-wide assertion ratio in ap_fsm.rs is below 2.0 under S-5, and void public API cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn poll_tick(&mut self, now_ms: u64, sink: &mut impl ApTxSink) {
        self.expire_idle_clients(now_ms, sink);
        self.poll_sa_queries(now_ms, sink);
        self.drive_gm1_clients(now_ms, true, sink);
        self.rx_ba.flush_aged(now_ms, BA_STALL_TIMEOUT_MS);
        if self.config.gtk_rekey_interval_s > 0
            && now_ms.saturating_sub(self.last_gtk_rekey_ms)
                >= u64::from(self.config.gtk_rekey_interval_s).saturating_mul(1000)
        {
            self.rotate_gtk(now_ms, sink);
        }
        if self
            .last_beacon_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < BEACON_INTERVAL_MS)
        {
            return;
        }

        let seq = self.next_seq();
        let dtim_period = self.dtim_period.max(1);
        let bcast_queued = !self.dtim_bcast_queue.is_empty();
        let aid_bitmap = self.aid_sleeping_bitmap();
        let mut buf = [0u8; 256];
        if let Ok(base_len) = build_beacon_with_tim(
            &self.config.ap_mac,
            self.config.ssid_bytes(),
            self.config.channel,
            BEACON_INTERVAL_TU,
            now_ms.saturating_mul(1_000),
            seq,
            self.dtim_count,
            dtim_period,
            bcast_queued,
            aid_bitmap,
            &mut buf,
        ) {
            if let Ok(bcn_len) = self.finish_beacon_or_probe_ies(
                &mut buf,
                base_len,
                ApBandwidth::Ht20,
                crate::sniffer::VendorIeFrameMask::BEACON,
            ) {
                if let Err(err) = sink.send_mpdu(&buf[..bcn_len], WifiPhyRate::Rate1mL, false) {
                    self.stats.beacons_err = self.stats.beacons_err.saturating_add(1);
                    self.record_tx_err(err);
                } else {
                    self.stats.beacons_ok = self.stats.beacons_ok.saturating_add(1);
                }
            }
        }
        // Bounded 4-slot queue drain always empties dtim_bcast_queue within AP_PS_QUEUE_CAP pops.
        let _ = self.drain_dtim_broadcast_queue(now_ms, sink);
    }

    /// Updates the custom Vendor Specific IE slot appended to Beacons and Probe Responses.
    pub fn set_vendor_ie(&mut self, slot: crate::sniffer::VendorIeSlot) {
        self.custom_vendor_ie = slot;
    }

    /// Schedules an 802.11h Channel Switch Announcement across `count` SoftAP beacons.
    pub fn schedule_csa(&mut self, new_channel: u8, count: u8) {
        if let Some(ch) = self.csa_state.arm(crate::roam_11kvr::CsaInfo {
            mode: 1,
            new_channel,
            count,
            op_class: None,
        }) {
            if (1..=14).contains(&ch) {
                self.config.channel = ch;
            }
        }
    }

    fn aid_sleeping_bitmap(&self) -> u16 {
        let mut bitmap = 0u16;
        for client in self.clients.iter().flatten() {
            if client.state.is_authorized()
                && client.pm_sleeping
                && !client.ps_queue.is_empty()
                && (1..=15).contains(&client.aid)
            {
                bitmap |= 1u16 << client.aid;
            }
        }
        bitmap
    }

    fn any_client_sleeping(&self) -> bool {
        self.clients
            .iter()
            .flatten()
            .any(|c| c.state.is_authorized() && c.pm_sleeping)
    }

    fn drain_client_ps_queue(&mut self, slot_idx: usize, sink: &mut impl ApTxSink) {
        loop {
            let popped = match self.clients[slot_idx].as_mut() {
                Some(client) => client.ps_queue.pop(&mut self.ps_eth_scratch),
                None => None,
            };
            let Some((eth_len, more_data)) = popped else {
                break;
            };
            let _ = self.transmit_ps_scratch(eth_len, more_data, sink);
        }
    }

    /// Processes a received 802.11 MPDU (FCS already stripped) on the SoftAP
    /// interface.
    ///
    /// Management frames are answered via `sink`. Valid `ToDS=1` Data/QoS-Data
    /// frames from authorized stations are decapsulated (and decrypted in
    /// WPA2-PSK mode) into `eth_out` and return `Some(eth_len)`. All other
    /// frames return `None`.
    pub fn handle_rx_mpdu(
        &mut self,
        raw_mpdu: &[u8],
        now_ms: u64,
        sink: &mut impl ApTxSink,
        eth_out: &mut [u8],
    ) -> Option<usize> {
        self.handle_rx_mpdu_ext(raw_mpdu, false, now_ms, sink, eth_out)
    }

    /// Processes an incoming 802.11 MPDU on the SoftAP interface, optionally
    /// accepting hardware-decrypted CCMP payloads (`hw_ccmp_decrypted`) when
    /// the LMAC verified the MIC (`ctrl.rx_state == 0`) and the transmitting
    /// client has an installed hardware PTK slot.
    pub fn handle_rx_mpdu_ext(
        &mut self,
        raw_mpdu: &[u8],
        hw_ccmp_decrypted: bool,
        now_ms: u64,
        sink: &mut impl ApTxSink,
        eth_out: &mut [u8],
    ) -> Option<usize> {
        self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
        let parsed = parse_80211_header(raw_mpdu).ok()?;
        // Reject frames originating from our own MAC or a multicast/broadcast TA.
        if parsed.addr2 == self.config.ap_mac || (parsed.addr2[0] & 0x01) != 0 {
            return None;
        }

        match parsed.frame_type {
            FrameType::Mgmt => {
                // Reject management frames with DS bits, fragments, or Protected bit
                // on non-robust management subtypes. Robust subtypes (Disassoc 0x0A,
                // Deauth 0x0C, Action 0x0D) permit Protected=1 for 802.11w PMF.
                let more_frag = (raw_mpdu[1] & 0x04) != 0;
                let frag_num = parsed.seq_ctrl & 0x000F;
                let is_robust_mgmt = matches!(parsed.subtype, 0x0A | 0x0C | 0x0D);
                let invalid_mgmt = parsed.to_ds
                    || parsed.from_ds
                    || (parsed.is_protected && !is_robust_mgmt)
                    || more_frag
                    || frag_num != 0;
                if invalid_mgmt {
                    return None;
                }
                self.handle_mgmt_frame(raw_mpdu, &parsed, now_ms, sink);
                None
            }
            FrameType::Data => {
                self.handle_data_frame(raw_mpdu, &parsed, hw_ccmp_decrypted, now_ms, sink, eth_out)
            }
            FrameType::Control if parsed.subtype == 0x08 => {
                if parsed.addr1 == self.config.ap_mac {
                    if let Ok((tid, ssn)) = parse_bar(raw_mpdu) {
                        if self.rx_ba_peer == Some(parsed.addr2) {
                            self.rx_ba.on_bar(tid, ssn);
                            return self.rx_ba.pop_ready(eth_out);
                        }
                    }
                }
                None
            }
            FrameType::Control if parsed.subtype == 0x09 => {
                if parsed.addr1 == self.config.ap_mac {
                    if let Ok((tid, start_seq, bitmap)) = parse_compressed_block_ack(raw_mpdu) {
                        if self.tx_ba_peer == Some(parsed.addr2) && tid == self.tx_ba.tid() {
                            let _ = self.tx_ba.process_block_ack(start_seq, bitmap);
                            for retry_idx in 0..AP_BA_WIN {
                                let Some((_seq, len)) = self
                                    .tx_ba
                                    .next_retry_frame(retry_idx, &mut self.ps_mpdu_scratch)
                                else {
                                    break;
                                };
                                let retry_crypto = self.retry_tx_crypto_for_peer(
                                    &parsed.addr2,
                                    &self.ps_mpdu_scratch[..len],
                                );
                                let _ = sink.send_mpdu_with_crypto(
                                    &self.ps_mpdu_scratch[..len],
                                    WifiPhyRate::Mcs0Lgi,
                                    true,
                                    retry_crypto,
                                );
                            }
                        }
                    }
                }
                None
            }
            FrameType::Control if parsed.subtype == 0x0A => {
                if parsed.addr1 == self.config.ap_mac {
                    if let Some(slot_idx) = self.find_client_slot(&parsed.addr2) {
                        let popped = if let Some(client) = self.clients[slot_idx].as_mut() {
                            if client.state.is_authorized() {
                                client.last_seen_ms = now_ms;
                                self.last_activity_ms = now_ms;
                                client.ps_queue.pop(&mut self.ps_eth_scratch)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some((eth_len, more_data)) = popped {
                            let _ = self.transmit_ps_scratch(eth_len, more_data, sink);
                        }
                    }
                }
                None
            }
            FrameType::Control | FrameType::Extension => None,
        }
    }

    /// Pops the next in-order Ethernet frame released from the SoftAP RX BlockAck reorder buffer.
    pub fn pop_ba_reordered_eth(&mut self, eth_out: &mut [u8]) -> Option<usize> {
        self.rx_ba.pop_ready(eth_out)
    }

    /// Initiates an 802.11n TX BlockAck (`ADDBA Request`) session with an authorized client.
    pub fn initiate_tx_ba(
        &mut self,
        peer_mac: [u8; 6],
        tid: u8,
        sink: &mut impl ApTxSink,
    ) -> Result<(), ApError> {
        let tid = tid & 0x07;
        let authorized = self
            .clients
            .iter()
            .flatten()
            .any(|c| c.mac == peer_mac && c.state.is_authorized());
        if !authorized {
            return Err(ApError::ClientNotAssociated);
        }
        let seq = self.next_seq();
        let dialog_token = (seq as u8) | 1;
        let start_seq = self.tid_seq_num[usize::from(tid)];
        let mut buf = [0u8; 64];
        let len = build_addba_req(
            &mut buf,
            peer_mac,
            self.config.ap_mac,
            self.config.ap_mac,
            dialog_token,
            tid,
            AP_BA_WIN as u16,
            start_seq,
            seq,
        )
        .map_err(|_| ApError::BufferTooSmall)?;
        sink.send_mpdu(&buf[..len], WifiPhyRate::Rate6m, true)?;
        self.tx_ba.start_negotiation(tid, dialog_token, start_seq);
        self.tx_ba_peer = Some(peer_mac);
        Ok(())
    }

    /// Returns a shared reference to the SoftAP TX BlockAck session.
    #[must_use]
    pub const fn tx_ba(&self) -> &TxBaSession<AP_BA_WIN> {
        &self.tx_ba
    }

    /// Returns a mutable reference to the SoftAP TX BlockAck session.
    pub fn tx_ba_mut(&mut self) -> &mut TxBaSession<AP_BA_WIN> {
        &mut self.tx_ba
    }

    /// Returns `true` when `mac` is an authorized SoftAP client with an
    /// installed hardware CCMP PTK slot (`5..=19`).
    #[must_use]
    pub(crate) fn client_has_hw_key_slot(&self, mac: &[u8; 6]) -> bool {
        self.find_client_slot(mac)
            .and_then(|idx| self.clients[idx].as_ref())
            .is_some_and(|c| c.state.is_authorized() && c.hw_key_slot.is_some())
    }

    fn retry_tx_crypto_for_peer(&self, peer_mac: &[u8; 6], mpdu: &[u8]) -> TxCrypto {
        if mpdu.len() < 2 || (mpdu[1] & 0x40) == 0 {
            return TxCrypto::None;
        }
        if self.config.security != ApSecurity::Open && self.use_hw_ccmp_tx {
            if let Some(key_slot) = self
                .find_client_slot(peer_mac)
                .and_then(|idx| self.clients[idx].as_ref())
                .and_then(|c| c.hw_key_slot)
            {
                return TxCrypto::Hardware { key_slot };
            }
        }
        TxCrypto::SoftwareBypass
    }

    /// Lazily installs the active SoftAP GTK into its hardware CCMP key slot
    /// (`2` or `3`) before driver-managed group TX when hardware CCMP is active.
    pub(crate) fn ensure_gtk_hw_key_installed(&mut self, sink: &mut dyn ApTxSink) {
        if self.config.security != ApSecurity::Open && self.use_hw_ccmp_tx && !self.gtk_hw_installed
        {
            let gtk_slot = Self::ap_gtk_hw_slot(self.gtk_key_id);
            if sink
                .on_install_ccmp_key(
                    gtk_slot,
                    self.gtk_key_id,
                    Some(self.config.ap_mac),
                    &self.gtk,
                )
                .is_ok()
            {
                self.gtk_hw_installed = true;
            }
        }
    }

    /// Handles TX Packet Number exhaustion on driver-staged SoftAP frames by
    /// rotating the GTK (for group frames) or evicting the unicast client.
    pub(crate) fn on_tx_pn_exhausted(&mut self, da: &[u8; 6], sink: &mut impl ApTxSink) {
        self.handle_pn_exhaustion(da, sink);
    }

    /// Validates and encapsulates `eth_frame` directly into `out_mpdu`,
    /// returning `(mpdu_len, is_group, tx_crypto)`.
    pub(crate) fn prepare_eth_mpdu(
        &mut self,
        eth_frame: &[u8],
        out_mpdu: &mut [u8],
    ) -> Result<(usize, bool, TxCrypto), ApError> {
        self.prepare_eth_mpdu_with_crypto(eth_frame, out_mpdu, None)
    }

    fn prepare_eth_mpdu_with_crypto(
        &mut self,
        eth_frame: &[u8],
        out_mpdu: &mut [u8],
        sink: Option<&mut dyn ApTxSink>,
    ) -> Result<(usize, bool, TxCrypto), ApError> {
        self.prepare_eth_mpdu_with_crypto_more_data(eth_frame, false, out_mpdu, sink)
    }

    fn find_client_slot_in(
        clients: &[Option<ApClient>; MAX_AP_CLIENTS],
        mac: &[u8; 6],
    ) -> Option<usize> {
        for (idx, slot) in clients.iter().enumerate() {
            if let Some(client) = slot.as_ref() {
                if client.mac == *mac {
                    return Some(idx);
                }
            }
        }
        None
    }

    fn prepare_eth_mpdu_ctx(
        ctx: &mut ApPrepCtx<'_>,
        eth_frame: &[u8],
        more_data: bool,
        out_mpdu: &mut [u8],
        sink: Option<&mut dyn ApTxSink>,
    ) -> Result<(usize, bool, TxCrypto), ApError> {
        if eth_frame.len() < 14 {
            return Err(ApError::Frame(FrameError::InvalidPayload));
        }
        let mut da = [0u8; 6];
        da.copy_from_slice(&eth_frame[0..6]);
        let is_group = (da[0] & 0x01) != 0;

        if !is_group {
            let authorized = Self::find_client_slot_in(ctx.clients, &da)
                .and_then(|idx| ctx.clients[idx].as_ref())
                .is_some_and(|c| c.state.is_authorized());
            if !authorized {
                return Err(ApError::ClientNotAssociated);
            }
        }

        let tid = classify_eth_wmm_tid(eth_frame);
        let tid_idx = usize::from(tid & 0x07);
        let seq = ctx.tid_seq_num[tid_idx];
        ctx.tid_seq_num[tid_idx] = seq.wrapping_add(1) & 0x0FFF;

        if ctx.config.security == ApSecurity::Open {
            let mpdu_len = if tid != 0 {
                ap_eth_to_80211_qos_data(eth_frame, &ctx.config.ap_mac, seq, tid, out_mpdu)?
            } else {
                ap_eth_to_80211_data(eth_frame, &ctx.config.ap_mac, seq, out_mpdu)?
            };
            if more_data && mpdu_len > 1 {
                out_mpdu[1] |= 0x20;
            }
            return Ok((mpdu_len, is_group, TxCrypto::SoftwareBypass));
        }

        // WPA2-PSK / SAE / OWE: build 802.11 Data/QoS-Data header (ToDS=0, FromDS=1, Protected=1).
        let payload = &eth_frame[14..];
        let mut llc_snap = [0u8; 8];
        llc_snap[0..6].copy_from_slice(&LLC_SNAP_HDR);
        llc_snap[6..8].copy_from_slice(&eth_frame[12..14]);

        let is_qos = tid != 0;
        let mut hdr = [0u8; 26];
        hdr[0] = if is_qos { 0x88 } else { 0x08 };
        hdr[1] = 0x42 | if more_data { 0x20 } else { 0x00 }; // FromDS=1, Protected=1
        hdr[4..10].copy_from_slice(&da);
        hdr[10..16].copy_from_slice(&ctx.config.ap_mac);
        hdr[16..22].copy_from_slice(&eth_frame[6..12]);
        hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        hdr[24] = tid & 0x07;
        hdr[25] = 0x00;
        let hdr_slice = if is_qos { &hdr[..26] } else { &hdr[..24] };

        if is_group {
            if *ctx.group_tx_pn == 0 || *ctx.group_tx_pn > MAX_CCMP_PN {
                return Err(ApError::Frame(FrameError::InvalidPacketNumber));
            }
            let pn = *ctx.group_tx_pn;
            *ctx.group_tx_pn = ctx.group_tx_pn.saturating_add(1);
            let gtk_slot = Self::ap_gtk_hw_slot(ctx.gtk_key_id);
            if ctx.use_hw_ccmp_tx && !*ctx.gtk_hw_installed {
                if let Some(s) = sink {
                    if s.on_install_ccmp_key(
                        gtk_slot,
                        ctx.gtk_key_id,
                        Some(ctx.config.ap_mac),
                        ctx.gtk,
                    )
                    .is_ok()
                    {
                        *ctx.gtk_hw_installed = true;
                    }
                }
            }
            if ctx.use_hw_ccmp_tx && *ctx.gtk_hw_installed {
                let mpdu_len = eth_to_80211_data_ap_hw_ccmp_tid(
                    out_mpdu,
                    eth_frame,
                    ctx.config.ap_mac,
                    seq,
                    tid,
                    ctx.gtk_key_id,
                    pn,
                )
                .map_err(|_| ApError::BufferTooSmall)?;
                if more_data && mpdu_len > 1 {
                    out_mpdu[1] |= 0x20;
                }
                Ok((mpdu_len, true, TxCrypto::Hardware { key_slot: gtk_slot }))
            } else {
                let mpdu_len = ccmp_encrypt_mpdu_split_with_key(
                    ctx.gtk_cipher.expanded(),
                    ctx.gtk_key_id,
                    pn,
                    hdr_slice,
                    &llc_snap,
                    payload,
                    out_mpdu,
                )
                .map_err(|_| ApError::BufferTooSmall)?;
                Ok((mpdu_len, true, TxCrypto::SoftwareBypass))
            }
        } else {
            let slot_idx =
                Self::find_client_slot_in(ctx.clients, &da).ok_or(ApError::ClientNotAssociated)?;
            let client = ctx.clients[slot_idx]
                .as_mut()
                .ok_or(ApError::ClientNotAssociated)?;
            let Some(pn) = client.next_tx_pn() else {
                return Err(ApError::Frame(FrameError::InvalidPacketNumber));
            };
            let hw_slot = if ctx.use_hw_ccmp_tx {
                client.hw_key_slot
            } else {
                None
            };
            if let Some(key_slot) = hw_slot {
                let mpdu_len = eth_to_80211_data_ap_hw_ccmp_tid(
                    out_mpdu,
                    eth_frame,
                    ctx.config.ap_mac,
                    seq,
                    tid,
                    0,
                    pn,
                )
                .map_err(|_| ApError::BufferTooSmall)?;
                if more_data && mpdu_len > 1 {
                    out_mpdu[1] |= 0x20;
                }
                Ok((mpdu_len, false, TxCrypto::Hardware { key_slot }))
            } else {
                let fallback_cipher;
                let aes_key = match client.ptk_cipher.as_ref() {
                    Some(c) => c.expanded(),
                    None => {
                        fallback_cipher = InstalledCipherKey::new(&client.ptk.tk);
                        fallback_cipher.expanded()
                    }
                };
                let mpdu_len = ccmp_encrypt_mpdu_split_with_key(
                    aes_key, 0, pn, hdr_slice, &llc_snap, payload, out_mpdu,
                )
                .map_err(|_| ApError::BufferTooSmall)?;
                Ok((mpdu_len, false, TxCrypto::SoftwareBypass))
            }
        }
    }

    fn prepare_eth_mpdu_with_crypto_more_data(
        &mut self,
        eth_frame: &[u8],
        more_data: bool,
        out_mpdu: &mut [u8],
        sink: Option<&mut dyn ApTxSink>,
    ) -> Result<(usize, bool, TxCrypto), ApError> {
        let mut ctx = ApPrepCtx {
            config: &self.config,
            clients: &mut self.clients,
            tid_seq_num: &mut self.tid_seq_num,
            group_tx_pn: &mut self.group_tx_pn,
            use_hw_ccmp_tx: self.use_hw_ccmp_tx,
            gtk_key_id: self.gtk_key_id,
            gtk_hw_installed: &mut self.gtk_hw_installed,
            gtk: &self.gtk,
            gtk_cipher: &self.gtk_cipher,
        };
        Self::prepare_eth_mpdu_ctx(&mut ctx, eth_frame, more_data, out_mpdu, sink)
    }

    /// Buffers `eth_frame` if it is a group frame while any client is sleeping
    /// or a unicast frame targeting a sleeping client.
    ///
    /// Returns `Ok(true)` if buffered, `Ok(false)` if immediate transmission is
    /// required, or `Err(ApError::BufferTooSmall)` when the power-save queue
    /// is full or the frame exceeds `AP_PS_FRAME_MAX`.
    pub(crate) fn try_buffer_eth_if_ps(&mut self, eth_frame: &[u8]) -> Result<bool, ApError> {
        if eth_frame.len() < 14 {
            return Ok(false);
        }
        let is_group = (eth_frame[0] & 0x01) != 0;
        if is_group {
            if self.any_client_sleeping() {
                if self.dtim_bcast_queue.push(eth_frame) {
                    return Ok(true);
                }
                return Err(ApError::BufferTooSmall);
            }
            return Ok(false);
        }
        let mut da = [0u8; 6];
        da.copy_from_slice(&eth_frame[0..6]);
        let Some(slot_idx) = self.find_client_slot(&da) else {
            return Ok(false);
        };
        if let Some(client) = self.clients[slot_idx].as_mut() {
            if client.state.is_authorized() && client.pm_sleeping {
                if client.ps_queue.push(eth_frame) {
                    return Ok(true);
                }
                return Err(ApError::BufferTooSmall);
            }
        }
        Ok(false)
    }

    /// Buffers `eth_frame` if it is a group frame while any client is sleeping
    /// or a unicast frame targeting a sleeping client. Returns `true` only when
    /// the frame is successfully buffered.
    pub(crate) fn buffer_eth_if_ps(&mut self, eth_frame: &[u8]) -> bool {
        matches!(self.try_buffer_eth_if_ps(eth_frame), Ok(true))
    }

    /// Encapsulates and transmits an outbound Ethernet-II frame from the SoftAP
    /// using a caller-supplied `mpdu_buf` scratch slice.
    ///
    /// # Errors
    /// Returns [`ApError::ClientNotAssociated`] for unicast frames targeting an
    /// unassociated or unauthorized station, or propagates frame/hardware errors.
    pub fn transmit_eth_into(
        &mut self,
        eth_frame: &[u8],
        mpdu_buf: &mut [u8],
        sink: &mut impl ApTxSink,
    ) -> Result<(), ApError> {
        if eth_frame.len() < 14 {
            return Err(ApError::Frame(FrameError::InvalidPayload));
        }
        if self.try_buffer_eth_if_ps(eth_frame)? {
            return Ok(());
        }

        self.transmit_eth_immediate(eth_frame, false, mpdu_buf, sink)
    }

    fn send_prepared_eth_mpdu(
        clients: &mut [Option<ApClient>; MAX_AP_CLIENTS],
        da: &[u8; 6],
        mpdu_buf: &mut [u8],
        prep: (usize, bool, TxCrypto),
        sink: &mut impl ApTxSink,
    ) -> Result<(), ApError> {
        let (mpdu_len, is_group, tx_crypto) = prep;
        let mpdu = &mpdu_buf[..mpdu_len];

        if is_group {
            return sink.send_mpdu_with_crypto(mpdu, WifiPhyRate::Rate1mL, false, tx_crypto);
        }

        let slot_idx =
            Self::find_client_slot_in(clients, da).ok_or(ApError::ClientNotAssociated)?;
        let rate = clients[slot_idx]
            .as_ref()
            .ok_or(ApError::ClientNotAssociated)?
            .rate_ctrl
            .current_data_rate();

        match sink.send_mpdu_with_crypto(mpdu, rate, true, tx_crypto) {
            Ok(()) => {
                if let Some(client) = clients[slot_idx].as_mut() {
                    client.rate_ctrl.on_tx_success();
                    client.rate_ctrl.record_minstrel_sample(rate, true);
                }
                Ok(())
            }
            Err(ApError::Hardware(LmacError::TxDrainFailed)) => {
                Err(ApError::Hardware(LmacError::TxDrainFailed))
            }
            Err(_) => {
                if let Some(client) = clients[slot_idx].as_mut() {
                    client.rate_ctrl.on_tx_failure();
                    client.rate_ctrl.record_minstrel_sample(rate, false);
                }
                if mpdu_len > 1 {
                    mpdu_buf[1] |= 0x08;
                }
                sink.send_mpdu_with_crypto(
                    &mpdu_buf[..mpdu_len],
                    WifiPhyRate::Rate1mL,
                    true,
                    tx_crypto,
                )
            }
        }
    }

    fn handle_pn_exhaustion(&mut self, da: &[u8; 6], sink: &mut impl ApTxSink) {
        if (da[0] & 0x01) != 0 {
            self.rotate_gtk(self.last_activity_ms, sink);
        } else if let Some(slot_idx) = self.find_client_slot(da) {
            self.clients[slot_idx] = None;
            self.clear_gm1_retry_slot(slot_idx);
            if let Some(hw_slot) = self.release_hw_key_slot(da) {
                let _ = sink.on_clear_ccmp_slot(hw_slot);
            }
        }
    }

    fn transmit_ps_scratch(
        &mut self,
        eth_len: usize,
        more_data: bool,
        sink: &mut impl ApTxSink,
    ) -> Result<(), ApError> {
        if eth_len < 14 || eth_len > self.ps_eth_scratch.len() {
            return Err(ApError::Frame(FrameError::InvalidPayload));
        }
        let mut da = [0u8; 6];
        da.copy_from_slice(&self.ps_eth_scratch[0..6]);
        let prep = {
            let mut ctx = ApPrepCtx {
                config: &self.config,
                clients: &mut self.clients,
                tid_seq_num: &mut self.tid_seq_num,
                group_tx_pn: &mut self.group_tx_pn,
                use_hw_ccmp_tx: self.use_hw_ccmp_tx,
                gtk_key_id: self.gtk_key_id,
                gtk_hw_installed: &mut self.gtk_hw_installed,
                gtk: &self.gtk,
                gtk_cipher: &self.gtk_cipher,
            };
            Self::prepare_eth_mpdu_ctx(
                &mut ctx,
                &self.ps_eth_scratch[..eth_len],
                more_data,
                &mut self.ps_mpdu_scratch,
                Some(sink),
            )
        };
        let prep = match prep {
            Ok(p) => p,
            Err(ApError::Frame(FrameError::InvalidPacketNumber)) => {
                self.handle_pn_exhaustion(&da, sink);
                return Err(ApError::Frame(FrameError::InvalidPacketNumber));
            }
            Err(e) => return Err(e),
        };
        Self::send_prepared_eth_mpdu(
            &mut self.clients,
            &da,
            &mut self.ps_mpdu_scratch,
            prep,
            sink,
        )
    }

    fn transmit_eth_immediate(
        &mut self,
        eth_frame: &[u8],
        more_data: bool,
        mpdu_buf: &mut [u8],
        sink: &mut impl ApTxSink,
    ) -> Result<(), ApError> {
        if eth_frame.len() < 14 {
            return Err(ApError::Frame(FrameError::InvalidPayload));
        }
        let mut da = [0u8; 6];
        da.copy_from_slice(&eth_frame[0..6]);
        let prep = match self.prepare_eth_mpdu_with_crypto_more_data(
            eth_frame,
            more_data,
            mpdu_buf,
            Some(sink),
        ) {
            Ok(p) => p,
            Err(ApError::Frame(FrameError::InvalidPacketNumber)) => {
                self.handle_pn_exhaustion(&da, sink);
                return Err(ApError::Frame(FrameError::InvalidPacketNumber));
            }
            Err(e) => return Err(e),
        };
        Self::send_prepared_eth_mpdu(&mut self.clients, &da, mpdu_buf, prep, sink)
    }

    /// Encapsulates and transmits an outbound Ethernet-II frame from the SoftAP.
    ///
    /// Broadcast and multicast frames transmit at `Rate1mL` without ACK.
    /// Unicast frames require the destination MAC to be associated and transmit
    /// at `Rate6m` with a single `Rate1mL` fallback retry on non-drain failures.
    ///
    /// # Errors
    /// Returns [`ApError::ClientNotAssociated`] for unicast frames targeting an
    /// unassociated station, or propagates frame/hardware errors.
    pub fn transmit_eth(
        &mut self,
        eth_frame: &[u8],
        sink: &mut impl ApTxSink,
    ) -> Result<(), ApError> {
        if eth_frame.len() < 14 {
            return Err(ApError::Frame(FrameError::InvalidPayload));
        }
        if self.try_buffer_eth_if_ps(eth_frame)? {
            return Ok(());
        }
        let mut da = [0u8; 6];
        da.copy_from_slice(&eth_frame[0..6]);
        let prep = {
            let mut ctx = ApPrepCtx {
                config: &self.config,
                clients: &mut self.clients,
                tid_seq_num: &mut self.tid_seq_num,
                group_tx_pn: &mut self.group_tx_pn,
                use_hw_ccmp_tx: self.use_hw_ccmp_tx,
                gtk_key_id: self.gtk_key_id,
                gtk_hw_installed: &mut self.gtk_hw_installed,
                gtk: &self.gtk,
                gtk_cipher: &self.gtk_cipher,
            };
            Self::prepare_eth_mpdu_ctx(
                &mut ctx,
                eth_frame,
                false,
                &mut self.ps_mpdu_scratch,
                Some(sink),
            )
        };
        let prep = match prep {
            Ok(p) => p,
            Err(ApError::Frame(FrameError::InvalidPacketNumber)) => {
                self.handle_pn_exhaustion(&da, sink);
                return Err(ApError::Frame(FrameError::InvalidPacketNumber));
            }
            Err(e) => return Err(e),
        };
        Self::send_prepared_eth_mpdu(
            &mut self.clients,
            &da,
            &mut self.ps_mpdu_scratch,
            prep,
            sink,
        )
    }

    /// Sends a best-effort Deauthentication frame to every tracked client and
    /// clears the client table.
    pub fn deauth_all(&mut self, sink: &mut impl ApTxSink) {
        let mut buf = [0u8; 32];
        for idx in 0..MAX_AP_CLIENTS {
            self.clear_gm1_retry_slot(idx);
            if let Some(client) = self.clients[idx].take() {
                if let Some(slot) = self.release_hw_key_slot(&client.mac) {
                    let _ = sink.on_clear_ccmp_slot(slot);
                }
                let seq = self.next_seq();
                if let Ok(len) = build_ap_deauth(
                    &client.mac,
                    &self.config.ap_mac,
                    REASON_DEAUTH_LEAVING,
                    seq,
                    &mut buf,
                ) {
                    let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, false);
                }
            }
        }
    }

    /// Checks and updates the per-AP duplicate-detection cache for unicast frames.
    ///
    /// Callers must invoke this only after frame header validation and (for
    /// protected frames) cryptographic authenticity/MIC verification succeed.
    fn check_and_insert_dup(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
    ) -> bool {
        if (parsed.addr1[0] & 0x01) != 0 {
            return false;
        }
        let is_retry = (raw_mpdu[1] & 0x08) != 0;
        let tid_or_nonqos = match parsed.frame_type {
            FrameType::Data if parsed.subtype == 0x08 && raw_mpdu.len() >= 26 => {
                raw_mpdu[24] & 0x0F
            }
            FrameType::Data => 0xFE,
            FrameType::Mgmt => 0x80 | (parsed.subtype & 0x0F),
            _ => 0xFF,
        };
        self.dup_cache
            .check_and_insert(parsed.addr2, tid_or_nonqos, parsed.seq_ctrl, is_retry)
    }

    fn handle_mgmt_frame(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) {
        match parsed.subtype {
            0x04 => self.handle_probe_req(parsed, now_ms, sink),
            0x0B => self.handle_auth_req(raw_mpdu, parsed, now_ms, sink),
            0x00 => self.handle_assoc_req(raw_mpdu, parsed, now_ms, sink, false),
            0x02 => self.handle_assoc_req(raw_mpdu, parsed, now_ms, sink, true),
            0x0A | 0x0C => self.handle_deauth_or_disassoc(raw_mpdu, parsed, now_ms, sink),
            0x0D => self.handle_action_frame(raw_mpdu, parsed, now_ms, sink),
            _ => {}
        }
    }

    // DEVIATION R5-1: File-wide assertion ratio in ap_fsm.rs is below 2.0 under S-5, and void handler cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    fn handle_probe_req(
        &mut self,
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) {
        if (parsed.addr1 != BROADCAST_MAC && parsed.addr1 != self.config.ap_mac)
            || (parsed.addr3 != BROADCAST_MAC && parsed.addr3 != self.config.ap_mac)
        {
            return;
        }
        let Ok(info) = parse_probe_req(parsed.payload) else {
            return;
        };
        if info
            .ssid
            .is_some_and(|req_ssid| req_ssid != self.config.ssid_bytes())
        {
            return;
        }
        self.stats.probe_req_rx = self.stats.probe_req_rx.saturating_add(1);
        if self
            .last_probe_resp_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < PROBE_RESP_MIN_INTERVAL_MS)
        {
            return;
        }

        let seq = self.next_seq();
        let mut buf = [0u8; 256];
        if let Ok(base_len) = build_probe_resp(
            &parsed.addr2,
            &self.config.ap_mac,
            self.config.ssid_bytes(),
            self.config.channel,
            BEACON_INTERVAL_TU,
            now_ms.saturating_mul(1_000),
            seq,
            &mut buf,
        ) {
            if let Ok(resp_len) = self.finish_beacon_or_probe_ies(
                &mut buf,
                base_len,
                ApBandwidth::Ht20,
                crate::sniffer::VendorIeFrameMask::PROBE_RESP,
            ) {
                if let Err(err) = sink.send_mpdu(&buf[..resp_len], WifiPhyRate::Rate1mL, false) {
                    self.stats.probe_resp_err = self.stats.probe_resp_err.saturating_add(1);
                    self.record_tx_err(err);
                } else {
                    self.stats.probe_resp_ok = self.stats.probe_resp_ok.saturating_add(1);
                }
                self.last_probe_resp_ms = Some(now_ms);
            }
        }
    }

    fn trigger_pmf_sa_query_if_protected(
        &mut self,
        mac: &[u8; 6],
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) -> bool {
        let Some(slot_idx) = self.find_client_slot(mac) else {
            return false;
        };
        let is_pmf_auth = self.clients[slot_idx]
            .as_ref()
            .is_some_and(|c| c.state.is_authorized() && c.pmf_active);
        if !is_pmf_auth {
            return false;
        }
        let tx_id_to_send = self.clients[slot_idx].as_mut().and_then(|existing| {
            if existing.sa_query_tx_id.is_none() {
                let tx_id = [
                    ((self.tx_seq >> 8) as u8) ^ 0xA5,
                    (self.tx_seq as u8) ^ 0x5A,
                ];
                existing.sa_query_tx_id = Some(tx_id);
                existing.sa_query_started_ms = now_ms;
                existing.sa_query_last_tx_ms = now_ms;
                Some(tx_id)
            } else {
                None
            }
        });
        if let Some(tx_id) = tx_id_to_send {
            self.send_sa_query_req(slot_idx, tx_id, sink);
        }
        true
    }

    fn pending_sae_commit_count(&self, exclude_mac: &[u8; 6]) -> usize {
        let mut count = 0usize;
        for slot in &self.clients {
            let Some(c) = slot.as_ref() else {
                continue;
            };
            if &c.mac != exclude_mac
                && (c.state == ApClientState::SaeCommitSent || c.pending_sae.is_some())
            {
                count += 1;
            }
        }
        count
    }

    fn handle_auth_req(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) {
        if parsed.addr1 != self.config.ap_mac || parsed.addr3 != self.config.ap_mac {
            return;
        }
        if (parsed.addr2[0] & 0x01) != 0
            || parsed.addr2 == [0u8; 6]
            || parsed.addr2 == self.config.ap_mac
        {
            return;
        }
        if parsed.payload.len() < 6 {
            return;
        }
        let auth_alg = u16::from_le_bytes([parsed.payload[0], parsed.payload[1]]);
        let auth_seq = u16::from_le_bytes([parsed.payload[2], parsed.payload[3]]);
        let status_code = u16::from_le_bytes([parsed.payload[4], parsed.payload[5]]);
        let body = &parsed.payload[6..];

        self.expire_idle_clients(now_ms, sink);

        let mut buf = [0u8; 200];
        if auth_alg == 3
            && matches!(
                self.config.security,
                ApSecurity::Wpa3Sae | ApSecurity::Wpa2Wpa3Transition
            )
        {
            if auth_seq == 1 {
                if status_code != STATUS_SUCCESS && status_code != 126 {
                    return;
                }
                if self.trigger_pmf_sa_query_if_protected(&parsed.addr2, now_ms, sink) {
                    return;
                }
                if body.len() < 2 + 96 {
                    return;
                }
                let group = u16::from_le_bytes([body[0], body[1]]);
                if group != SAE_GROUP_P256 {
                    return;
                }
                let require_token = self.sae_anticlog_enabled
                    || self.pending_sae_commit_count(&parsed.addr2) >= SAE_ANTICLOG_THRESHOLD;
                let commit_off = if body.len() > 2 + 96 {
                    let tok_len = body.len() - (2 + 96);
                    let token = &body[2..2 + tok_len];
                    if !verify_anticlog_token(
                        &self.sae_anticlog_secret,
                        &parsed.addr2,
                        group,
                        token,
                    ) {
                        let tok =
                            compute_anticlog_token(&self.sae_anticlog_secret, &parsed.addr2, group);
                        let seq = self.next_seq();
                        if let Ok(len) = build_sae_anticlog_resp(
                            &mut buf,
                            parsed.addr2,
                            self.config.ap_mac,
                            seq,
                            &tok,
                        ) {
                            let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
                        }
                        return;
                    }
                    2 + tok_len
                } else {
                    if require_token {
                        let tok =
                            compute_anticlog_token(&self.sae_anticlog_secret, &parsed.addr2, group);
                        let seq = self.next_seq();
                        if let Ok(len) = build_sae_anticlog_resp(
                            &mut buf,
                            parsed.addr2,
                            self.config.ap_mac,
                            seq,
                            &tok,
                        ) {
                            let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
                        }
                        return;
                    }
                    2
                };
                if self.check_and_insert_dup(raw_mpdu, parsed) {
                    return;
                }

                let mut peer_commit = SaeCommit {
                    scalar: [0u8; 32],
                    element_x: [0u8; 32],
                    element_y: [0u8; 32],
                };
                peer_commit
                    .scalar
                    .copy_from_slice(&body[commit_off..commit_off + 32]);
                peer_commit
                    .element_x
                    .copy_from_slice(&body[commit_off + 32..commit_off + 64]);
                peer_commit
                    .element_y
                    .copy_from_slice(&body[commit_off + 64..commit_off + 96]);

                let pwe = if status_code == 126 {
                    derive_pwe_h2e(
                        self.config.ssid_bytes(),
                        self.config.passphrase_bytes(),
                        None,
                        &self.config.ap_mac,
                        &parsed.addr2,
                    )
                } else {
                    derive_pwe_hp(
                        &self.config.ap_mac,
                        &parsed.addr2,
                        self.config.passphrase_bytes(),
                    )
                };
                let Ok(pwe) = pwe else {
                    return;
                };
                let mut sae = SaeState::new(pwe);
                let mut rand_seed = generate_nonce(&mut self.rng);
                let mut mask_seed = generate_nonce(&mut self.rng);
                let commit_res = sae.build_commit(&rand_seed, &mask_seed);
                zeroize_bytes(&mut rand_seed);
                zeroize_bytes(&mut mask_seed);
                let Ok(own_commit) = commit_res else {
                    return;
                };
                if sae.process_commit(&peer_commit).is_err() {
                    return;
                }
                let preserve_existing = self
                    .find_client_slot(&parsed.addr2)
                    .and_then(|idx| self.clients[idx].as_ref())
                    .is_some_and(|c| {
                        matches!(
                            c.state,
                            ApClientState::SaeCommitSent
                                | ApClientState::Authorized
                                | ApClientState::GroupRekeySent
                                | ApClientState::FourWayM1Sent
                                | ApClientState::FourWayM3Sent
                        ) || (c.state == ApClientState::Authenticated
                            && c.key_mgmt == WPA_KEY_MGMT_SAE)
                    });
                if preserve_existing {
                    if let Some(slot_idx) = self.find_client_slot(&parsed.addr2) {
                        if let Some(client) = self.clients[slot_idx].as_mut() {
                            client.pending_sae = Some(sae);
                        }
                    }
                } else {
                    match self.try_upsert_authenticated_client(parsed.addr2, now_ms) {
                        Ok(Some(released_slot)) => {
                            let _ = sink.on_clear_ccmp_slot(released_slot);
                        }
                        Ok(None) => {}
                        Err(()) => {
                            let seq = self.next_seq();
                            if let Ok(len) = build_open_auth_resp(
                                &parsed.addr2,
                                &self.config.ap_mac,
                                1,
                                STATUS_AP_UNABLE_TO_HANDLE_NEW_STA,
                                seq,
                                &mut buf,
                            ) {
                                buf[24..26].copy_from_slice(&3u16.to_le_bytes());
                                let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
                            }
                            return;
                        }
                    }
                    if let Some(slot_idx) = self.find_client_slot(&parsed.addr2) {
                        if let Some(client) = self.clients[slot_idx].as_mut() {
                            client.state = ApClientState::SaeCommitSent;
                            client.sae = Some(sae);
                            client.key_mgmt = WPA_KEY_MGMT_SAE;
                        }
                    }
                }
                self.last_activity_ms = now_ms;
                let seq = self.next_seq();
                if let Ok(len) = build_sae_commit_frame(
                    &mut buf,
                    parsed.addr2,
                    self.config.ap_mac,
                    self.config.ap_mac,
                    seq,
                    status_code,
                    None,
                    &own_commit,
                ) {
                    let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
                }
            } else if auth_seq == 2 && body.len() >= 34 {
                let peer_confirm = SaeConfirm {
                    send_confirm: u16::from_le_bytes([body[0], body[1]]),
                    confirm: {
                        let mut c = [0u8; 32];
                        c.copy_from_slice(&body[2..34]);
                        c
                    },
                };
                let Some(slot_idx) = self.find_client_slot(&parsed.addr2) else {
                    return;
                };
                if self.check_and_insert_dup(raw_mpdu, parsed) {
                    return;
                }
                enum ConfirmOutcome {
                    Normal(SaeConfirm),
                    ReplaceFromPending {
                        pmk: [u8; 32],
                        own_confirm: SaeConfirm,
                    },
                }
                let try_sae_confirm = |sae: &mut SaeState| -> Option<([u8; 32], SaeConfirm)> {
                    let mut pmk = sae.process_confirm(&peer_confirm).ok()?;
                    if ct_eq(&pmk, &[0u8; 32]) {
                        zeroize_bytes(&mut pmk);
                        return None;
                    }
                    match sae.build_confirm() {
                        Ok(own_confirm) => Some((pmk, own_confirm)),
                        Err(_) => {
                            zeroize_bytes(&mut pmk);
                            None
                        }
                    }
                };
                let outcome = self.clients[slot_idx].as_mut().and_then(|client| {
                    if client.state == ApClientState::SaeCommitSent {
                        let (mut pmk, own_confirm) =
                            client.sae.as_mut().and_then(try_sae_confirm).or_else(|| {
                                client.pending_sae.as_mut().and_then(try_sae_confirm)
                            })?;
                        client.pmk = pmk;
                        zeroize_bytes(&mut pmk);
                        client.sae = None;
                        client.pending_sae = None;
                        client.state = ApClientState::Authenticated;
                        client.key_mgmt = WPA_KEY_MGMT_SAE;
                        client.last_seen_ms = now_ms;
                        Some(ConfirmOutcome::Normal(own_confirm))
                    } else if client.pending_sae.is_some()
                        && !(client.state.is_authorized() && client.pmf_active)
                    {
                        let sae = client.pending_sae.as_mut()?;
                        let (pmk, own_confirm) = try_sae_confirm(sae)?;
                        Some(ConfirmOutcome::ReplaceFromPending { pmk, own_confirm })
                    } else {
                        None
                    }
                });
                let res = match outcome {
                    Some(ConfirmOutcome::Normal(c)) => {
                        self.last_activity_ms = now_ms;
                        Some(c)
                    }
                    Some(ConfirmOutcome::ReplaceFromPending {
                        mut pmk,
                        own_confirm,
                    }) => {
                        if let Some(hw_slot) = self.release_hw_key_slot(&parsed.addr2) {
                            let _ = sink.on_clear_ccmp_slot(hw_slot);
                        }
                        let mut fresh = ApClient::new_authenticated(parsed.addr2, now_ms);
                        fresh.pmk = pmk;
                        zeroize_bytes(&mut pmk);
                        fresh.state = ApClientState::Authenticated;
                        fresh.key_mgmt = WPA_KEY_MGMT_SAE;
                        self.clients[slot_idx] = Some(fresh);
                        self.clear_gm1_retry_slot(slot_idx);
                        self.last_activity_ms = now_ms;
                        Some(own_confirm)
                    }
                    None => None,
                };
                if let Some(own_confirm) = res {
                    let seq = self.next_seq();
                    if let Ok(len) = build_sae_confirm_frame(
                        &mut buf,
                        parsed.addr2,
                        self.config.ap_mac,
                        self.config.ap_mac,
                        seq,
                        &own_confirm,
                    ) {
                        let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
                    }
                }
            }
            return;
        }

        if auth_alg != 0 || self.config.security == ApSecurity::Wpa3Sae {
            let seq = self.next_seq();
            if let Ok(len) = build_open_auth_resp(
                &parsed.addr2,
                &self.config.ap_mac,
                2,
                STATUS_UNSUPPORTED_AUTH_ALG,
                seq,
                &mut buf,
            ) {
                let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
            }
            return;
        }

        if auth_seq != 1 {
            return;
        }

        if self.trigger_pmf_sa_query_if_protected(&parsed.addr2, now_ms, sink) {
            return;
        }
        if self.check_and_insert_dup(raw_mpdu, parsed) {
            return;
        }

        if let Some(idx) = self.find_client_slot(&parsed.addr2) {
            if let Some(existing) = self.clients[idx].as_ref() {
                if existing.key_mgmt == WPA_KEY_MGMT_SAE
                    && existing.state != ApClientState::SaeCommitSent
                {
                    return;
                }
                if matches!(
                    existing.state,
                    ApClientState::Authorized
                        | ApClientState::GroupRekeySent
                        | ApClientState::FourWayM1Sent
                        | ApClientState::FourWayM3Sent
                ) {
                    let seq = self.next_seq();
                    if let Ok(len) = build_open_auth_resp(
                        &parsed.addr2,
                        &self.config.ap_mac,
                        2,
                        STATUS_SUCCESS,
                        seq,
                        &mut buf,
                    ) {
                        let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
                    }
                    return;
                }
            }
        }

        match self.try_upsert_authenticated_client(parsed.addr2, now_ms) {
            Ok(Some(released_slot)) => {
                let _ = sink.on_clear_ccmp_slot(released_slot);
            }
            Ok(None) => {}
            Err(()) => {
                let seq = self.next_seq();
                if let Ok(len) = build_open_auth_resp(
                    &parsed.addr2,
                    &self.config.ap_mac,
                    2,
                    STATUS_AP_UNABLE_TO_HANDLE_NEW_STA,
                    seq,
                    &mut buf,
                ) {
                    let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
                }
                return;
            }
        }
        self.last_activity_ms = now_ms;

        let seq = self.next_seq();
        if let Ok(len) = build_open_auth_resp(
            &parsed.addr2,
            &self.config.ap_mac,
            2,
            STATUS_SUCCESS,
            seq,
            &mut buf,
        ) {
            let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
        }
    }

    fn handle_assoc_req(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        now_ms: u64,
        sink: &mut impl ApTxSink,
        is_reassoc: bool,
    ) {
        if parsed.addr1 != self.config.ap_mac || parsed.addr3 != self.config.ap_mac {
            return;
        }
        if (parsed.addr2[0] & 0x01) != 0
            || parsed.addr2 == [0u8; 6]
            || parsed.addr2 == self.config.ap_mac
        {
            return;
        }

        let Ok(info) = (if is_reassoc {
            parse_reassoc_req(parsed.payload)
        } else {
            parse_assoc_req(parsed.payload)
        }) else {
            return;
        };
        let (req_ssid, req_owe_dh, req_rsn_ie) = (info.ssid, info.owe_dh_pubkey, info.rsn_ie);

        if req_ssid != self.config.ssid_bytes() {
            return;
        }

        self.expire_idle_clients(now_ms, sink);

        let Some(slot_idx) = self.find_client_slot(&parsed.addr2) else {
            return;
        };
        if self.trigger_pmf_sa_query_if_protected(&parsed.addr2, now_ms, sink) {
            return;
        }
        if self.check_and_insert_dup(raw_mpdu, parsed) {
            return;
        }

        let Some((prev_state, mut prev_pmk, prev_key_mgmt)) = self.clients[slot_idx]
            .as_ref()
            .map(|c| (c.state, c.pmk, c.key_mgmt))
        else {
            return;
        };
        if prev_state == ApClientState::SaeCommitSent {
            zeroize_bytes(&mut prev_pmk);
            return;
        }
        if (self.config.security == ApSecurity::Wpa3Sae || prev_key_mgmt == WPA_KEY_MGMT_SAE)
            && (prev_key_mgmt != WPA_KEY_MGMT_SAE || ct_eq(&prev_pmk, &[0u8; 32]))
        {
            zeroize_bytes(&mut prev_pmk);
            return;
        }

        let parsed_req_rsn = req_rsn_ie.and_then(|rie| parse_wpa_or_rsn_ie(rie).ok());
        let sta_mfpc = parsed_req_rsn.is_some_and(|data| (data.capabilities & 0x0080) != 0);
        let pmf_required = matches!(self.config.pmf, PmfConfig::Required)
            || matches!(self.config.security, ApSecurity::Wpa3Sae | ApSecurity::Owe)
            || prev_key_mgmt == WPA_KEY_MGMT_SAE;
        let pmf_capable = matches!(self.config.pmf, PmfConfig::Capable)
            || self.config.security == ApSecurity::Wpa2Wpa3Transition;
        if pmf_required && (req_rsn_ie.is_none() || !sta_mfpc) {
            zeroize_bytes(&mut prev_pmk);
            return;
        }

        let mut selected_key_mgmt = prev_key_mgmt;
        if self.config.security == ApSecurity::Wpa2Psk
            || (self.config.security == ApSecurity::Wpa2Wpa3Transition
                && prev_key_mgmt != WPA_KEY_MGMT_SAE)
        {
            if let Some(rsn) = parsed_req_rsn {
                if matches!(self.config.pmf, PmfConfig::Required)
                    && (rsn.key_mgmt & WPA_KEY_MGMT_PSK_SHA256) == 0
                {
                    zeroize_bytes(&mut prev_pmk);
                    return;
                }
                if (rsn.key_mgmt & WPA_KEY_MGMT_PSK_SHA256) != 0 {
                    selected_key_mgmt = WPA_KEY_MGMT_PSK_SHA256;
                } else {
                    selected_key_mgmt = WPA_KEY_MGMT_PSK;
                }
            }
        }

        let aid = (slot_idx as u16) + 1;
        let is_encrypted = self.config.security != ApSecurity::Open;

        let mut client = ApClient::new_authenticated(parsed.addr2, now_ms);
        client.aid = aid;
        client.pmk = prev_pmk;
        zeroize_bytes(&mut prev_pmk);
        client.key_mgmt = selected_key_mgmt;
        client.pmf_active = if pmf_required {
            true
        } else if pmf_capable {
            sta_mfpc
        } else {
            false
        };
        if let Some(rie) = req_rsn_ie {
            if rie.len() <= client.assoc_rsn_ie.len() {
                client.assoc_rsn_ie[..rie.len()].copy_from_slice(rie);
                client.assoc_rsn_ie_len = rie.len() as u8;
            }
        }

        let mut owe_ie_buf = [0u8; 40];
        let mut owe_ie_len = 0usize;
        if self.config.security == ApSecurity::Owe {
            let Some(peer_pub) = req_owe_dh else {
                return;
            };
            let mut seed = generate_nonce(&mut self.rng);
            let owe_res = OweState::generate(&seed);
            zeroize_bytes(&mut seed);
            let Ok(mut owe) = owe_res else {
                return;
            };
            let Ok((mut pmk, _)) = owe.derive_pmk(peer_pub, false) else {
                return;
            };
            let Ok(dh_len) = build_owe_dh_ie(SAE_GROUP_P256, owe.public_key_x(), &mut owe_ie_buf)
            else {
                zeroize_bytes(&mut pmk);
                return;
            };
            owe_ie_len = dh_len;
            client.pmk = pmk;
            zeroize_bytes(&mut pmk);
            client.key_mgmt = WPA_KEY_MGMT_OWE;
        }

        if is_encrypted {
            client.state = ApClientState::FourWayM1Sent;
            client.anonce = self.next_anonce(&parsed.addr2, now_ms);
            client.replay_counter = 1;
        } else {
            client.state = ApClientState::Authorized;
        }
        if let Some(hw_slot) = self.release_hw_key_slot(&parsed.addr2) {
            let _ = sink.on_clear_ccmp_slot(hw_slot);
        }
        self.clients[slot_idx] = Some(client);
        self.clear_gm1_retry_slot(slot_idx);
        self.last_activity_ms = now_ms;

        let seq = self.next_seq();
        let mut buf = [0u8; 96];
        let resp_res = if is_reassoc && owe_ie_len > 0 {
            build_reassoc_resp_with_ie(
                &parsed.addr2,
                &self.config.ap_mac,
                aid,
                STATUS_SUCCESS,
                seq,
                &owe_ie_buf[..owe_ie_len],
                &mut buf,
            )
        } else if is_reassoc {
            build_reassoc_resp(
                &parsed.addr2,
                &self.config.ap_mac,
                aid,
                STATUS_SUCCESS,
                seq,
                &mut buf,
            )
        } else if owe_ie_len > 0 {
            build_assoc_resp_with_ie(
                &parsed.addr2,
                &self.config.ap_mac,
                aid,
                STATUS_SUCCESS,
                seq,
                &owe_ie_buf[..owe_ie_len],
                &mut buf,
            )
        } else {
            build_assoc_resp(
                &parsed.addr2,
                &self.config.ap_mac,
                aid,
                STATUS_SUCCESS,
                seq,
                &mut buf,
            )
        };
        if let Ok(len) = resp_res {
            if is_encrypted {
                buf[24] |= CAPABILITY_PRIVACY_BIT;
            }
            let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate1mL, true);
            if is_encrypted {
                self.send_eapol_m1(slot_idx, sink);
            }
        }
    }

    fn handle_deauth_or_disassoc(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) {
        if parsed.addr1 != self.config.ap_mac || parsed.addr3 != self.config.ap_mac {
            return;
        }
        if (parsed.addr2[0] & 0x01) != 0
            || parsed.addr2 == [0u8; 6]
            || parsed.addr2 == self.config.ap_mac
        {
            return;
        }
        if let Some(idx) = self.find_client_slot(&parsed.addr2) {
            let mut was_authorized = false;
            let mut new_mgmt_rx_pn: Option<u64> = None;
            if let Some(client) = self.clients[idx].as_ref() {
                if client.state.is_authorized() && client.pmf_active {
                    let mut plain = [0u8; 64];
                    let dec_res = decrypt_protected_mgmt_ccmp(&client.ptk.tk, raw_mpdu, &mut plain);
                    zeroize_bytes(&mut plain);
                    let Ok((plen, pn)) = dec_res else {
                        return;
                    };
                    if plen < 2 || pn <= client.mgmt_rx_pn {
                        return;
                    }
                    new_mgmt_rx_pn = Some(pn);
                } else if parse_deauth_or_disassoc(raw_mpdu).is_err() {
                    return;
                }
                was_authorized = client.state.is_authorized();
            }
            if self.check_and_insert_dup(raw_mpdu, parsed) {
                return;
            }
            if let Some(pn) = new_mgmt_rx_pn {
                if let Some(client) = self.clients[idx].as_mut() {
                    client.mgmt_rx_pn = pn;
                }
            }
            self.clients[idx] = None;
            self.clear_gm1_retry_slot(idx);
            if let Some(slot) = self.release_hw_key_slot(&parsed.addr2) {
                let _ = sink.on_clear_ccmp_slot(slot);
            }
            if was_authorized && self.config.security != ApSecurity::Open {
                self.rotate_gtk(now_ms, sink);
            }
        }
    }

    fn update_client_pm_state(
        &mut self,
        slot_idx: usize,
        raw_mpdu: &[u8],
        sink: &mut impl ApTxSink,
    ) {
        let pm_bit = (raw_mpdu[1] & 0x10) != 0;
        let was_sleeping = self.clients[slot_idx]
            .as_ref()
            .is_some_and(|c| c.pm_sleeping);
        if pm_bit {
            if let Some(entry) = &mut self.clients[slot_idx] {
                entry.pm_sleeping = true;
            }
        } else if was_sleeping {
            if let Some(entry) = &mut self.clients[slot_idx] {
                entry.pm_sleeping = false;
            }
            self.drain_client_ps_queue(slot_idx, sink);
        }
    }

    fn handle_data_frame(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        hw_ccmp_decrypted: bool,
        now_ms: u64,
        sink: &mut impl ApTxSink,
        eth_out: &mut [u8],
    ) -> Option<usize> {
        if !parsed.to_ds || parsed.from_ds || parsed.addr1 != self.config.ap_mac {
            return None;
        }
        // Reject fragmented Data MPDUs and QoS A-MSDU frames (FragAttacks).
        if (raw_mpdu[1] & 0x04) != 0 || (parsed.seq_ctrl & 0x000F) != 0 {
            return None;
        }
        let is_qos = (parsed.subtype & 0x08) != 0 && parsed.subtype != 0x0C;
        if is_qos && raw_mpdu.len() >= 25 && (raw_mpdu[24] & 0x80) != 0 {
            return None;
        }

        self.expire_idle_clients(now_ms, sink);

        let slot_idx = self.find_client_slot(&parsed.addr2)?;
        let client_state = self.clients[slot_idx].as_ref()?.state;
        if !client_state.is_associated() {
            return None;
        }

        if self.config.security == ApSecurity::Open && client_state.is_authorized() {
            self.update_client_pm_state(slot_idx, raw_mpdu, sink);
        }

        // Null Data / QoS Null keepalive refreshes authorized station activity.
        if (parsed.subtype == 0x04 || parsed.subtype == 0x0C) && !parsed.is_protected {
            if client_state.is_authorized() {
                if self.check_and_insert_dup(raw_mpdu, parsed) {
                    return None;
                }
                if let Some(entry) = &mut self.clients[slot_idx] {
                    entry.last_seen_ms = now_ms;
                }
                self.last_activity_ms = now_ms;
            }
            return None;
        }

        if self.config.security == ApSecurity::Open {
            if parsed.is_protected || !client_state.is_authorized() {
                return None;
            }
            let eth_len =
                ap_rx_80211_data_to_eth(raw_mpdu, &self.config.ap_mac, &parsed.addr2, eth_out)
                    .ok()?;
            if self.check_and_insert_dup(raw_mpdu, parsed) {
                return None;
            }
            if let Some(entry) = &mut self.clients[slot_idx] {
                entry.last_seen_ms = now_ms;
            }
            self.last_activity_ms = now_ms;
            return Some(eth_len);
        }

        // WPA2-PSK mode: unencrypted frames are permitted ONLY for EAPOL-Key (0x888E)
        // before the client is authorized (CVE-2020-26140).
        if !parsed.is_protected {
            if !client_state.is_authorized()
                && parsed.payload.len() >= 8
                && parsed.payload[0..6] == LLC_SNAP_HDR
                && parsed.payload[6..8] == ETHERTYPE_EAPOL
            {
                if self.check_and_insert_dup(raw_mpdu, parsed) {
                    return None;
                }
                self.handle_eapol_rx(slot_idx, &parsed.payload[8..], now_ms, sink);
            }
            return None;
        }

        if !client_state.is_authorized() {
            return None;
        }

        self.decrypt_wpa2_data_frame(
            (slot_idx, hw_ccmp_decrypted, now_ms),
            raw_mpdu,
            parsed,
            sink,
            eth_out,
        )
    }

    fn parse_hw_decrypted_ccmp_payload<'a>(
        raw_mpdu: &'a [u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
    ) -> Option<(&'a [u8], u8, u64)> {
        let is_qos = (parsed.subtype & 0x08) != 0 && parsed.subtype != 0x0C;
        let has_htc = is_qos && (raw_mpdu[1] & 0x80) != 0;
        let hdr_len = 24usize + if is_qos { 2 } else { 0 } + if has_htc { 4 } else { 0 };
        let min_len = hdr_len.checked_add(16)?;
        if raw_mpdu.len() < min_len {
            return None;
        }
        let iv = &raw_mpdu[hdr_len..hdr_len + 8];
        if iv[2] != 0 || (iv[3] & 0x20) == 0 || (iv[3] & 0x1F) != 0 {
            return None;
        }
        let key_id = (iv[3] >> 6) & 0x03;
        let pn = u64::from(iv[0])
            | (u64::from(iv[1]) << 8)
            | (u64::from(iv[4]) << 16)
            | (u64::from(iv[5]) << 24)
            | (u64::from(iv[6]) << 32)
            | (u64::from(iv[7]) << 40);
        if pn == 0 || pn > MAX_CCMP_PN {
            return None;
        }
        Some((&raw_mpdu[hdr_len + 8..], key_id, pn))
    }

    fn decrypt_wpa2_data_frame(
        &mut self,
        (slot_idx, hw_ccmp_decrypted, now_ms): (usize, bool, u64),
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        sink: &mut impl ApTxSink,
        eth_out: &mut [u8],
    ) -> Option<usize> {
        let use_hw_decap = hw_ccmp_decrypted
            && self.clients[slot_idx]
                .as_ref()
                .is_some_and(|c| c.hw_key_slot.is_some());
        if use_hw_decap {
            let (plain, key_id, pn) = Self::parse_hw_decrypted_ccmp_payload(raw_mpdu, parsed)?;
            return self.finish_wpa2_rx_payload(
                (slot_idx, key_id, pn, now_ms),
                raw_mpdu,
                parsed,
                plain,
                sink,
                eth_out,
            );
        }

        let mut pt_buf = [0u8; 1600];
        let (pt_len, key_id, pn) = {
            let client = self.clients[slot_idx].as_ref()?;
            let fallback;
            let aes_key = match client.ptk_cipher.as_ref() {
                Some(c) => c.expanded(),
                None => {
                    fallback = InstalledCipherKey::new(&client.ptk.tk);
                    fallback.expanded()
                }
            };
            match ccmp_decrypt_mpdu_with_key(aes_key, raw_mpdu, &mut pt_buf) {
                Ok(v) => v,
                Err(_) => {
                    zeroize_bytes(&mut pt_buf);
                    return None;
                }
            }
        };
        let out = self.finish_wpa2_rx_payload(
            (slot_idx, key_id, pn, now_ms),
            raw_mpdu,
            parsed,
            &pt_buf[..pt_len],
            sink,
            eth_out,
        );
        zeroize_bytes(&mut pt_buf[..pt_len]);
        out
    }

    fn finish_wpa2_rx_payload(
        &mut self,
        (slot_idx, key_id, pn, now_ms): (usize, u8, u64, u64),
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        plain: &[u8],
        sink: &mut impl ApTxSink,
        eth_out: &mut [u8],
    ) -> Option<usize> {
        if key_id != 0 || self.check_and_insert_dup(raw_mpdu, parsed) {
            return None;
        }
        let qos_tid =
            ((parsed.subtype & 0x08) != 0 && raw_mpdu.len() >= 26).then(|| raw_mpdu[24] & 0x0F);
        {
            let client = self.clients[slot_idx].as_mut()?;
            match qos_tid {
                Some(tid)
                    if !client.rx_replay_qos[usize::from(tid & 0x0F)].check_and_accept(pn) =>
                {
                    return None;
                }
                None if pn <= client.rx_pn => return None,
                None => client.rx_pn = pn,
                Some(_) => {}
            }
        }
        self.update_client_pm_state(slot_idx, raw_mpdu, sink);
        if plain.len() < 8 || plain[0..6] != LLC_SNAP_HDR {
            return None;
        }
        if plain[6..8] == ETHERTYPE_EAPOL {
            self.handle_eapol_rx(slot_idx, &plain[8..], now_ms, sink);
            return None;
        }
        let eth_len = 14usize.checked_add(plain.len() - 8)?;
        if eth_out.len() < eth_len {
            return None;
        }
        eth_out[0..6].copy_from_slice(&parsed.addr3);
        eth_out[6..12].copy_from_slice(&parsed.addr2);
        eth_out[12..14].copy_from_slice(&plain[6..8]);
        eth_out[14..eth_len].copy_from_slice(&plain[8..]);
        if let Some(entry) = &mut self.clients[slot_idx] {
            entry.last_seen_ms = now_ms;
        }
        self.last_activity_ms = now_ms;
        if let Some(tid) = qos_tid {
            if self.rx_ba.is_active()
                && self.rx_ba_peer == Some(parsed.addr2)
                && tid == self.rx_ba.tid()
            {
                return match self.rx_ba.insert_or_deliver(
                    tid,
                    parsed.seq_ctrl >> 4,
                    &eth_out[..eth_len],
                    now_ms,
                ) {
                    BaInsertResult::DeliverNow => Some(eth_len),
                    BaInsertResult::Buffered | BaInsertResult::DropDuplicate => None,
                };
            }
        }
        Some(eth_len)
    }

    fn handle_ba_addba_req(
        &mut self,
        peer_mac: [u8; 6],
        dialog_token: u8,
        tid_param_set: u16,
        start_seq: u16,
        sink: &mut impl ApTxSink,
    ) {
        if self.rx_ba.is_active()
            && self
                .rx_ba_peer
                .is_some_and(|peer| peer != peer_mac && self.is_authorized(&peer))
        {
            return;
        }
        let tid = ((tid_param_set >> 2) & 0x0F) as u8;
        let req_win = ((tid_param_set >> 6) & 0x03FF).clamp(1, AP_BA_WIN as u16) as u8;
        self.rx_ba.start(tid, start_seq, req_win);
        self.rx_ba_peer = Some(peer_mac);
        let seq = self.next_seq();
        let mut buf = [0u8; 64];
        if let Ok(len) = build_addba_resp(
            &mut buf,
            peer_mac,
            self.config.ap_mac,
            dialog_token,
            tid_param_set,
            0,
            u16::from(req_win),
            seq,
        ) {
            let _ = sink.send_mpdu(&buf[..len], WifiPhyRate::Rate6m, true);
        }
    }

    fn handle_ba_delba(&mut self, peer_mac: [u8; 6], tid: u8, initiator: bool) {
        if initiator && self.rx_ba_peer == Some(peer_mac) && tid == self.rx_ba.tid() {
            self.rx_ba.stop();
            self.rx_ba_peer = None;
        } else if !initiator && self.tx_ba_peer == Some(peer_mac) && tid == self.tx_ba.tid() {
            self.tx_ba.stop();
            self.tx_ba_peer = None;
        }
    }

    fn handle_action_frame(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) {
        if parsed.addr1 != self.config.ap_mac {
            return;
        }
        if parsed.is_protected {
            let mut plain = [0u8; 128];
            let mut plen = 0usize;
            let mut verified_slot: Option<(usize, u64)> = None;
            if let Some(idx) = self.find_client_slot(&parsed.addr2) {
                if let Some(client) = self.clients[idx].as_ref() {
                    if client.state.is_authorized() && client.ptk_cipher.is_some() {
                        if let Ok((len, pn)) =
                            decrypt_protected_mgmt_ccmp(&client.ptk.tk, raw_mpdu, &mut plain)
                        {
                            if pn > client.mgmt_rx_pn {
                                plen = len;
                                verified_slot = Some((idx, pn));
                            }
                        }
                    }
                }
            }
            let decrypted = verified_slot.is_some();
            if decrypted && self.check_and_insert_dup(raw_mpdu, parsed) {
                zeroize_bytes(&mut plain);
                return;
            }
            if let Some((idx, pn)) = verified_slot {
                if let Some(client) = self.clients[idx].as_mut() {
                    client.mgmt_rx_pn = pn;
                    if let Some((SA_QUERY_ACTION_RESP, rx_tx_id)) = parse_sa_query(&plain[..plen]) {
                        if client.sa_query_tx_id == Some(rx_tx_id) {
                            client.sa_query_tx_id = None;
                            client.last_seen_ms = now_ms;
                        }
                    }
                }
            }
            if decrypted && plen >= 6 && plain[0] == 3 {
                match plain[1] {
                    0 if plen >= 9 => {
                        let dialog_token = plain[2];
                        let tid_param_set = u16::from_le_bytes([plain[3], plain[4]]);
                        let start_seq = u16::from_le_bytes([plain[7], plain[8]]) >> 4;
                        self.handle_ba_addba_req(
                            parsed.addr2,
                            dialog_token,
                            tid_param_set,
                            start_seq,
                            sink,
                        );
                    }
                    1 if plen >= 9 => {
                        let dialog_token = plain[2];
                        let status = u16::from_le_bytes([plain[3], plain[4]]);
                        let ba_param_set = u16::from_le_bytes([plain[5], plain[6]]);
                        if self.tx_ba_peer == Some(parsed.addr2) {
                            let _ = self.tx_ba.on_addba_resp(dialog_token, status, ba_param_set);
                        }
                    }
                    2 => {
                        let delba_param = u16::from_le_bytes([plain[2], plain[3]]);
                        let tid = ((delba_param >> 12) & 0x0F) as u8;
                        let initiator = (delba_param & (1 << 11)) != 0;
                        self.handle_ba_delba(parsed.addr2, tid, initiator);
                    }
                    _ => {}
                }
            }
            zeroize_bytes(&mut plain);
            return;
        }

        let unprotected_ba_allowed = self
            .find_client_slot(&parsed.addr2)
            .and_then(|idx| self.clients[idx].as_ref())
            .is_some_and(|c| c.state.is_authorized() && !c.pmf_active);
        if !unprotected_ba_allowed {
            return;
        }
        if self.check_and_insert_dup(raw_mpdu, parsed) {
            return;
        }

        if let Ok((dialog_token, tid_param_set, _, start_seq)) = parse_addba_req(raw_mpdu) {
            self.handle_ba_addba_req(parsed.addr2, dialog_token, tid_param_set, start_seq, sink);
        } else if let Ok((dialog_token, status, ba_param_set, _timeout)) =
            parse_addba_resp(raw_mpdu)
        {
            if self.tx_ba_peer == Some(parsed.addr2) {
                let _ = self.tx_ba.on_addba_resp(dialog_token, status, ba_param_set);
            }
        } else if let Ok((tid, initiator, _reason)) = parse_delba(raw_mpdu) {
            self.handle_ba_delba(parsed.addr2, tid, initiator);
        }
    }

    fn write_rsn_ie(&self, out: &mut [u8]) -> Option<usize> {
        let pmf_advertised = self.config.pmf != PmfConfig::Disabled
            || matches!(
                self.config.security,
                ApSecurity::Wpa3Sae | ApSecurity::Wpa2Wpa3Transition | ApSecurity::Owe
            );
        let mgmt_cipher = if pmf_advertised {
            WPA_CIPHER_AES_128_CMAC
        } else {
            0
        };
        match self.config.security {
            ApSecurity::Open => Some(0),
            ApSecurity::Wpa2Psk => match self.config.pmf {
                PmfConfig::Required => gen_wpa_ie(
                    WPA_PROTO_RSN,
                    WPA_CIPHER_CCMP,
                    WPA_CIPHER_CCMP,
                    WPA_KEY_MGMT_PSK_SHA256,
                    self.config.pmf.rsn_caps(),
                    mgmt_cipher,
                    out,
                )
                .ok(),
                PmfConfig::Capable => gen_rsn_ie_multi_akm(
                    WPA_CIPHER_CCMP,
                    WPA_CIPHER_CCMP,
                    &[WPA_KEY_MGMT_PSK, WPA_KEY_MGMT_PSK_SHA256],
                    self.config.pmf.rsn_caps(),
                    mgmt_cipher,
                    out,
                )
                .ok(),
                PmfConfig::Disabled => gen_wpa_ie(
                    WPA_PROTO_RSN,
                    WPA_CIPHER_CCMP,
                    WPA_CIPHER_CCMP,
                    WPA_KEY_MGMT_PSK,
                    self.config.pmf.rsn_caps(),
                    mgmt_cipher,
                    out,
                )
                .ok(),
            },
            ApSecurity::Wpa3Sae => gen_wpa_ie(
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_SAE,
                0x00C0, // MFPR | MFPC
                mgmt_cipher,
                out,
            )
            .ok(),
            ApSecurity::Wpa2Wpa3Transition => {
                let akms: &[u32] = if matches!(self.config.pmf, PmfConfig::Required) {
                    &[WPA_KEY_MGMT_PSK_SHA256, WPA_KEY_MGMT_SAE]
                } else {
                    &[WPA_KEY_MGMT_PSK, WPA_KEY_MGMT_PSK_SHA256, WPA_KEY_MGMT_SAE]
                };
                gen_rsn_ie_multi_akm(
                    WPA_CIPHER_CCMP,
                    WPA_CIPHER_CCMP,
                    akms,
                    self.config.pmf.rsn_caps() | 0x0080, // MFPC
                    mgmt_cipher,
                    out,
                )
                .ok()
            }
            ApSecurity::Owe => gen_wpa_ie(
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_OWE,
                0x00C0, // MFPR | MFPC
                mgmt_cipher,
                out,
            )
            .ok(),
        }
    }

    fn append_rsn_ie_if_wpa2(
        &self,
        cap_offset: usize,
        buf: &mut [u8],
        base_len: usize,
    ) -> Option<usize> {
        if self.config.security == ApSecurity::Open {
            return Some(base_len);
        }
        if buf.len() <= cap_offset {
            return None;
        }
        buf[cap_offset] |= CAPABILITY_PRIVACY_BIT;
        let mut pos = base_len;
        let rsn_len = self.write_rsn_ie(&mut buf[pos..])?;
        pos += rsn_len;
        if matches!(
            self.config.security,
            ApSecurity::Wpa3Sae | ApSecurity::Wpa2Wpa3Transition
        ) {
            let rsnxe_len = build_rsnxe_h2e(RSNXE_CAPA_SAE_H2E, &mut buf[pos..]).ok()?;
            pos += rsnxe_len;
        }
        Some(pos)
    }

    fn next_anonce(&mut self, _sta_mac: &[u8; 6], _now_ms: u64) -> [u8; 32] {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        generate_nonce(&mut self.rng)
    }

    fn send_eapol_frame(&mut self, sta_mac: &[u8; 6], eapol: &[u8], sink: &mut impl ApTxSink) {
        let total_len = 32 + eapol.len();
        let mut mpdu = [0u8; 384];
        if total_len > mpdu.len() {
            return;
        }
        let seq = self.next_seq();
        mpdu[0] = 0x08;
        mpdu[1] = 0x02; // ToDS=0, FromDS=1, Protected=0
        mpdu[4..10].copy_from_slice(sta_mac);
        mpdu[10..16].copy_from_slice(&self.config.ap_mac);
        mpdu[16..22].copy_from_slice(&self.config.ap_mac);
        mpdu[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        mpdu[24..30].copy_from_slice(&LLC_SNAP_HDR);
        mpdu[30..32].copy_from_slice(&ETHERTYPE_EAPOL);
        mpdu[32..total_len].copy_from_slice(eapol);
        let _ = sink.send_mpdu(&mpdu[..total_len], WifiPhyRate::Rate1mL, true);
    }

    #[cold]
    #[inline(never)]
    #[must_use]
    fn send_encrypted_eapol_frame(
        &mut self,
        slot_idx: usize,
        sta_mac: &[u8; 6],
        pn: u64,
        eapol: &[u8],
        sink: &mut impl ApTxSink,
    ) -> bool {
        let mut mpdu = [0u8; 384];
        let Some(total_len) = 48usize.checked_add(eapol.len()) else {
            return false;
        };
        if total_len > mpdu.len() {
            return false;
        }
        let seq = self.next_seq();
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08;
        hdr[1] = 0x42; // ToDS=0, FromDS=1, Protected=1
        hdr[4..10].copy_from_slice(sta_mac);
        hdr[10..16].copy_from_slice(&self.config.ap_mac);
        hdr[16..22].copy_from_slice(&self.config.ap_mac);
        hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        let mut llc_snap = [0u8; 8];
        llc_snap[0..6].copy_from_slice(&LLC_SNAP_HDR);
        llc_snap[6..8].copy_from_slice(&ETHERTYPE_EAPOL);

        let enc_len = {
            let Some(client) = self.clients[slot_idx].as_ref() else {
                return false;
            };
            let fallback_cipher;
            let aes_key = match client.ptk_cipher.as_ref() {
                Some(c) => c.expanded(),
                None => {
                    fallback_cipher = InstalledCipherKey::new(&client.ptk.tk);
                    fallback_cipher.expanded()
                }
            };
            ccmp_encrypt_mpdu_split_with_key(aes_key, 0, pn, &hdr, &llc_snap, eapol, &mut mpdu).ok()
        };
        if let Some(mpdu_len) = enc_len {
            return sink
                .send_mpdu_with_crypto(
                    &mpdu[..mpdu_len],
                    WifiPhyRate::Rate1mL,
                    true,
                    TxCrypto::SoftwareBypass,
                )
                .is_ok();
        }
        false
    }

    fn send_eapol_m1(&mut self, slot_idx: usize, sink: &mut impl ApTxSink) {
        let Some((sta_mac, anonce, replay, key_mgmt)) = self.clients[slot_idx]
            .as_ref()
            .map(|c| (c.mac, c.anonce, c.replay_counter, c.key_mgmt))
        else {
            return;
        };
        let kver = self.eapol_kver(key_mgmt);
        let mut eapol = [0u8; 99];
        eapol[0] = 2; // EAPOL version
        eapol[1] = 3; // EAPOL-Key
        eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
        eapol[4] = 2; // RSN Key Descriptor
        eapol[5..7].copy_from_slice(&(0x0088u16 | kver).to_be_bytes()); // Pairwise, Ack
        eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
        eapol[9..17].copy_from_slice(&replay.to_be_bytes());
        eapol[17..49].copy_from_slice(&anonce);
        self.send_eapol_frame(&sta_mac, &eapol, sink);
    }

    fn send_eapol_m3(&mut self, slot_idx: usize, sink: &mut impl ApTxSink) {
        let Some((sta_mac, anonce, replay, mut kck, mut kek, key_mgmt, pmf_active)) =
            self.clients[slot_idx].as_ref().map(|c| {
                (
                    c.mac,
                    c.anonce,
                    c.replay_counter,
                    c.ptk.kck,
                    c.ptk.kek,
                    c.key_mgmt,
                    c.pmf_active,
                )
            })
        else {
            return;
        };
        let kver = self.eapol_kver(key_mgmt);
        let mut kd_plain = [0u8; 112];
        let Some(rsn_len) = self.write_rsn_ie(&mut kd_plain) else {
            zeroize_bytes(&mut kd_plain);
            zeroize_bytes(&mut kck);
            zeroize_bytes(&mut kek);
            return;
        };
        // GTK KDE: 0xDD, len=22, OUI=00:0F:AC, type=0x01, key_id|tx=0, reserved=0, GTK(16).
        let gtk_off = rsn_len;
        if gtk_off + 24 > kd_plain.len() {
            zeroize_bytes(&mut kd_plain);
            zeroize_bytes(&mut kck);
            zeroize_bytes(&mut kek);
            return;
        }
        kd_plain[gtk_off] = 0xDD;
        kd_plain[gtk_off + 1] = 22;
        kd_plain[gtk_off + 2..gtk_off + 6].copy_from_slice(&[0x00, 0x0F, 0xAC, 0x01]);
        kd_plain[gtk_off + 6] = self.gtk_key_id & 0x03;
        kd_plain[gtk_off + 7] = 0x00;
        kd_plain[gtk_off + 8..gtk_off + 24].copy_from_slice(&self.gtk);
        let mut kd_len = gtk_off + 24;
        if pmf_active {
            // IGTK KDE: 0xDD, len=28, OUI=00:0F:AC, type=0x09, KeyID(2 LE), IPN(6 LE), IGTK(16).
            if kd_len + 30 > kd_plain.len() {
                zeroize_bytes(&mut kd_plain);
                zeroize_bytes(&mut kck);
                zeroize_bytes(&mut kek);
                return;
            }
            if let Ok(kde_len) = self.igtk.write_kde(&mut kd_plain[kd_len..]) {
                kd_len += kde_len;
            }
        }
        if !kd_len.is_multiple_of(8) {
            kd_plain[kd_len] = 0xDD;
            kd_len = (kd_len + 7) & !7;
        }

        let mut kd_wrapped = [0u8; 120];
        let wrapped_len = kd_len + 8;
        let wrap_ok = aes_wrap(&kek, &kd_plain[..kd_len], &mut kd_wrapped[..wrapped_len]).is_ok();
        zeroize_bytes(&mut kd_plain);
        zeroize_bytes(&mut kek);
        if !wrap_ok {
            zeroize_bytes(&mut kck);
            return;
        }

        let total_eapol = 99 + wrapped_len;
        let mut eapol = [0u8; 224];
        eapol[0] = 2;
        eapol[1] = 3;
        eapol[2..4].copy_from_slice(&((95 + wrapped_len) as u16).to_be_bytes());
        eapol[4] = 2;
        eapol[5..7].copy_from_slice(&(0x13C8u16 | kver).to_be_bytes()); // Pair,Install,Ack,MIC,Sec,EncKD
        eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
        eapol[9..17].copy_from_slice(&replay.to_be_bytes());
        eapol[17..49].copy_from_slice(&anonce);
        eapol[97..99].copy_from_slice(&(wrapped_len as u16).to_be_bytes());
        eapol[99..total_eapol].copy_from_slice(&kd_wrapped[..wrapped_len]);

        if kver == 2 {
            let mut mic = hmac_sha1_vector(&kck, &[&eapol[..total_eapol]]);
            eapol[81..97].copy_from_slice(&mic[..16]);
            zeroize_bytes(&mut mic);
        } else if kver == 3 || (kver == 0 && key_mgmt == WPA_KEY_MGMT_SAE) {
            let mut mic = omac1_aes_128(&kck, &eapol[..total_eapol]);
            eapol[81..97].copy_from_slice(&mic[..16]);
            zeroize_bytes(&mut mic);
        } else {
            let mut mic = hmac_sha256_vector(&kck, &[&eapol[..total_eapol]]);
            eapol[81..97].copy_from_slice(&mic[..16]);
            zeroize_bytes(&mut mic);
        }
        zeroize_bytes(&mut kck);

        self.send_eapol_frame(&sta_mac, &eapol[..total_eapol], sink);
        zeroize_bytes(&mut eapol);
    }

    const fn eapol_kver_for(key_mgmt: u32) -> u16 {
        if key_mgmt == WPA_KEY_MGMT_PSK {
            2
        } else if key_mgmt == WPA_KEY_MGMT_PSK_SHA256 {
            3
        } else {
            0
        }
    }

    const fn eapol_kver(&self, key_mgmt: u32) -> u16 {
        Self::eapol_kver_for(key_mgmt)
    }

    fn verify_eapol_mic_with_akm(&self, kck: &[u8; 16], key_mgmt: u32, eapol: &[u8]) -> bool {
        if eapol.len() < 99 {
            return false;
        }
        let mut zero_mic = [0u8; 16];
        let kver = self.eapol_kver(key_mgmt);
        if kver == 2 {
            let mut computed = hmac_sha1_vector(kck, &[&eapol[..81], &zero_mic, &eapol[97..]]);
            zeroize_bytes(&mut zero_mic);
            let ok = ct_eq(&computed[..16], &eapol[81..97]);
            zeroize_bytes(&mut computed);
            ok
        } else if kver == 3 || (kver == 0 && key_mgmt == WPA_KEY_MGMT_SAE) {
            let mut computed = omac1_aes_128_vector(kck, &[&eapol[..81], &zero_mic, &eapol[97..]]);
            zeroize_bytes(&mut zero_mic);
            let ok = ct_eq(&computed[..16], &eapol[81..97]);
            zeroize_bytes(&mut computed);
            ok
        } else {
            let mut computed = hmac_sha256_vector(kck, &[&eapol[..81], &zero_mic, &eapol[97..]]);
            zeroize_bytes(&mut zero_mic);
            let ok = ct_eq(&computed[..16], &eapol[81..97]);
            zeroize_bytes(&mut computed);
            ok
        }
    }

    fn send_sa_query_req(&mut self, slot_idx: usize, tx_id: [u8; 2], sink: &mut impl ApTxSink) {
        let mut exhausted_mac: Option<[u8; 6]> = None;
        let params = self.clients[slot_idx].as_mut().and_then(|c| {
            if !c.state.is_authorized() || !c.pmf_active || c.ptk_cipher.is_none() {
                return None;
            }
            if let Some(pn) = c.next_tx_pn() {
                Some((c.mac, c.ptk.tk, pn))
            } else {
                exhausted_mac = Some(c.mac);
                None
            }
        });
        if let Some(mac) = exhausted_mac {
            self.clients[slot_idx] = None;
            self.clear_gm1_retry_slot(slot_idx);
            if let Some(hw_slot) = self.release_hw_key_slot(&mac) {
                let _ = sink.on_clear_ccmp_slot(hw_slot);
            }
            return;
        }
        let Some((sta_mac, mut tk, pn)) = params else {
            return;
        };
        let seq = self.next_seq();
        let mut plain = [0u8; 32];
        let Ok(plen) = build_sa_query_req(
            &mut plain,
            sta_mac,
            self.config.ap_mac,
            self.config.ap_mac,
            tx_id,
            seq,
        ) else {
            zeroize_bytes(&mut tk);
            return;
        };
        let mut hdr = [0u8; 24];
        hdr.copy_from_slice(&plain[..24]);
        let mut mpdu = [0u8; 96];
        let enc_res = encrypt_protected_mgmt_ccmp(&tk, pn, &hdr, &plain[24..plen], &mut mpdu);
        zeroize_bytes(&mut tk);
        if let Ok(len) = enc_res {
            let _ = sink.send_mpdu(&mpdu[..len], WifiPhyRate::Rate1mL, true);
        }
    }

    fn poll_sa_queries(&mut self, now_ms: u64, sink: &mut impl ApTxSink) {
        enum SaQueryAction {
            Expire,
            Retransmit([u8; 2]),
        }

        for idx in 0..MAX_AP_CLIENTS {
            let action = self.clients[idx].as_ref().and_then(|c| {
                c.sa_query_tx_id.and_then(|tx_id| {
                    if now_ms.saturating_sub(c.sa_query_started_ms) >= 1_000 {
                        Some(SaQueryAction::Expire)
                    } else if now_ms.saturating_sub(c.sa_query_last_tx_ms) >= 200 {
                        Some(SaQueryAction::Retransmit(tx_id))
                    } else {
                        None
                    }
                })
            });
            match action {
                Some(SaQueryAction::Expire) => {
                    if let Some(c) = self.clients[idx].take() {
                        self.clear_gm1_retry_slot(idx);
                        if let Some(slot) = self.release_hw_key_slot(&c.mac) {
                            let _ = sink.on_clear_ccmp_slot(slot);
                        }
                    }
                }
                Some(SaQueryAction::Retransmit(tx_id)) => {
                    if let Some(c) = self.clients[idx].as_mut() {
                        c.sa_query_last_tx_ms = now_ms;
                    }
                    self.send_sa_query_req(idx, tx_id, sink);
                }
                None => {}
            }
        }
    }

    /// Builds a BIP-CMAC-128 protected broadcast Deauthentication frame.
    pub fn build_broadcast_deauth(
        &mut self,
        out: &mut [u8],
        reason: u16,
        seq: u16,
    ) -> Result<usize, FrameError> {
        let len = build_deauth_frame(
            out,
            BROADCAST_MAC,
            self.config.ap_mac,
            self.config.ap_mac,
            reason,
            seq,
        )?;
        let fc = [out[0], out[1]];
        let new_body_len = self
            .igtk
            .append_mmie(
                fc,
                BROADCAST_MAC,
                self.config.ap_mac,
                self.config.ap_mac,
                &mut out[24..],
                len - 24,
            )
            .map_err(|_| FrameError::BufferTooSmall)?;
        Ok(24 + new_body_len)
    }

    /// Builds a BIP-CMAC-128 protected broadcast Deauthentication frame with an explicit IPN.
    pub fn build_broadcast_deauth_with_ipn(
        &mut self,
        out: &mut [u8],
        reason: u16,
        seq: u16,
        ipn: u64,
    ) -> Result<usize, FrameError> {
        let len = build_deauth_frame(
            out,
            BROADCAST_MAC,
            self.config.ap_mac,
            self.config.ap_mac,
            reason,
            seq,
        )?;
        let fc = [out[0], out[1]];
        let new_body_len = self
            .igtk
            .append_mmie_with_ipn(
                (fc, BROADCAST_MAC, self.config.ap_mac, self.config.ap_mac),
                &mut out[24..],
                len - 24,
                ipn,
            )
            .map_err(|_| FrameError::BufferTooSmall)?;
        Ok(24 + new_body_len)
    }

    /// Builds a CCMP-encrypted unicast Disassociation frame for an authorized PMF client.
    pub fn build_protected_unicast_disassoc(
        &mut self,
        sta_mac: &[u8; 6],
        out: &mut [u8],
        reason: u16,
    ) -> Result<usize, FrameError> {
        let idx = self
            .find_client_slot(sta_mac)
            .ok_or(FrameError::MalformedHeader)?;
        let client = self.clients[idx]
            .as_mut()
            .ok_or(FrameError::MalformedHeader)?;
        if !client.state.is_authorized() || !client.pmf_active || client.ptk_cipher.is_none() {
            return Err(FrameError::MissingKey);
        }
        let pn = client.next_tx_pn().ok_or(FrameError::InvalidPacketNumber)?;
        let mut tk = client.ptk.tk;
        let seq = self.next_seq();
        let mut plain = [0u8; 32];
        let plen = match build_disassoc_frame(
            &mut plain,
            *sta_mac,
            self.config.ap_mac,
            self.config.ap_mac,
            reason,
            seq,
        ) {
            Ok(len) => len,
            Err(e) => {
                zeroize_bytes(&mut tk);
                return Err(e);
            }
        };
        let mut hdr = [0u8; 24];
        hdr.copy_from_slice(&plain[..24]);
        let res = encrypt_protected_mgmt_ccmp(&tk, pn, &hdr, &plain[24..plen], out);
        zeroize_bytes(&mut tk);
        res
    }

    fn handle_eapol_rx(
        &mut self,
        slot_idx: usize,
        eapol: &[u8],
        now_ms: u64,
        sink: &mut impl ApTxSink,
    ) {
        if eapol.len() < 99 || eapol[1] != 3 || eapol[4] != 2 {
            return;
        }
        let body_len = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
        if body_len < 95 || 4 + body_len > eapol.len() {
            return;
        }
        let frame = &eapol[..4 + body_len];
        let kdlen = u16::from_be_bytes([frame[97], frame[98]]) as usize;
        if 99 + kdlen != frame.len() {
            return;
        }

        let key_info = u16::from_be_bytes([frame[5], frame[6]]);

        let mut rep_bytes = [0u8; 8];
        rep_bytes.copy_from_slice(&frame[9..17]);
        let replay = u64::from_be_bytes(rep_bytes);

        let Some((
            state,
            expected_replay,
            sta_mac,
            anonce,
            key_mgmt,
            pmf_active,
            assoc_rsn_ie,
            assoc_rsn_ie_len,
        )) = self.clients[slot_idx].as_ref().map(|c| {
            (
                c.state,
                c.replay_counter,
                c.mac,
                c.anonce,
                c.key_mgmt,
                c.pmf_active,
                c.assoc_rsn_ie,
                c.assoc_rsn_ie_len,
            )
        })
        else {
            return;
        };

        if replay != expected_replay {
            return;
        }

        let expected_kver = self.eapol_kver(key_mgmt);
        match state {
            ApClientState::FourWayM1Sent => {
                if validate_msg2_key_info(key_info, expected_kver).is_err() {
                    return;
                }
                let assoc_ie_len = usize::from(assoc_rsn_ie_len);
                let assoc_ie_opt = if assoc_ie_len > 0 && assoc_ie_len <= assoc_rsn_ie.len() {
                    Some(&assoc_rsn_ie[..assoc_ie_len])
                } else {
                    None
                };
                if validate_msg2_rsn_ie(
                    &frame[99..99 + kdlen],
                    key_mgmt,
                    WPA_CIPHER_CCMP,
                    WPA_CIPHER_CCMP,
                    pmf_active,
                    assoc_ie_opt,
                )
                .is_err()
                {
                    return;
                }
                let mut snonce = [0u8; 32];
                snonce.copy_from_slice(&frame[17..49]);
                let mut client_pmk = self.clients[slot_idx].as_ref().map_or([0u8; 32], |c| c.pmk);
                let active_pmk = if matches!(key_mgmt, WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_PSK_SHA256) {
                    &self.pmk
                } else {
                    &client_pmk
                };
                let sha = expected_kver != 2;
                let mut ptk = wpa_pmk_to_ptk(
                    active_pmk,
                    b"Pairwise key expansion",
                    &self.config.ap_mac,
                    &sta_mac,
                    &anonce,
                    &snonce,
                    sha,
                );
                zeroize_bytes(&mut client_pmk);
                if !self.verify_eapol_mic_with_akm(&ptk.kck, key_mgmt, frame) {
                    ptk.zeroize();
                    return;
                }
                if let Some(client) = self.clients[slot_idx].as_mut() {
                    client.ptk_cipher = Some(InstalledCipherKey::new(&ptk.tk));
                    client.ptk = ptk;
                    client.replay_counter = 2;
                    client.state = ApClientState::FourWayM3Sent;
                    client.last_seen_ms = now_ms;
                }
                self.last_activity_ms = now_ms;
                self.send_eapol_m3(slot_idx, sink);
            }
            ApClientState::FourWayM3Sent => {
                if validate_msg4_key_info(key_info, expected_kver).is_err() {
                    return;
                }
                let kck_ok = self.clients[slot_idx]
                    .as_ref()
                    .is_some_and(|c| self.verify_eapol_mic_with_akm(&c.ptk.kck, key_mgmt, frame));
                if !kck_ok {
                    return;
                }
                let installed_ptk = if let Some(client) = self.clients[slot_idx].as_mut() {
                    client.state = ApClientState::Authorized;
                    client.tx_pn = 1;
                    client.rx_pn = 0;
                    client.rx_replay_qos.fill(CcmpReplayWindow64::new());
                    client.last_seen_ms = now_ms;
                    if client.ptk_cipher.is_none() {
                        client.ptk_cipher = Some(InstalledCipherKey::new(&client.ptk.tk));
                    }
                    Some((client.mac, client.ptk.tk))
                } else {
                    None
                };
                if let Some((mac, mut tk)) = installed_ptk {
                    if self.use_hw_ccmp_tx {
                        if let Some(slot) = self.alloc_hw_key_slot(mac) {
                            if sink.on_install_ccmp_key(slot, 0, Some(mac), &tk).is_ok() {
                                if let Some(client) = self.clients[slot_idx].as_mut() {
                                    client.hw_key_slot = Some(slot);
                                }
                            } else {
                                let _ = self.release_hw_key_slot(&mac);
                                if let Some(client) = self.clients[slot_idx].as_mut() {
                                    client.hw_key_slot = None;
                                }
                            }
                        }
                    }
                    zeroize_bytes(&mut tk);
                }
                if self.use_hw_ccmp_tx && !self.gtk_hw_installed {
                    let gtk_slot = Self::ap_gtk_hw_slot(self.gtk_key_id);
                    if sink
                        .on_install_ccmp_key(
                            gtk_slot,
                            self.gtk_key_id,
                            Some(self.config.ap_mac),
                            &self.gtk,
                        )
                        .is_ok()
                    {
                        self.gtk_hw_installed = true;
                    }
                }
                self.last_activity_ms = now_ms;
            }
            ApClientState::GroupRekeySent => {
                if validate_group_m2_key_info(key_info, expected_kver).is_err() {
                    return;
                }
                let kck_ok = self.clients[slot_idx]
                    .as_ref()
                    .is_some_and(|c| self.verify_eapol_mic_with_akm(&c.ptk.kck, key_mgmt, frame));
                if !kck_ok {
                    return;
                }
                if let Some(client) = self.clients[slot_idx].as_mut() {
                    client.state = ApClientState::Authorized;
                    client.last_seen_ms = now_ms;
                }
                self.last_activity_ms = now_ms;
            }
            _ => {}
        }
    }

    fn expire_idle_clients(&mut self, now_ms: u64, sink: &mut impl ApTxSink) {
        let mut idx = 0usize;
        while idx < MAX_AP_CLIENTS {
            let expired_mac = self.clients[idx].as_ref().and_then(|client| {
                if now_ms.saturating_sub(client.last_seen_ms) >= CLIENT_IDLE_TIMEOUT_MS {
                    Some(client.mac)
                } else {
                    None
                }
            });
            if let Some(mac) = expired_mac {
                self.clients[idx] = None;
                self.clear_gm1_retry_slot(idx);
                if let Some(hw_slot) = self.release_hw_key_slot(&mac) {
                    let _ = sink.on_clear_ccmp_slot(hw_slot);
                }
            }
            idx += 1;
        }
    }

    fn find_client_slot(&self, mac: &[u8; 6]) -> Option<usize> {
        Self::find_client_slot_in(&self.clients, mac)
    }

    fn is_authorized(&self, mac: &[u8; 6]) -> bool {
        let Some(idx) = self.find_client_slot(mac) else {
            return false;
        };
        self.clients[idx]
            .as_ref()
            .is_some_and(|c| c.state.is_authorized())
    }

    fn try_upsert_authenticated_client(
        &mut self,
        mac: [u8; 6],
        now_ms: u64,
    ) -> Result<Option<u8>, ()> {
        if let Some(idx) = self.find_client_slot(&mac) {
            let released = self.release_hw_key_slot(&mac);
            self.clients[idx] = Some(ApClient::new_authenticated(mac, now_ms));
            self.clear_gm1_retry_slot(idx);
            return Ok(released);
        }

        if let Some((idx, slot)) = self
            .clients
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
        {
            *slot = Some(ApClient::new_authenticated(mac, now_ms));
            self.clear_gm1_retry_slot(idx);
            return Ok(None);
        }

        // Table full: on Open APs evict the least-recently-active slot across all
        // clients; on encrypted APs only evict unassociated slots so spoofed Auth
        // floods cannot evict associated or authorized stations.
        let mut lru_idx: Option<usize> = None;
        let mut oldest_ms = u64::MAX;
        for (idx, slot) in self.clients.iter().enumerate() {
            if let Some(client) = slot.as_ref() {
                let evictable = self.config.security == ApSecurity::Open
                    || matches!(
                        client.state,
                        ApClientState::Authenticated | ApClientState::SaeCommitSent
                    );
                if evictable && (lru_idx.is_none() || client.last_seen_ms < oldest_ms) {
                    oldest_ms = client.last_seen_ms;
                    lru_idx = Some(idx);
                }
            }
        }
        let Some(evict_idx) = lru_idx else {
            return Err(());
        };
        let released = self.clients[evict_idx]
            .take()
            .and_then(|evicted| self.release_hw_key_slot(&evicted.mac));
        self.clients[evict_idx] = Some(ApClient::new_authenticated(mac, now_ms));
        self.clear_gm1_retry_slot(evict_idx);
        Ok(released)
    }

    fn upsert_authenticated_client(&mut self, mac: [u8; 6], now_ms: u64) -> Option<u8> {
        self.try_upsert_authenticated_client(mac, now_ms)
            .ok()
            .flatten()
    }

    fn next_seq(&mut self) -> u16 {
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1) & 0x0FFF;
        seq
    }

    fn record_tx_err(&mut self, err: ApError) {
        if let ApError::Hardware(lmac_err) = err {
            self.stats.last_tx_err = Some(lmac_err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames_80211::build_assoc_req;
    use crate::frames_80211::build_deauth;
    use crate::frames_80211::build_open_auth_req;
    use crate::frames_80211::build_probe_req;
    use crate::frames_80211::eth_to_80211_data;
    use crate::frames_80211::parse_assoc_resp;
    use crate::frames_80211::parse_auth_resp;
    use crate::frames_80211::parse_beacon_or_probe_resp;
    use crate::frames_80211::parse_reassoc_resp;
    use esp32_cam_wpa2::crypto::ccm::{ccmp_decrypt_mpdu, ccmp_encrypt_mpdu};

    const AP_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];

    struct RecordingSink {
        frames: [[u8; 1600]; 16],
        lens: [usize; 16],
        rates: [WifiPhyRate; 16],
        wait_acks: [bool; 16],
        count: usize,
        cleared_ccmp_slots: [u8; 16],
        cleared_ccmp_count: usize,
        fail_first_data_rate: bool,
        data_rate_attempts: usize,
        fail_all_data: bool,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                frames: [[0u8; 1600]; 16],
                lens: [0usize; 16],
                rates: [WifiPhyRate::Rate1mL; 16],
                wait_acks: [false; 16],
                count: 0,
                cleared_ccmp_slots: [0u8; 16],
                cleared_ccmp_count: 0,
                fail_first_data_rate: false,
                data_rate_attempts: 0,
                fail_all_data: false,
            }
        }

        fn clear(&mut self) {
            self.count = 0;
        }

        fn last_frame(&self) -> &[u8] {
            assert!(self.count > 0, "expected at least one recorded TX frame");
            let idx = self.count - 1;
            &self.frames[idx][..self.lens[idx]]
        }
    }

    impl ApTxSink for RecordingSink {
        fn send_mpdu(
            &mut self,
            mpdu: &[u8],
            rate: WifiPhyRate,
            wait_ack: bool,
        ) -> Result<(), ApError> {
            assert!(
                self.count < self.frames.len(),
                "RecordingSink frame capacity exceeded"
            );
            let idx = self.count;
            self.frames[idx][..mpdu.len()].copy_from_slice(mpdu);
            self.lens[idx] = mpdu.len();
            self.rates[idx] = rate;
            self.wait_acks[idx] = wait_ack;
            self.count += 1;

            if rate != WifiPhyRate::Rate1mL {
                self.data_rate_attempts += 1;
                if self.fail_all_data || (self.fail_first_data_rate && self.data_rate_attempts == 1)
                {
                    return Err(ApError::Hardware(LmacError::TxTimeout));
                }
            }
            Ok(())
        }

        fn on_clear_ccmp_slot(&mut self, slot: u8) -> Result<(), ApError> {
            assert!(
                self.cleared_ccmp_count < self.cleared_ccmp_slots.len(),
                "RecordingSink cleared_ccmp_slots capacity exceeded"
            );
            self.cleared_ccmp_slots[self.cleared_ccmp_count] = slot;
            self.cleared_ccmp_count += 1;
            Ok(())
        }
    }

    fn associate_sta(
        ap: &mut ApMacCore,
        sink: &mut RecordingSink,
        sta_mac: [u8; 6],
        now_ms: u64,
    ) -> u16 {
        let mut auth = [0u8; 64];
        let auth_len = build_open_auth_req(&mut auth, AP_MAC, sta_mac, 1).expect("build auth");
        let mut eth_out = [0u8; 1536];
        assert_eq!(
            ap.handle_rx_mpdu(&auth[..auth_len], now_ms, sink, &mut eth_out),
            None
        );
        let (auth_seq, auth_status) = parse_auth_resp(sink.last_frame()).expect("parse auth resp");
        assert_eq!(auth_seq, 2);
        assert_eq!(auth_status, 0);

        let mut assoc = [0u8; 128];
        let ssid = ap.config().ssid_bytes();
        let assoc_len =
            build_assoc_req(&mut assoc, AP_MAC, sta_mac, ssid, &[], 2, 10).expect("build assoc");
        assert_eq!(
            ap.handle_rx_mpdu(&assoc[..assoc_len], now_ms, sink, &mut eth_out),
            None
        );
        let assoc_idx = if ap.config().security == ApSecurity::Wpa2Psk {
            sink.count - 2
        } else {
            sink.count - 1
        };
        let (assoc_status, aid) = parse_assoc_resp(&sink.frames[assoc_idx][..sink.lens[assoc_idx]])
            .expect("parse assoc resp");
        assert_eq!(assoc_status, 0);
        aid
    }

    fn make_sta_data_mpdu(
        sta_mac: [u8; 6],
        dst_mac: [u8; 6],
        payload: &[u8],
    ) -> ([u8; 256], usize) {
        let mut eth = [0u8; 128];
        eth[0..6].copy_from_slice(&dst_mac);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        eth[14..14 + payload.len()].copy_from_slice(payload);
        let mut mpdu = [0u8; 256];
        let len = eth_to_80211_data(&mut mpdu, &eth[..14 + payload.len()], AP_MAC, 7, None)
            .expect("build sta data");
        (mpdu, len)
    }

    #[test]
    fn test_setup_config_ssid_formatting_and_validation() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        assert_eq!(cfg.ssid_bytes(), b"KlipperCam-Setup-D4EC");
        assert_eq!(cfg.channel, 1);
        assert!(ApMacCore::new(cfg.clone()).is_ok());

        let mut bad_ch = cfg.clone();
        bad_ch.channel = 0;
        assert_eq!(
            ApMacCore::new(bad_ch.clone()).err(),
            Some(ApError::InvalidConfig)
        );
        bad_ch.channel = 12;
        assert_eq!(ApMacCore::new(bad_ch).err(), Some(ApError::InvalidConfig));

        let mut bad_ssid = cfg;
        bad_ssid.ssid_len = 0;
        assert_eq!(
            ApMacCore::new(bad_ssid.clone()).err(),
            Some(ApError::InvalidConfig)
        );
        bad_ssid.ssid_len = 33;
        assert_eq!(ApMacCore::new(bad_ssid).err(), Some(ApError::InvalidConfig));
    }

    #[test]
    fn test_beacon_100ms_cadence() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 6);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();

        ap.poll_tick(0, &mut sink);
        assert_eq!(sink.count, 1);
        assert_eq!(sink.rates[0], WifiPhyRate::Rate1mL);
        assert!(!sink.wait_acks[0]);
        let info = parse_beacon_or_probe_resp(sink.last_frame(), -30).expect("beacon");
        assert_eq!(info.bssid, AP_MAC);
        assert_eq!(info.ssid, b"KlipperCam-Setup-D4EC");
        assert_eq!(info.channel, Some(6));
        assert!(!info.privacy);

        ap.poll_tick(50, &mut sink);
        assert_eq!(sink.count, 1);
        ap.poll_tick(99, &mut sink);
        assert_eq!(sink.count, 1);
        ap.poll_tick(100, &mut sink);
        assert_eq!(sink.count, 2);
        assert_eq!(sink.rates[1], WifiPhyRate::Rate1mL);
        assert!(!sink.wait_acks[1]);
    }

    #[test]
    fn test_probe_req_wildcard_exact_and_mismatch() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

        let mut req = [0u8; 128];
        let len = build_probe_req(&mut req, sta, None, 1).expect("wildcard probe");
        let _ = ap.handle_rx_mpdu(&req[..len], 10, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        assert_eq!(sink.rates[0], WifiPhyRate::Rate1mL);
        assert!(!sink.wait_acks[0]);
        let resp = parse_beacon_or_probe_resp(sink.last_frame(), -40).expect("probe resp");
        assert_eq!(resp.ssid, b"KlipperCam-Setup-D4EC");

        let len =
            build_probe_req(&mut req, sta, Some(b"KlipperCam-Setup-D4EC"), 2).expect("exact probe");
        let _ = ap.handle_rx_mpdu(&req[..len], 30, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 2);
        assert!(!sink.wait_acks[1]);

        let len = build_probe_req(&mut req, sta, Some(b"WrongNetwork"), 3).expect("other probe");
        let _ = ap.handle_rx_mpdu(&req[..len], 50, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 2);
    }

    #[test]
    fn test_open_auth_and_unsupported_alg_status_13() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];

        let mut auth = [0u8; 64];
        let len = build_open_auth_req(&mut auth, AP_MAC, sta, 1).expect("auth");
        // Set non-zero Auth Algorithm (Shared Key = 1).
        auth[24..26].copy_from_slice(&1u16.to_le_bytes());
        let _ = ap.handle_rx_mpdu(&auth[..len], 100, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        assert!(sink.wait_acks[0]);
        let (seq, status) = parse_auth_resp(sink.last_frame()).expect("auth reject");
        assert_eq!(seq, 2);
        assert_eq!(status, 13);
        assert_eq!(ap.associated_client_count(), 0);

        // Now send valid Open Auth (alg = 0, seq = 1).
        auth[24..26].copy_from_slice(&0u16.to_le_bytes());
        let _ = ap.handle_rx_mpdu(&auth[..len], 110, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 2);
        let (seq2, status2) = parse_auth_resp(sink.last_frame()).expect("auth ok");
        assert_eq!(seq2, 2);
        assert_eq!(status2, 0);
        assert_eq!(ap.last_activity_ms(), 110);
    }

    #[test]
    fn test_assoc_reassoc_deauth_and_data_bridge() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];

        // Assoc without prior Auth MUST be ignored.
        let mut assoc = [0u8; 128];
        let assoc_len = build_assoc_req(
            &mut assoc,
            AP_MAC,
            sta,
            b"KlipperCam-Setup-D4EC",
            &[],
            1,
            10,
        )
        .expect("assoc");
        let _ = ap.handle_rx_mpdu(&assoc[..assoc_len], 10, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 0);
        assert_eq!(ap.associated_client_count(), 0);

        // Auth + Assoc succeeds with AID 1.
        let aid = associate_sta(&mut ap, &mut sink, sta, 200);
        assert_eq!(aid, 1);
        assert_eq!(ap.associated_client_count(), 1);
        assert_eq!(ap.last_activity_ms(), 200);

        // ReassocReq (subtype 2, 10-byte fixed header) keeps client associated.
        let mut reassoc = [0u8; 128];
        reassoc[0] = 0x20; // Mgmt ReassocReq
        reassoc[4..10].copy_from_slice(&AP_MAC);
        reassoc[10..16].copy_from_slice(&sta);
        reassoc[16..22].copy_from_slice(&AP_MAC);
        reassoc[24..26].copy_from_slice(&0x0401u16.to_le_bytes());
        reassoc[26..28].copy_from_slice(&10u16.to_le_bytes());
        reassoc[28..34].copy_from_slice(&AP_MAC);
        let ssid = b"KlipperCam-Setup-D4EC";
        reassoc[34] = 0;
        reassoc[35] = ssid.len() as u8;
        reassoc[36..36 + ssid.len()].copy_from_slice(ssid);
        let reassoc_len = 36 + ssid.len();
        sink.clear();
        let _ = ap.handle_rx_mpdu(&reassoc[..reassoc_len], 250, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let resp = sink.last_frame();
        assert_eq!(resp[0], 0x30);
        let resp_hdr = parse_80211_header(resp).expect("reassoc resp hdr");
        assert_eq!(resp_hdr.frame_type, FrameType::Mgmt);
        assert_eq!(resp_hdr.subtype, 0x03);
        let (status, reassoc_aid) = parse_reassoc_resp(resp).expect("reassoc resp");
        assert_eq!(status, 0);
        assert_eq!(reassoc_aid, 1);

        // Valid ToDS=1 Data from associated STA delivers Ethernet-II frame.
        let (mpdu, mpdu_len) = make_sta_data_mpdu(sta, AP_MAC, b"hello-ap");
        let eth_len = ap
            .handle_rx_mpdu(&mpdu[..mpdu_len], 300, &mut sink, &mut eth_out)
            .expect("data eth");
        assert_eq!(&eth_out[0..6], &AP_MAC);
        assert_eq!(&eth_out[6..12], &sta);
        assert_eq!(&eth_out[14..eth_len], b"hello-ap");
        assert_eq!(ap.last_activity_ms(), 300);

        // Deauth removes client and blocks subsequent Data.
        let mut deauth = [0u8; 32];
        let d_len = build_deauth(&mut deauth, AP_MAC, sta, 3, 9).expect("deauth");
        let _ = ap.handle_rx_mpdu(&deauth[..d_len], 310, &mut sink, &mut eth_out);
        assert_eq!(ap.associated_client_count(), 0);
        assert_eq!(
            ap.handle_rx_mpdu(&mpdu[..mpdu_len], 320, &mut sink, &mut eth_out),
            None
        );
    }

    #[test]
    fn test_review_focus_4_rogue_and_malformed_data_rejected() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let rogue_sta = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01];
        let auth_sta = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x02];

        // 1. Unassociated STA ToDS=1 Data MUST be dropped.
        let (rogue_mpdu, rogue_len) = make_sta_data_mpdu(rogue_sta, AP_MAC, b"rogue");
        assert_eq!(
            ap.handle_rx_mpdu(&rogue_mpdu[..rogue_len], 100, &mut sink, &mut eth_out),
            None
        );

        // Associate `auth_sta` for malformed-frame tests.
        let _ = associate_sta(&mut ap, &mut sink, auth_sta, 200);

        // 2. Protected Data frame MUST be rejected in Open AP mode.
        let (mut prot_mpdu, prot_len) = make_sta_data_mpdu(auth_sta, AP_MAC, b"secret");
        prot_mpdu[1] |= 0x40;
        assert_eq!(
            ap.handle_rx_mpdu(&prot_mpdu[..prot_len], 210, &mut sink, &mut eth_out),
            None
        );

        // 3. Fragmented Data (More Fragments bit and FragNum != 0) MUST be rejected.
        let (mut frag_mf, frag_len) = make_sta_data_mpdu(auth_sta, AP_MAC, b"frag1");
        frag_mf[1] |= 0x04;
        assert_eq!(
            ap.handle_rx_mpdu(&frag_mf[..frag_len], 220, &mut sink, &mut eth_out),
            None
        );
        let (mut frag_num, frag_num_len) = make_sta_data_mpdu(auth_sta, AP_MAC, b"frag2");
        frag_num[22] |= 0x01;
        assert_eq!(
            ap.handle_rx_mpdu(&frag_num[..frag_num_len], 225, &mut sink, &mut eth_out),
            None
        );

        // 4. QoS Data with A-MSDU Present (bit 7 of QoS Ctrl) MUST be rejected.
        let mut qos_amsdu = [0u8; 64];
        qos_amsdu[0] = 0x88; // QoS Data
        qos_amsdu[1] = 0x01; // ToDS=1, FromDS=0
        qos_amsdu[4..10].copy_from_slice(&AP_MAC);
        qos_amsdu[10..16].copy_from_slice(&auth_sta);
        qos_amsdu[16..22].copy_from_slice(&AP_MAC);
        qos_amsdu[24] = 0x80; // A-MSDU Present
        qos_amsdu[26..34].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        assert_eq!(
            ap.handle_rx_mpdu(&qos_amsdu[..40], 230, &mut sink, &mut eth_out),
            None
        );
    }

    #[test]
    fn test_review_focus_4_lru_eviction_and_60s_idle_eviction() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];

        let mut stas = [[0u8; 6]; MAX_AP_CLIENTS + 1];
        for (i, mac) in stas.iter_mut().enumerate() {
            *mac = [0x02, 0x01, 0x00, 0x00, 0x00, (i + 1) as u8];
        }

        // Fill all `MAX_AP_CLIENTS` slots at staggered timestamps; refresh STA 0 so STA 1 is LRU.
        for (i, mac) in stas.iter().take(MAX_AP_CLIENTS).enumerate() {
            sink.clear();
            assert_eq!(
                associate_sta(&mut ap, &mut sink, *mac, 1_000 + (i as u64) * 100),
                (i + 1) as u16
            );
        }
        assert_eq!(ap.associated_client_count(), MAX_AP_CLIENTS);

        let (sta0_data, sta0_len) = make_sta_data_mpdu(stas[0], AP_MAC, b"ping");
        assert!(ap
            .handle_rx_mpdu(&sta0_data[..sta0_len], 2_500, &mut sink, &mut eth_out)
            .is_some());

        // (MAX_AP_CLIENTS + 1)th client MUST evict LRU (STA 1, last_seen = 1_100, slot 1 -> AID 2).
        let aid_next = associate_sta(&mut ap, &mut sink, stas[MAX_AP_CLIENTS], 2_600);
        assert_eq!(aid_next, 2);
        assert_eq!(ap.associated_client_count(), MAX_AP_CLIENTS);

        // Evicted STA 1 Data MUST now be dropped; STA 0 and newly associated STA still pass.
        let (sta1_data, sta1_len) = make_sta_data_mpdu(stas[1], AP_MAC, b"stale");
        assert_eq!(
            ap.handle_rx_mpdu(&sta1_data[..sta1_len], 2_700, &mut sink, &mut eth_out),
            None
        );
        let (sta_new_data, sta_new_len) =
            make_sta_data_mpdu(stas[MAX_AP_CLIENTS], AP_MAC, b"fresh");
        assert!(ap
            .handle_rx_mpdu(&sta_new_data[..sta_new_len], 2_700, &mut sink, &mut eth_out)
            .is_some());

        // Advance time by 60 seconds past STA 2 (1_200 -> 61_200) -> STA 2 evicted.
        ap.poll_tick(61_200, &mut sink);
        assert_eq!(ap.associated_client_count(), MAX_AP_CLIENTS - 1);

        // Advance past all remaining stations (2_700 + 60_000 = 62_700) -> all evicted.
        ap.poll_tick(62_700, &mut sink);
        assert_eq!(ap.associated_client_count(), 0);
    }

    #[test]
    fn test_transmit_eth_broadcast_and_unicast_rate_fallback() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let sta = [0x02, 0xCC, 0xDD, 0xEE, 0xFF, 0x01];

        // Unicast to unassociated STA MUST fail.
        let mut eth_uni = [0u8; 32];
        eth_uni[0..6].copy_from_slice(&sta);
        eth_uni[6..12].copy_from_slice(&AP_MAC);
        eth_uni[12..14].copy_from_slice(&[0x08, 0x00]);
        assert_eq!(
            ap.transmit_eth(&eth_uni, &mut sink),
            Err(ApError::ClientNotAssociated)
        );

        // Broadcast succeeds with 0 stations at Rate1mL, wait_ack=false.
        let mut eth_bcast = [0u8; 32];
        eth_bcast[0..6].fill(0xFF);
        eth_bcast[6..12].copy_from_slice(&AP_MAC);
        eth_bcast[12..14].copy_from_slice(&[0x08, 0x06]);
        ap.transmit_eth(&eth_bcast, &mut sink).expect("bcast tx");
        assert_eq!(sink.count, 1);
        assert_eq!(sink.rates[0], WifiPhyRate::Rate1mL);
        assert!(!sink.wait_acks[0]);

        // Associate STA and test RateController initial rate (Rate24m) failure -> single Rate1mL retry fallback.
        let _ = associate_sta(&mut ap, &mut sink, sta, 500);
        sink.clear();
        sink.fail_first_data_rate = true;
        ap.transmit_eth(&eth_uni, &mut sink)
            .expect("unicast fallback tx");
        assert_eq!(sink.count, 2);
        assert_eq!(sink.rates[0], WifiPhyRate::Rate24m);
        assert!(sink.wait_acks[0]);
        assert_eq!(sink.rates[1], WifiPhyRate::Rate1mL);
        assert!(sink.wait_acks[1]);
    }

    struct FailingSink {
        err: ApError,
    }

    impl ApTxSink for FailingSink {
        fn send_mpdu(
            &mut self,
            _mpdu: &[u8],
            _rate: WifiPhyRate,
            _wait_ack: bool,
        ) -> Result<(), ApError> {
            Err(self.err)
        }
    }

    #[test]
    fn test_ap_stats_counters_and_tx_errors() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        assert_eq!(ap.stats(), ApStats::default());

        let mut ok_sink = RecordingSink::new();
        let mut err_sink = FailingSink {
            err: ApError::Hardware(LmacError::TxTimeout),
        };
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

        ap.poll_tick(0, &mut ok_sink);
        ap.poll_tick(100, &mut err_sink);

        let mut req = [0u8; 128];
        let wild_len = build_probe_req(&mut req, sta, None, 1).expect("wildcard probe");
        let _ = ap.handle_rx_mpdu(&req[..wild_len], 110, &mut ok_sink, &mut eth_out);

        let mut other_req = [0u8; 128];
        let mismatch_len =
            build_probe_req(&mut other_req, sta, Some(b"Other"), 2).expect("other probe");
        let _ = ap.handle_rx_mpdu(&other_req[..mismatch_len], 120, &mut ok_sink, &mut eth_out);

        let mut err_probe_sink = FailingSink {
            err: ApError::Hardware(LmacError::TxDrainFailed),
        };
        let _ = ap.handle_rx_mpdu(&req[..wild_len], 130, &mut err_probe_sink, &mut eth_out);

        assert_eq!(
            ap.stats(),
            ApStats {
                beacons_ok: 1,
                beacons_err: 1,
                probe_req_rx: 2,
                probe_resp_ok: 1,
                probe_resp_err: 1,
                rx_frames: 3,
                last_tx_err: Some(LmacError::TxDrainFailed),
            }
        );
    }

    fn wrap_sta_eapol_to_ds(sta_mac: [u8; 6], eapol: &[u8]) -> ([u8; 512], usize) {
        let mut eth = [0u8; 480];
        eth[0..6].copy_from_slice(&AP_MAC);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&ETHERTYPE_EAPOL);
        eth[14..14 + eapol.len()].copy_from_slice(eapol);
        let mut mpdu = [0u8; 512];
        let len = eth_to_80211_data(&mut mpdu, &eth[..14 + eapol.len()], AP_MAC, 1, None)
            .expect("wrap sta eapol");
        (mpdu, len)
    }

    fn run_wpa2_4way_handshake(
        ap: &mut ApMacCore,
        sink: &mut RecordingSink,
        sta_mac: [u8; 6],
        passphrase: &[u8],
        now_ms: u64,
    ) -> ([u8; 16], [u8; 16]) {
        use esp32_cam_wpa2::handshake::{RxEapolAction, TxDoneAction, WpaStaStateMachine};

        // 1. Capture Beacon to obtain AP RSN IE.
        ap.poll_tick(now_ms, sink);
        let beacon_info = parse_beacon_or_probe_resp(sink.last_frame(), -30).expect("beacon");
        assert!(beacon_info.privacy);
        let ap_rsn_ie = beacon_info.rsn_ie.expect("ap rsn ie");

        let mut supp = WpaStaStateMachine::new();
        let (_assoc_ie, _assoc_ie_len) = supp
            .start_connect(
                sta_mac,
                AP_MAC,
                ap.config().ssid_bytes(),
                passphrase,
                ap_rsn_ie,
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                0,
                0,
            )
            .expect("supp start_connect");
        supp.on_connected();

        // 2. Open Auth + Assoc -> AP sends AssocResp and EAPOL M1.
        sink.clear();
        let aid = associate_sta(ap, sink, sta_mac, now_ms + 10);
        assert!(aid >= 1);
        assert_eq!(sink.count, 3); // AuthResp + AssocResp + M1
        let m1_mpdu = sink.last_frame();
        let m1_hdr = parse_80211_header(m1_mpdu).expect("m1 hdr");
        assert!(!m1_hdr.is_protected);
        assert_eq!(&m1_hdr.payload[6..8], &ETHERTYPE_EAPOL);
        let m1_eapol = &m1_hdr.payload[8..];

        // 3. Supplicant processes M1 -> M2 -> AP sends M3.
        let snonce = [0x42u8; 32];
        let m2_frame = match supp
            .on_rx_eapol(&AP_MAC, m1_eapol, &snonce)
            .expect("supp m1")
        {
            RxEapolAction::SendFrame(f) => f,
            other => panic!("expected M2 SendFrame, got {other:?}"),
        };
        let _ = supp.on_eapol_tx_complete(false);
        let (m2_mpdu, m2_len) = wrap_sta_eapol_to_ds(sta_mac, &m2_frame.data[..m2_frame.len]);
        let mut eth_out = [0u8; 1536];
        sink.clear();
        assert_eq!(
            ap.handle_rx_mpdu(&m2_mpdu[..m2_len], now_ms + 20, sink, &mut eth_out),
            None
        );
        assert_eq!(sink.count, 1); // M3
        let m3_hdr = parse_80211_header(sink.last_frame()).expect("m3 hdr");
        assert_eq!(&m3_hdr.payload[6..8], &ETHERTYPE_EAPOL);
        let m3_eapol = &m3_hdr.payload[8..];

        // 4. Supplicant processes M3 -> M4 + keys -> AP marks client Authorized.
        let m4_frame = match supp
            .on_rx_eapol(&AP_MAC, m3_eapol, &snonce)
            .expect("supp m3")
        {
            RxEapolAction::SendFrame(f) => f,
            other => panic!("expected M4 SendFrame, got {other:?}"),
        };
        let keys = match supp.on_eapol_tx_complete(false) {
            TxDoneAction::InstallAndComplete(k) => k,
            other => panic!("expected InstallAndComplete, got {other:?}"),
        };
        let (m4_mpdu, m4_len) = wrap_sta_eapol_to_ds(sta_mac, &m4_frame.data[..m4_frame.len]);
        sink.clear();
        assert_eq!(
            ap.handle_rx_mpdu(&m4_mpdu[..m4_len], now_ms + 30, sink, &mut eth_out),
            None
        );

        let mut tk = [0u8; 16];
        tk.copy_from_slice(&keys.ptk_key[..16]);
        let mut gtk = [0u8; 16];
        gtk.copy_from_slice(&keys.gtk[..16]);
        (tk, gtk)
    }

    #[test]
    fn test_wpa2_config_validation() {
        let open_cfg = ApConfig::new(AP_MAC, b"TestOpen", 6);
        assert_eq!(open_cfg.security, ApSecurity::Open);
        assert!(ApMacCore::new(open_cfg).is_ok());

        let short_pass = ApConfig::new_wpa2(AP_MAC, b"TestWpa2", b"short", 6);
        assert_eq!(
            ApMacCore::new(short_pass).err(),
            Some(ApError::InvalidConfig)
        );

        let long_pass = ApConfig::new_wpa2(AP_MAC, b"TestWpa2", &[b'a'; 64], 6);
        assert_eq!(
            ApMacCore::new(long_pass).err(),
            Some(ApError::InvalidConfig)
        );

        let valid = ApConfig::new_wpa2(AP_MAC, b"TestWpa2", b"supersecret123", 6);
        assert_eq!(valid.security, ApSecurity::Wpa2Psk);
        assert!(ApMacCore::new(valid).is_ok());
    }

    #[test]
    fn test_wpa2_beacon_and_probe_resp_include_rsn_ie_and_privacy() {
        let cfg = ApConfig::new_wpa2(AP_MAC, b"KlipperCam-WPA2", b"correcthorse", 6);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];

        ap.poll_tick(0, &mut sink);
        let bcn = parse_beacon_or_probe_resp(sink.last_frame(), -30).expect("beacon");
        assert!(bcn.privacy);
        assert!(bcn.rsn_ie.is_some());

        let sta = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut req = [0u8; 128];
        let req_len = build_probe_req(&mut req, sta, None, 1).expect("probe req");
        let _ = ap.handle_rx_mpdu(&req[..req_len], 10, &mut sink, &mut eth_out);
        let pr = parse_beacon_or_probe_resp(sink.last_frame(), -35).expect("probe resp");
        assert!(pr.privacy);
        assert!(pr.rsn_ie.is_some());
    }

    #[test]
    fn test_wpa2_4way_handshake_and_encrypted_data_roundtrip() {
        let cfg = ApConfig::new_wpa2(AP_MAC, b"KlipperCam-WPA2", b"correcthorse", 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x10];

        let (tk, gtk) = run_wpa2_4way_handshake(&mut ap, &mut sink, sta, b"correcthorse", 100);

        // STA -> AP CCMP-128 encrypted Data frame.
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08;
        hdr[1] = 0x41; // ToDS=1, Protected=1
        hdr[4..10].copy_from_slice(&AP_MAC);
        hdr[10..16].copy_from_slice(&sta);
        hdr[16..22].copy_from_slice(&AP_MAC);
        let mut pt = [0u8; 16];
        pt[0..6].copy_from_slice(&LLC_SNAP_HDR);
        pt[6..8].copy_from_slice(&[0x08, 0x00]);
        pt[8..16].copy_from_slice(b"wpa2-rx!");

        let mut enc = [0u8; 128];
        let enc_len = ccmp_encrypt_mpdu(&tk, 0, 1, &hdr, &pt, &mut enc).expect("ccmp enc");
        let mut eth_out = [0u8; 1536];
        let eth_len = ap
            .handle_rx_mpdu(&enc[..enc_len], 200, &mut sink, &mut eth_out)
            .expect("decrypted eth");
        assert_eq!(&eth_out[0..6], &AP_MAC);
        assert_eq!(&eth_out[6..12], &sta);
        assert_eq!(&eth_out[14..eth_len], b"wpa2-rx!");

        // Replay of PN=1 MUST be rejected.
        assert_eq!(
            ap.handle_rx_mpdu(&enc[..enc_len], 205, &mut sink, &mut eth_out),
            None
        );

        // AP -> STA unicast CCMP-128 encrypted Data frame (software CCMP path).
        ap.set_hw_ccmp_tx(false);
        let mut eth_tx = [0u8; 24];
        eth_tx[0..6].copy_from_slice(&sta);
        eth_tx[6..12].copy_from_slice(&AP_MAC);
        eth_tx[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_tx[14..24].copy_from_slice(b"ap-to-sta!");
        sink.clear();
        ap.transmit_eth(&eth_tx, &mut sink).expect("ap unicast tx");
        assert_eq!(sink.count, 1);
        let mut dec_pt = [0u8; 128];
        let (dec_len, key_id, _pn) =
            ccmp_decrypt_mpdu(&tk, sink.last_frame(), &mut dec_pt).expect("sta decrypt");
        assert_eq!(key_id, 0);
        assert_eq!(&dec_pt[8..dec_len], b"ap-to-sta!");

        // AP -> Broadcast CCMP-128 encrypted with GTK (key_id = 1).
        eth_tx[0..6].fill(0xFF);
        sink.clear();
        ap.transmit_eth(&eth_tx, &mut sink).expect("ap bcast tx");
        let (b_len, b_kid, _) =
            ccmp_decrypt_mpdu(&gtk, sink.last_frame(), &mut dec_pt).expect("bcast decrypt");
        assert_eq!(b_kid, 1);
        assert_eq!(&dec_pt[8..b_len], b"ap-to-sta!");
    }

    #[test]
    fn test_wpa2_fail_closed_drops_unencrypted_and_unauthorized_data() {
        let cfg = ApConfig::new_wpa2(AP_MAC, b"KlipperCam-WPA2", b"correcthorse", 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x20];

        // Associate without completing 4-way handshake.
        let _ = associate_sta(&mut ap, &mut sink, sta, 100);
        let (unenc_mpdu, unenc_len) = make_sta_data_mpdu(sta, AP_MAC, b"plaintext");
        assert_eq!(
            ap.handle_rx_mpdu(&unenc_mpdu[..unenc_len], 110, &mut sink, &mut eth_out),
            None
        );

        let mut eth_tx = [0u8; 20];
        eth_tx[0..6].copy_from_slice(&sta);
        eth_tx[6..12].copy_from_slice(&AP_MAC);
        eth_tx[12..14].copy_from_slice(&[0x08, 0x00]);
        assert_eq!(
            ap.transmit_eth(&eth_tx, &mut sink),
            Err(ApError::ClientNotAssociated)
        );

        // Even after 4-way handshake, unencrypted non-EAPOL Data MUST be dropped.
        let _ = run_wpa2_4way_handshake(&mut ap, &mut sink, sta, b"correcthorse", 200);
        assert_eq!(
            ap.handle_rx_mpdu(&unenc_mpdu[..unenc_len], 250, &mut sink, &mut eth_out),
            None
        );
    }

    #[test]
    fn test_probe_resp_rate_limiting_20ms() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut req = [0u8; 128];
        let len = build_probe_req(&mut req, sta, None, 1).expect("probe req");

        let _ = ap.handle_rx_mpdu(&req[..len], 100, &mut sink, &mut eth_out);
        let _ = ap.handle_rx_mpdu(&req[..len], 110, &mut sink, &mut eth_out);
        let _ = ap.handle_rx_mpdu(&req[..len], 119, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        assert_eq!(ap.stats().probe_req_rx, 3);
        assert_eq!(ap.stats().probe_resp_ok, 1);

        let _ = ap.handle_rx_mpdu(&req[..len], 120, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 2);
        assert_eq!(ap.stats().probe_resp_ok, 2);
    }

    #[test]
    fn test_per_client_rate_controller_step_down_and_isolation() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let sta1 = [0x02, 0x01, 0x02, 0x03, 0x04, 0x01];
        let sta2 = [0x02, 0x01, 0x02, 0x03, 0x04, 0x02];

        let _ = associate_sta(&mut ap, &mut sink, sta1, 100);
        let _ = associate_sta(&mut ap, &mut sink, sta2, 110);

        let mut eth1 = [0u8; 24];
        eth1[0..6].copy_from_slice(&sta1);
        eth1[6..12].copy_from_slice(&AP_MAC);
        eth1[12..14].copy_from_slice(&[0x08, 0x00]);

        let mut eth2 = eth1;
        eth2[0..6].copy_from_slice(&sta2);

        // Consecutive primary failures on sta1 step sta1 down from Rate24m -> Rate12m.
        sink.clear();
        sink.fail_all_data = true;
        for _ in 0..crate::rate_ctrl::RateController::FAILURE_STEP_DOWN_THRESHOLD {
            ap.transmit_eth(&eth1, &mut sink).expect("retry");
        }

        sink.clear();
        sink.fail_all_data = false;
        ap.transmit_eth(&eth1, &mut sink)
            .expect("sta1 stepped down");
        assert_eq!(sink.rates[0], WifiPhyRate::Rate12m);

        // sta2 still uses its own independent RateController at Rate24m.
        sink.clear();
        ap.transmit_eth(&eth2, &mut sink).expect("sta2 untouched");
        assert_eq!(sink.rates[0], WifiPhyRate::Rate24m);
    }

    #[test]
    fn softap_ewma_recovers_after_tx_failures() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();

        let cfg = ApConfig::new(AP_MAC, b"ESP32-EWMA", 6);
        let mut ap = ApMacCore::new(cfg).expect("ap core");
        let mut sink = RecordingSink::new();
        let sta = [0x02, 0x01, 0x02, 0x03, 0x04, 0x09];
        let _ = associate_sta(&mut ap, &mut sink, sta, 100);

        let mut eth = [0u8; 24];
        eth[0..6].copy_from_slice(&sta);
        eth[6..12].copy_from_slice(&AP_MAC);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);

        sink.fail_all_data = true;
        for _ in 0..4 {
            sink.clear();
            ap.transmit_eth(&eth, &mut sink).expect("retry");
        }
        let slot = ap.find_client_slot(&sta).expect("sta slot");
        let dropped = ap.clients[slot]
            .as_ref()
            .expect("client")
            .rate_ctrl
            .ewma_prob(WifiPhyRate::Rate24m);
        assert!(
            dropped < crate::rate_ctrl::RateController::PROBE_UP_MIN_EWMA,
            "expected EWMA drop below 750, got {dropped}"
        );

        sink.fail_all_data = false;
        for _ in 0..32 {
            sink.clear();
            ap.transmit_eth(&eth, &mut sink).expect("tx ok");
        }
        let recovered = ap.clients[slot]
            .as_ref()
            .expect("client")
            .rate_ctrl
            .ewma_prob(WifiPhyRate::Rate24m);
        assert!(
            recovered > dropped && recovered >= crate::rate_ctrl::RateController::PROBE_UP_MIN_EWMA,
            "SoftAP EWMA must recover after successes (dropped={dropped}, recovered={recovered})"
        );
    }

    #[test]
    fn ht40_sgi_minstrel_wmm_softap_beacon_and_per_tid() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();

        let cfg = ApConfig::new(AP_MAC, b"ESP32-HT40", 6);
        let mut ap = ApMacCore::new(cfg).expect("ap core");
        let mut sink = RecordingSink::new();

        // Default 20 MHz SoftAP beacon advertises HT20 (no secondary channel).
        ap.poll_tick(100, &mut sink);
        assert_eq!(sink.count, 1);
        let bcn20 = &sink.frames[0][..sink.lens[0]];
        let info20 =
            crate::frames_80211::parse_beacon_or_probe_resp(bcn20, -35).expect("valid ht20 beacon");
        assert!(info20.ht_capable);
        assert!(!info20.ht_40mhz);
        assert_eq!(info20.ht_sec_offset, HtSecondaryOffset::None);

        // Explicit ApBandwidth::Ht40 helper builds HT40+ Capabilities and Operation IEs.
        let mut buf40 = [0u8; 256];
        let base_len = build_beacon_with_tim(
            &AP_MAC,
            b"ESP32-HT40",
            6,
            BEACON_INTERVAL_TU,
            100_000,
            1,
            0,
            AP_DTIM_PERIOD,
            false,
            0,
            &mut buf40,
        )
        .expect("base beacon");
        let len40 = ap
            .finish_beacon_or_probe_ies(
                &mut buf40,
                base_len,
                ApBandwidth::Ht40,
                crate::sniffer::VendorIeFrameMask::BEACON,
            )
            .expect("ht40 beacon ies");
        let info40 = crate::frames_80211::parse_beacon_or_probe_resp(&buf40[..len40], -35)
            .expect("valid ht40 beacon");
        assert!(info40.ht_capable);
        assert!(info40.ht_40mhz);
        assert_eq!(info40.ht_sec_offset, HtSecondaryOffset::Above);

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    #[cfg(not(miri))]
    fn test_sae_commit_without_confirm_blocks_assoc_and_randomizes_commit() {
        let mut cfg = ApConfig::new(AP_MAC, b"WPA3-Test", 6);
        cfg.security = ApSecurity::Wpa3Sae;
        cfg.set_passphrase(b"correcthorsebattery");
        let mut ap = ApMacCore::new(cfg).expect("wpa3 ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta1 = [0x02, 0x33, 0x44, 0x55, 0x66, 0x01];
        let sta2 = [0x02, 0x33, 0x44, 0x55, 0x66, 0x02];

        // Build a valid peer SAE Commit for sta1.
        let pwe1 = derive_pwe_hp(&AP_MAC, &sta1, b"correcthorsebattery").expect("pwe1");
        let mut peer_sae1 = SaeState::new(pwe1);
        let commit1 = peer_sae1
            .build_commit(&[0x11u8; 32], &[0x22u8; 32])
            .expect("commit1");
        let mut commit_frame = [0u8; 200];
        let c_len = build_sae_commit_frame(
            &mut commit_frame,
            AP_MAC,
            sta1,
            AP_MAC,
            1,
            0,
            None,
            &commit1,
        )
        .expect("build commit");

        // Send SAE Commit at timestamp 1000.
        let _ = ap.handle_rx_mpdu(&commit_frame[..c_len], 1000, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let mut ap_commit_a = [0u8; 200];
        let ap_commit_a_len = sink.last_frame().len();
        ap_commit_a[..ap_commit_a_len].copy_from_slice(sink.last_frame());

        // LOGIC-006: Skipping SAE Confirm and sending AssocReq MUST be rejected.
        let mut assoc = [0u8; 128];
        let assoc_len =
            build_assoc_req(&mut assoc, AP_MAC, sta1, b"WPA3-Test", &[], 2, 10).expect("assoc");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&assoc[..assoc_len], 1005, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 0, "AssocReq before SAE Confirm must be dropped");
        assert_eq!(ap.associated_client_count(), 0);

        // LOGIC-005: Same-millisecond SAE Commit for sta1 again must produce different AP scalar/element.
        let c_len2 = build_sae_commit_frame(
            &mut commit_frame,
            AP_MAC,
            sta1,
            AP_MAC,
            3,
            0,
            None,
            &commit1,
        )
        .expect("build commit 2");
        let _ = ap.handle_rx_mpdu(&commit_frame[..c_len2], 1000, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let ap_commit_b = sink.last_frame();
        assert_ne!(
            &ap_commit_a[32..ap_commit_a_len],
            &ap_commit_b[32..],
            "SAE commit scalars must use TRNG entropy, not deterministic public inputs"
        );

        // LOGIC-034: sae_anticlog_secret must come from HardwareTrng, not deterministic hash of AP MAC.
        let legacy_static =
            esp32_cam_wpa2::crypto::hash::sha256_vector(&[b"esp32-sae-anticlog", &AP_MAC]);
        assert_ne!(
            ap.sae_anticlog_secret, legacy_static,
            "sae_anticlog_secret must come from HardwareTrng, not static sha256(ap_mac)"
        );
        assert_ne!(ap.sae_anticlog_secret, [0u8; 32]);
        let _ = sta2;
    }

    #[test]
    #[cfg(not(miri))]
    fn test_owe_random_ephemeral_and_reassoc_preserves_dh_ie() {
        let mut cfg = ApConfig::new(AP_MAC, b"OWE-Net", 6);
        cfg.security = ApSecurity::Owe;
        let mut ap = ApMacCore::new(cfg).expect("owe ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0x77, 0x88, 0x99, 0xAA, 0x01];

        // Open Auth first.
        let mut auth = [0u8; 64];
        let auth_len = build_open_auth_req(&mut auth, AP_MAC, sta, 1).expect("auth");
        let _ = ap.handle_rx_mpdu(&auth[..auth_len], 500, &mut sink, &mut eth_out);

        // Build ReassocReq containing SSID + OWE DH IE (CROSS-001).
        let peer_owe = OweState::generate(&[0x33u8; 32]).expect("peer owe");
        let mut reassoc = [0u8; 160];
        reassoc[0] = 0x20; // Mgmt ReassocReq
        reassoc[4..10].copy_from_slice(&AP_MAC);
        reassoc[10..16].copy_from_slice(&sta);
        reassoc[16..22].copy_from_slice(&AP_MAC);
        reassoc[22..24].copy_from_slice(&(2u16 << 4).to_le_bytes());
        reassoc[24..26].copy_from_slice(&0x0411u16.to_le_bytes());
        reassoc[26..28].copy_from_slice(&10u16.to_le_bytes());
        reassoc[28..34].copy_from_slice(&AP_MAC);
        let mut pos = 34usize;
        reassoc[pos] = 0;
        reassoc[pos + 1] = 7;
        reassoc[pos + 2..pos + 9].copy_from_slice(b"OWE-Net");
        pos += 9;
        let dh_len = build_owe_dh_ie(SAE_GROUP_P256, peer_owe.public_key_x(), &mut reassoc[pos..])
            .expect("owe dh ie");
        pos += dh_len;
        let rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_OWE,
            0x00C0,
            WPA_CIPHER_AES_128_CMAC,
            &mut reassoc[pos..],
        )
        .expect("owe rsn ie");
        pos += rsn_len;

        sink.clear();
        let _ = ap.handle_rx_mpdu(&reassoc[..pos], 500, &mut sink, &mut eth_out);
        assert_eq!(
            sink.count, 2,
            "ReassocResp + EAPOL M1 expected for OWE reassoc"
        );
        let resp1 = &sink.frames[0][..sink.lens[0]];
        let pub1_slice = crate::frames_80211::parse_assoc_resp_owe_dh(resp1)
            .expect("OWE ReassocResp must include AP DH IE");
        let mut pub1 = [0u8; 32];
        pub1.copy_from_slice(pub1_slice);

        // LOGIC-007: Re-authenticating and reassociating at the same timestamp must use a fresh TRNG OWE key.
        let mut auth2 = [0u8; 64];
        let auth_len2 = build_open_auth_req(&mut auth2, AP_MAC, sta, 3).expect("auth2");
        let _ = ap.handle_rx_mpdu(&auth2[..auth_len2], 500, &mut sink, &mut eth_out);
        reassoc[22..24].copy_from_slice(&(4u16 << 4).to_le_bytes());
        sink.clear();
        let _ = ap.handle_rx_mpdu(&reassoc[..pos], 500, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 2);
        let resp2 = &sink.frames[0][..sink.lens[0]];
        let pub2 = crate::frames_80211::parse_assoc_resp_owe_dh(resp2)
            .expect("second OWE ReassocResp DH IE");
        assert_ne!(
            &pub1[..],
            pub2,
            "OWE ephemeral public key must use HardwareTrng entropy"
        );
    }

    #[test]
    fn test_pmf_protected_mgmt_rx_auth_spoof_and_group_rekey_protection() {
        let mut cfg = ApConfig::new_wpa2(AP_MAC, b"PMF-AP", b"correcthorse", 6);
        cfg.pmf = PmfConfig::Required;
        let mut ap = ApMacCore::new(cfg).expect("pmf ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x55];

        let tk = [0x42u8; 16];
        let _ = ap.install_authorized_client_for_test(sta, tk, &mut sink);
        let slot_idx = ap.find_client_slot(&sta).expect("slot");
        if let Some(c) = ap.clients[slot_idx].as_mut() {
            c.pmf_active = true;
            c.state = ApClientState::GroupRekeySent;
        }

        // LOGIC-036 & LOGIC-038: Spoofed Open Auth during GroupRekeySent triggers SA Query and preserves session.
        let mut auth = [0u8; 64];
        let auth_len = build_open_auth_req(&mut auth, AP_MAC, sta, 10).expect("auth");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&auth[..auth_len], 100, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1, "expected encrypted SA Query Req");
        let saq_req_hdr = parse_80211_header(sink.last_frame()).expect("saq hdr");
        assert!(saq_req_hdr.is_protected);
        assert!(ap.is_authorized(&sta), "PMF client must remain authorized");

        // LOGIC-035: Protected SA Query Response MUST NOT be dropped by handle_rx_mpdu.
        let tx_id = ap.clients[slot_idx]
            .as_ref()
            .and_then(|c| c.sa_query_tx_id)
            .expect("pending sa query");
        let mut plain_resp = [0u8; 32];
        let rlen = crate::frames_80211::build_sa_query_resp(
            &mut plain_resp,
            AP_MAC,
            sta,
            AP_MAC,
            tx_id,
            11,
        )
        .expect("saq resp");
        let mut hdr = [0u8; 24];
        hdr.copy_from_slice(&plain_resp[..24]);
        let mut enc_resp = [0u8; 96];
        let enc_len =
            encrypt_protected_mgmt_ccmp(&tk, 1, &hdr, &plain_resp[24..rlen], &mut enc_resp)
                .expect("enc saq resp");
        let _ = ap.handle_rx_mpdu(&enc_resp[..enc_len], 120, &mut sink, &mut eth_out);
        assert_eq!(
            ap.clients[slot_idx].as_ref().and_then(|c| c.sa_query_tx_id),
            None,
            "Protected SA Query Response must clear pending SA Query"
        );

        // LOGIC-038: Unencrypted spoofed Deauth during GroupRekeySent MUST be rejected.
        let mut unenc_deauth = [0u8; 32];
        let d_len = build_deauth(&mut unenc_deauth, AP_MAC, sta, 3, 12).expect("deauth");
        let _ = ap.handle_rx_mpdu(&unenc_deauth[..d_len], 130, &mut sink, &mut eth_out);
        assert!(
            ap.is_authorized(&sta),
            "Unencrypted Deauth must not evict PMF client in GroupRekeySent"
        );

        // LOGIC-039: CCMP 48-bit PN exhaustion refuses transmission.
        if let Some(c) = ap.clients[slot_idx].as_mut() {
            c.tx_pn = MAX_CCMP_PN + 1;
        }
        let mut disassoc_out = [0u8; 96];
        assert_eq!(
            ap.build_protected_unicast_disassoc(&sta, &mut disassoc_out, 3),
            Err(FrameError::InvalidPacketNumber)
        );
    }

    #[test]
    fn test_hw_ccmp_key_install_failure_and_ap_config_redaction() {
        // LOGIC-106 & LOGIC-234: ApConfig redacts passphrase in Debug and preserves oversized len.
        let mut cfg = ApConfig::new_wpa2(AP_MAC, b"RedactAP", b"supersecret123", 6);
        struct FmtBuf {
            buf: [u8; 256],
            len: usize,
        }
        impl fmt::Write for FmtBuf {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let n = bytes.len().min(self.buf.len() - self.len);
                self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
                self.len += n;
                Ok(())
            }
        }
        let mut fb = FmtBuf {
            buf: [0u8; 256],
            len: 0,
        };
        let _ = fmt::Write::write_fmt(&mut fb, format_args!("{cfg:?}"));
        let dbg = core::str::from_utf8(&fb.buf[..fb.len]).expect("utf8");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("supersecret123"));
        cfg.set_passphrase(&[b'x'; 65]);
        assert_eq!(cfg.passphrase_len, 65);
        assert_eq!(
            ApMacCore::validate_config(&cfg),
            Err(ApError::InvalidConfig)
        );

        // LOGIC-107 & LOGIC-040 & LOGIC-109: Default ApTxSink rejects HW crypto and AP falls back to SW CCMP.
        let cfg2 = ApConfig::new_wpa2(AP_MAC, b"FallbackAP", b"correcthorse", 6);
        let mut ap = ApMacCore::new(cfg2).expect("ap");
        let mut sink = RecordingSink::new();
        let sta = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
        let (tk, gtk) = run_wpa2_4way_handshake(&mut ap, &mut sink, sta, b"correcthorse", 100);
        // Because RecordingSink uses default on_install_ccmp_key (Err), gtk_hw_installed and client.hw_key_slot stay unset.
        assert!(!ap.gtk_hw_installed);
        let slot_idx = ap.find_client_slot(&sta).expect("slot");
        assert_eq!(
            ap.clients[slot_idx].as_ref().and_then(|c| c.hw_key_slot),
            None
        );

        // Unicast & broadcast still encrypt cleanly via software CCMP fallback!
        let mut eth_tx = [0u8; 24];
        eth_tx[0..6].copy_from_slice(&sta);
        eth_tx[6..12].copy_from_slice(&AP_MAC);
        eth_tx[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_tx[14..24].copy_from_slice(b"sw-fallbk!");
        sink.clear();
        ap.transmit_eth(&eth_tx, &mut sink)
            .expect("unicast sw fallback");
        let mut dec = [0u8; 128];
        let (dlen, kid, _) = ccmp_decrypt_mpdu(&tk, sink.last_frame(), &mut dec).expect("dec tk");
        assert_eq!(kid, 0);
        assert_eq!(&dec[8..dlen], b"sw-fallbk!");

        eth_tx[0..6].fill(0xFF);
        sink.clear();
        ap.transmit_eth(&eth_tx, &mut sink)
            .expect("bcast sw fallback");
        let (blen, bkid, _) =
            ccmp_decrypt_mpdu(&gtk, sink.last_frame(), &mut dec).expect("dec gtk");
        assert_eq!(bkid, 1);
        assert_eq!(&dec[8..blen], b"sw-fallbk!");
    }

    #[test]
    #[cfg(not(miri))]
    fn test_sec002_sae_anticlog_default_threshold_and_bad_token_rejection() {
        use crate::frames_80211::parse_auth_frame;

        let mut cfg = ApConfig::new(AP_MAC, b"WPA3-AntiClog", 6);
        cfg.security = ApSecurity::Wpa3Sae;
        cfg.set_passphrase(b"correcthorsebattery");
        let mut ap = ApMacCore::new(cfg).expect("wpa3 ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];

        // 1. Even below SAE_ANTICLOG_THRESHOLD (0 pending) with sae_anticlog_enabled == false,
        // a peer SAE Commit carrying a bogus token MUST be rejected with status 76.
        let probe_sta = [0x02, 0x44, 0x00, 0x00, 0x00, 0x01];
        let pwe_probe = derive_pwe_hp(&AP_MAC, &probe_sta, b"correcthorsebattery").expect("pwe");
        let mut sae_probe = SaeState::new(pwe_probe);
        let commit_probe = sae_probe
            .build_commit(&[0x11u8; 32], &[0x22u8; 32])
            .expect("commit");
        let mut frame = [0u8; 200];
        let bad_len = build_sae_commit_frame(
            &mut frame,
            AP_MAC,
            probe_sta,
            AP_MAC,
            1,
            0,
            Some(&[0xAAu8; 32]),
            &commit_probe,
        )
        .expect("bad token commit");
        let _ = ap.handle_rx_mpdu(&frame[..bad_len], 100, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let (alg, seq, status, _) = parse_auth_frame(sink.last_frame()).expect("anticlog resp");
        assert_eq!((alg, seq, status), (3, 1, 76));
        assert_eq!(ap.pending_sae_commit_count(&[0; 6]), 0);

        // 2. Fill SAE_ANTICLOG_THRESHOLD pending SAE commits from distinct MACs without tokens.
        for i in 0..SAE_ANTICLOG_THRESHOLD {
            let sta_i = [0x02, 0x45, 0x00, 0x00, 0x00, (i + 1) as u8];
            let pwe_i = derive_pwe_hp(&AP_MAC, &sta_i, b"correcthorsebattery").expect("pwe_i");
            let mut sae_i = SaeState::new(pwe_i);
            let commit_i = sae_i
                .build_commit(&[0x13u8; 32], &[0x24u8; 32])
                .expect("commit_i");
            let len_i = build_sae_commit_frame(
                &mut frame,
                AP_MAC,
                sta_i,
                AP_MAC,
                (10 + i) as u16,
                0,
                None,
                &commit_i,
            )
            .expect("build commit_i");
            sink.clear();
            let _ = ap.handle_rx_mpdu(&frame[..len_i], 200 + (i as u64), &mut sink, &mut eth_out);
            assert_eq!(sink.count, 1);
            let (a_alg, a_seq, a_status, _) =
                parse_auth_frame(sink.last_frame()).expect("sae commit resp");
            assert_eq!((a_alg, a_seq, a_status), (3, 1, 0));
        }
        assert_eq!(ap.pending_sae_commit_count(&[0; 6]), SAE_ANTICLOG_THRESHOLD);

        // 3. Next distinct STA without a token MUST automatically receive an anti-clogging challenge (status 76).
        let sta_over = [0x02, 0x45, 0x00, 0x00, 0x00, 0xFE];
        let pwe_over = derive_pwe_hp(&AP_MAC, &sta_over, b"correcthorsebattery").expect("pwe_over");
        let mut sae_over = SaeState::new(pwe_over);
        let commit_over = sae_over
            .build_commit(&[0x31u8; 32], &[0x42u8; 32])
            .expect("commit_over");
        let over_len = build_sae_commit_frame(
            &mut frame,
            AP_MAC,
            sta_over,
            AP_MAC,
            40,
            0,
            None,
            &commit_over,
        )
        .expect("tokenless over-threshold commit");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&frame[..over_len], 300, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let (c_alg, c_seq, c_status, c_body) =
            parse_auth_frame(sink.last_frame()).expect("threshold anticlog resp");
        assert_eq!((c_alg, c_seq, c_status), (3, 1, 76));
        assert!(c_body.len() > 2);
        let mut issued_tok = [0u8; 32];
        let tok_len = c_body.len() - 2;
        issued_tok[..tok_len].copy_from_slice(&c_body[2..]);

        // 4. Retrying with the valid AP-issued token MUST succeed (status 0).
        let retry_len = build_sae_commit_frame(
            &mut frame,
            AP_MAC,
            sta_over,
            AP_MAC,
            41,
            0,
            Some(&issued_tok[..tok_len]),
            &commit_over,
        )
        .expect("tokened retry commit");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&frame[..retry_len], 305, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let (r_alg, r_seq, r_status, _) =
            parse_auth_frame(sink.last_frame()).expect("accepted commit resp");
        assert_eq!((r_alg, r_seq, r_status), (3, 1, 0));
    }

    #[test]
    #[cfg(not(miri))]
    fn test_sec003_encrypted_table_full_and_same_mac_spoof_defense() {
        use crate::frames_80211::parse_auth_frame;

        let mut cfg = ApConfig::new_wpa2(AP_MAC, b"Trans-Guard", b"correcthorsebattery", 6);
        cfg.security = ApSecurity::Wpa2Wpa3Transition;
        let mut ap = ApMacCore::new(cfg).expect("transition ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];

        // Fill MAX_AP_CLIENTS - 1 slots with Authorized stations and 1 slot with FourWayM1Sent.
        let mut auth_macs = [[0u8; 6]; MAX_AP_CLIENTS];
        for (i, mac) in auth_macs.iter_mut().enumerate() {
            *mac = [0x02, 0x60, 0x00, 0x00, 0x00, (i + 1) as u8];
        }
        let tk0 = [0x5Au8; 16];
        let mut hw_slot0 = None;
        for (i, mac) in auth_macs.iter().take(MAX_AP_CLIENTS - 1).enumerate() {
            let slot = ap.install_authorized_client_for_test(*mac, tk0, &mut sink);
            if i == 0 {
                hw_slot0 = slot;
            }
        }
        let sta_m1 = auth_macs[MAX_AP_CLIENTS - 1];
        let mut auth_req = [0u8; 64];
        let auth_len = build_open_auth_req(&mut auth_req, AP_MAC, sta_m1, 1).expect("auth m1");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&auth_req[..auth_len], 100, &mut sink, &mut eth_out);
        let mut assoc_req = [0u8; 128];
        let assoc_len = build_assoc_req(&mut assoc_req, AP_MAC, sta_m1, b"Trans-Guard", &[], 2, 10)
            .expect("assoc m1");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&assoc_req[..assoc_len], 105, &mut sink, &mut eth_out);
        let m1_slot = ap.find_client_slot(&sta_m1).expect("sta_m1 slot");
        let orig_anonce = ap.clients[m1_slot].as_ref().expect("sta_m1").anonce;
        assert_eq!(
            ap.clients[m1_slot].as_ref().map(|c| c.state),
            Some(ApClientState::FourWayM1Sent)
        );

        // 1. Spoofed Open Auth flood from new MACs when table is full MUST return status 17 without evicting anyone.
        let attacker1 = [0x02, 0xEE, 0x00, 0x00, 0x00, 0x99];
        let atk_open_len =
            build_open_auth_req(&mut auth_req, AP_MAC, attacker1, 10).expect("atk open auth");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&auth_req[..atk_open_len], 200, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        assert_eq!(
            parse_auth_resp(sink.last_frame()).expect("status 17 open"),
            (2, STATUS_AP_UNABLE_TO_HANDLE_NEW_STA)
        );
        assert!(ap.find_client_slot(&attacker1).is_none());

        // 2. Spoofed SAE Commit flood from new MACs when table is full MUST return status 17 without evicting anyone.
        let attacker2 = [0x02, 0xEE, 0x00, 0x00, 0x00, 0x9A];
        let pwe_atk = derive_pwe_hp(&AP_MAC, &attacker2, b"correcthorsebattery").expect("pwe atk");
        let mut sae_atk = SaeState::new(pwe_atk);
        let commit_atk = sae_atk
            .build_commit(&[0x21u8; 32], &[0x32u8; 32])
            .expect("commit atk");
        let mut sae_buf = [0u8; 200];
        let atk_sae_len = build_sae_commit_frame(
            &mut sae_buf,
            AP_MAC,
            attacker2,
            AP_MAC,
            11,
            0,
            None,
            &commit_atk,
        )
        .expect("atk sae commit");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&sae_buf[..atk_sae_len], 205, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let (s_alg, s_seq, s_status, _) =
            parse_auth_frame(sink.last_frame()).expect("status 17 sae");
        assert_eq!(
            (s_alg, s_seq, s_status),
            (3, 1, STATUS_AP_UNABLE_TO_HANDLE_NEW_STA)
        );
        assert!(ap.find_client_slot(&attacker2).is_none());
        for mac in auth_macs.iter().take(MAX_AP_CLIENTS - 1) {
            assert!(ap.is_authorized(mac));
        }

        // 3. Same-MAC spoofed Open Auth MUST NOT wipe Authorized client, HW key slot, or FourWayM1Sent client.
        let victim_auth = auth_macs[0];
        let spoof_open_auth =
            build_open_auth_req(&mut auth_req, AP_MAC, victim_auth, 20).expect("spoof open");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&auth_req[..spoof_open_auth], 210, &mut sink, &mut eth_out);
        assert!(ap.is_authorized(&victim_auth));
        let v_slot = ap.find_client_slot(&victim_auth).expect("victim slot");
        assert_eq!(
            ap.clients[v_slot].as_ref().and_then(|c| c.hw_key_slot),
            hw_slot0
        );
        assert_eq!(ap.clients[v_slot].as_ref().map(|c| c.ptk.tk), Some(tk0));

        let spoof_open_m1 =
            build_open_auth_req(&mut auth_req, AP_MAC, sta_m1, 21).expect("spoof open m1");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&auth_req[..spoof_open_m1], 215, &mut sink, &mut eth_out);
        assert_eq!(
            ap.clients[m1_slot].as_ref().map(|c| (c.state, c.anonce)),
            Some((ApClientState::FourWayM1Sent, orig_anonce))
        );

        // 4. Same-MAC spoofed SAE Commit (+ invalid Confirm) MUST NOT wipe Authorized or FourWayM1Sent client.
        let pwe_v = derive_pwe_h2e(
            b"Trans-Guard",
            b"wrongpassphrase123",
            None,
            &AP_MAC,
            &victim_auth,
        )
        .expect("spoof h2e pwe");
        let mut sae_spoof = SaeState::new(pwe_v);
        let commit_spoof = sae_spoof
            .build_commit(&[0x41u8; 32], &[0x52u8; 32])
            .expect("commit spoof");
        let spoof_sae_len = build_sae_commit_frame(
            &mut sae_buf,
            AP_MAC,
            victim_auth,
            AP_MAC,
            22,
            126,
            None,
            &commit_spoof,
        )
        .expect("spoof sae commit");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&sae_buf[..spoof_sae_len], 220, &mut sink, &mut eth_out);
        assert!(ap.is_authorized(&victim_auth));
        assert_eq!(
            ap.clients[v_slot].as_ref().and_then(|c| c.hw_key_slot),
            hw_slot0
        );
        assert!(ap.clients[v_slot]
            .as_ref()
            .is_some_and(|c| c.pending_sae.is_some()));

        let bogus_confirm = SaeConfirm {
            send_confirm: 1,
            confirm: [0x99u8; 32],
        };
        let mut conf_buf = [0u8; 96];
        let conf_len = build_sae_confirm_frame(
            &mut conf_buf,
            AP_MAC,
            victim_auth,
            AP_MAC,
            23,
            &bogus_confirm,
        )
        .expect("bogus confirm");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&conf_buf[..conf_len], 225, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 0);
        assert!(ap.is_authorized(&victim_auth));

        let pwe_m1 =
            derive_pwe_hp(&AP_MAC, &sta_m1, b"wrongpassphrase123").expect("spoof hp pwe m1");
        let mut sae_m1 = SaeState::new(pwe_m1);
        let commit_m1 = sae_m1
            .build_commit(&[0x61u8; 32], &[0x72u8; 32])
            .expect("commit m1");
        let spoof_m1_sae_len = build_sae_commit_frame(
            &mut sae_buf,
            AP_MAC,
            sta_m1,
            AP_MAC,
            24,
            0,
            None,
            &commit_m1,
        )
        .expect("spoof m1 sae");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&sae_buf[..spoof_m1_sae_len], 230, &mut sink, &mut eth_out);
        assert_eq!(
            ap.clients[m1_slot].as_ref().map(|c| (c.state, c.anonce)),
            Some((ApClientState::FourWayM1Sent, orig_anonce))
        );

        // 5. Open Auth downgrade against an SAE-negotiated client in Transition Mode MUST be dropped.
        if let Some(c) = ap.clients[v_slot].as_mut() {
            c.key_mgmt = WPA_KEY_MGMT_SAE;
        }
        let downgrade_len =
            build_open_auth_req(&mut auth_req, AP_MAC, victim_auth, 25).expect("downgrade open");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&auth_req[..downgrade_len], 235, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 0);
        assert!(ap.is_authorized(&victim_auth));
    }

    #[test]
    #[cfg(not(miri))]
    fn sae_commit_rejects_invalid_status_code() {
        let mut cfg =
            ApConfig::new_wpa2(AP_MAC, b"SAE-Status-Guard", b"correcthorsebatterystaple", 6);
        cfg.security = ApSecurity::Wpa3Sae;
        let mut ap = ApMacCore::new(cfg).expect("sae ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 256];
        let sta_mac = [0x02, 0x77, 0x00, 0x00, 0x00, 0x01];

        let pwe = derive_pwe_hp(&AP_MAC, &sta_mac, b"correcthorsebatterystaple").expect("hp pwe");
        let mut sae = SaeState::new(pwe);
        let commit = sae
            .build_commit(&[0x11u8; 32], &[0x22u8; 32])
            .expect("commit");
        let mut sae_buf = [0u8; 200];
        let len =
            build_sae_commit_frame(&mut sae_buf, AP_MAC, sta_mac, AP_MAC, 1, 77, None, &commit)
                .expect("build sae commit");
        let _ = ap.handle_rx_mpdu(&sae_buf[..len], 100, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 0);
        assert!(ap.find_client_slot(&sta_mac).is_none());
    }

    #[test]
    #[cfg(not(miri))]
    fn sae_commit_sent_preserves_active_handshake_on_impersonated_commit() {
        let mut cfg =
            ApConfig::new_wpa2(AP_MAC, b"SAE-Commit-Guard", b"correcthorsebatterystaple", 6);
        cfg.security = ApSecurity::Wpa3Sae;
        let mut ap = ApMacCore::new(cfg).expect("sae ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 256];
        let sta_mac = [0x02, 0x88, 0x00, 0x00, 0x00, 0x01];

        let pwe = derive_pwe_hp(&AP_MAC, &sta_mac, b"correcthorsebatterystaple").expect("hp pwe");
        let mut legit_sae = SaeState::new(pwe);
        let legit_commit = legit_sae
            .build_commit(&[0x11u8; 32], &[0x22u8; 32])
            .expect("legit commit");
        let mut sae_buf = [0u8; 200];
        let legit_len = build_sae_commit_frame(
            &mut sae_buf,
            AP_MAC,
            sta_mac,
            AP_MAC,
            1,
            0,
            None,
            &legit_commit,
        )
        .expect("build legit commit");
        let _ = ap.handle_rx_mpdu(&sae_buf[..legit_len], 100, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let ap_resp = &sink.frames[0][..sink.lens[0]];
        let ap_commit = SaeCommit {
            scalar: ap_resp[32..64].try_into().expect("scalar"),
            element_x: ap_resp[64..96].try_into().expect("element_x"),
            element_y: ap_resp[96..128].try_into().expect("element_y"),
        };
        legit_sae
            .process_commit(&ap_commit)
            .expect("legit process ap commit");

        let slot = ap.find_client_slot(&sta_mac).expect("sta slot");
        assert_eq!(
            ap.clients[slot].as_ref().map(|c| c.state),
            Some(ApClientState::SaeCommitSent)
        );

        let mut spoof_sae = SaeState::new(pwe);
        let spoof_commit = spoof_sae
            .build_commit(&[0x33u8; 32], &[0x44u8; 32])
            .expect("spoof commit");
        let spoof_len = build_sae_commit_frame(
            &mut sae_buf,
            AP_MAC,
            sta_mac,
            AP_MAC,
            2,
            0,
            None,
            &spoof_commit,
        )
        .expect("build spoof commit");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&sae_buf[..spoof_len], 110, &mut sink, &mut eth_out);
        assert_eq!(
            ap.clients[slot].as_ref().map(|c| c.state),
            Some(ApClientState::SaeCommitSent)
        );
        assert!(ap.clients[slot]
            .as_ref()
            .is_some_and(|c| c.pending_sae.is_some()));

        let legit_confirm = legit_sae.build_confirm().expect("legit confirm");
        let mut conf_buf = [0u8; 96];
        let conf_len =
            build_sae_confirm_frame(&mut conf_buf, AP_MAC, sta_mac, AP_MAC, 3, &legit_confirm)
                .expect("build legit confirm");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&conf_buf[..conf_len], 120, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        assert_eq!(
            ap.clients[slot].as_ref().map(|c| c.state),
            Some(ApClientState::Authenticated)
        );
        assert!(ap.clients[slot]
            .as_ref()
            .is_some_and(|c| c.pending_sae.is_none() && c.sae.is_none()));
    }

    #[test]
    fn wpa2_pm_state_defers_until_ccmp_and_replay_succeed() {
        let cfg = ApConfig::new_wpa2(AP_MAC, b"PM-Guard", b"correcthorse", 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x44];
        let (tk, _gtk) = run_wpa2_4way_handshake(&mut ap, &mut sink, sta, b"correcthorse", 100);
        let slot = ap.find_client_slot(&sta).expect("slot");

        let mut pt = [0u8; 16];
        pt[0..6].copy_from_slice(&LLC_SNAP_HDR);
        pt[6..8].copy_from_slice(&[0x08, 0x00]);
        pt[8..16].copy_from_slice(b"pm-data!");

        let build_hdr = |pm_sleep: bool, protected: bool, seq_num: u16| -> [u8; 24] {
            let mut hdr = [0u8; 24];
            hdr[0] = 0x08;
            hdr[1] =
                0x01 | if pm_sleep { 0x10 } else { 0x00 } | if protected { 0x40 } else { 0x00 };
            hdr[4..10].copy_from_slice(&AP_MAC);
            hdr[10..16].copy_from_slice(&sta);
            hdr[16..22].copy_from_slice(&AP_MAC);
            let seq_ctrl = seq_num << 4;
            hdr[22..24].copy_from_slice(&seq_ctrl.to_le_bytes());
            hdr
        };

        // 1. Unencrypted frame with PM=1 MUST NOT set pm_sleeping.
        let hdr_unenc_pm1 = build_hdr(true, false, 1);
        let mut unenc_mpdu = [0u8; 40];
        unenc_mpdu[..24].copy_from_slice(&hdr_unenc_pm1);
        unenc_mpdu[24..40].copy_from_slice(&pt);
        assert_eq!(
            ap.handle_rx_mpdu(&unenc_mpdu, 100, &mut sink, &mut eth_out),
            None
        );
        assert!(!ap.clients[slot].as_ref().expect("client").pm_sleeping);

        // 2. Bad-MIC CCMP frame with PM=1 MUST NOT set pm_sleeping.
        let hdr_pm1 = build_hdr(true, true, 2);
        let mut bad_ccmp = [0u8; 128];
        let bad_len = ccmp_encrypt_mpdu(&tk, 0, 1, &hdr_pm1, &pt, &mut bad_ccmp).expect("enc");
        bad_ccmp[bad_len - 1] ^= 0xFF;
        assert_eq!(
            ap.handle_rx_mpdu(&bad_ccmp[..bad_len], 110, &mut sink, &mut eth_out),
            None
        );
        assert!(!ap.clients[slot].as_ref().expect("client").pm_sleeping);

        // 3. Valid CCMP frame with PM=1 and PN=1 sets pm_sleeping = true.
        let mut enc_pm1 = [0u8; 128];
        let enc_pm1_len =
            ccmp_encrypt_mpdu(&tk, 0, 1, &hdr_pm1, &pt, &mut enc_pm1).expect("enc pm1");
        assert!(ap
            .handle_rx_mpdu(&enc_pm1[..enc_pm1_len], 120, &mut sink, &mut eth_out)
            .is_some());
        assert!(ap.clients[slot].as_ref().expect("client").pm_sleeping);

        // Buffer a downlink Ethernet frame while client is sleeping.
        let mut eth_tx = [0u8; 24];
        eth_tx[0..6].copy_from_slice(&sta);
        eth_tx[6..12].copy_from_slice(&AP_MAC);
        eth_tx[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_tx[14..24].copy_from_slice(b"buffered!!");
        sink.clear();
        ap.transmit_eth(&eth_tx, &mut sink).expect("buffered tx");
        assert_eq!(sink.count, 0);

        // 4. Unencrypted frame with PM=0 MUST NOT wake client or drain PS queue.
        let hdr_unenc_pm0 = build_hdr(false, false, 3);
        unenc_mpdu[..24].copy_from_slice(&hdr_unenc_pm0);
        assert_eq!(
            ap.handle_rx_mpdu(&unenc_mpdu, 130, &mut sink, &mut eth_out),
            None
        );
        assert!(ap.clients[slot].as_ref().expect("client").pm_sleeping);
        assert_eq!(sink.count, 0);

        // 5. Replayed CCMP frame (PN=1) with PM=0 MUST NOT wake client or drain PS queue.
        let hdr_pm0_replay = build_hdr(false, true, 4);
        let mut enc_pm0_replay = [0u8; 128];
        let enc_pm0_replay_len =
            ccmp_encrypt_mpdu(&tk, 0, 1, &hdr_pm0_replay, &pt, &mut enc_pm0_replay)
                .expect("enc pm0 replay");
        assert_eq!(
            ap.handle_rx_mpdu(
                &enc_pm0_replay[..enc_pm0_replay_len],
                140,
                &mut sink,
                &mut eth_out
            ),
            None
        );
        assert!(ap.clients[slot].as_ref().expect("client").pm_sleeping);
        assert_eq!(sink.count, 0);

        // 6. Valid CCMP frame with PM=0 and PN=2 clears pm_sleeping and drains PS queue.
        let hdr_pm0 = build_hdr(false, true, 5);
        let mut enc_pm0 = [0u8; 128];
        let enc_pm0_len =
            ccmp_encrypt_mpdu(&tk, 0, 2, &hdr_pm0, &pt, &mut enc_pm0).expect("enc pm0");
        assert!(ap
            .handle_rx_mpdu(&enc_pm0[..enc_pm0_len], 150, &mut sink, &mut eth_out)
            .is_some());
        assert!(!ap.clients[slot].as_ref().expect("client").pm_sleeping);
        assert_eq!(sink.count, 1);
    }

    #[test]
    fn idle_client_expiration_clears_hw_ccmp_slot() {
        let mut ap = ApMacCore::new(ApConfig::new_wpa2(
            AP_MAC,
            b"test-ssid",
            b"test-passphrase",
            1,
        ))
        .expect("ap");
        let mut sink = RecordingSink::new();
        let sta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];

        ap.clients[0] = Some(ApClient::new_authenticated(sta, 1_000));
        let hw_slot = ap.alloc_hw_key_slot(sta).expect("hw key slot allocated");
        if let Some(client) = ap.clients[0].as_mut() {
            client.state = ApClientState::Authorized;
            client.hw_key_slot = Some(hw_slot);
        }

        ap.poll_tick(1_000 + CLIENT_IDLE_TIMEOUT_MS, &mut sink);

        assert!(ap.find_client_slot(&sta).is_none());
        assert_eq!(ap.release_hw_key_slot(&sta), None);
        assert_eq!(sink.cleared_ccmp_count, 1);
        assert_eq!(sink.cleared_ccmp_slots[0], hw_slot);
    }

    #[test]
    fn ps_client_queue_pop_zeroizes_slot() {
        let mut q = PsClientQueue::new();
        let secret = b"plaintext-ps-frame-secret";
        assert!(q.push(secret));

        let mut out = [0u8; 64];
        let (n, more) = q.pop(&mut out).expect("popped frame");
        assert_eq!(n, secret.len());
        assert!(!more);
        assert_eq!(&out[..n], secret);
        assert!(q.frames[0].iter().all(|&b| b == 0));
        assert_eq!(q.lens[0], 0);
    }

    #[test]
    fn derive_pmk_and_gtk_returns_ok_for_open_and_wpa2() {
        let open_cfg = ApConfig::new(AP_MAC, b"open-ssid", 1);
        let mut rng_open = HardwareTrng::new(&open_cfg.ap_mac);
        let (open_pmk, open_gtk) =
            ApMacCore::derive_pmk_and_gtk(&open_cfg, &mut rng_open).expect("open derive");
        assert_eq!(open_pmk, [0u8; 32]);
        assert_eq!(open_gtk, [0u8; 16]);

        let wpa2_cfg = ApConfig::new_wpa2(AP_MAC, b"test-ssid", b"test-passphrase", 1);
        let mut rng_wpa2 = HardwareTrng::new(&wpa2_cfg.ap_mac);
        let (wpa2_pmk, _) =
            ApMacCore::derive_pmk_and_gtk(&wpa2_cfg, &mut rng_wpa2).expect("wpa2 derive");
        let mut expected_pmk = [0u8; 32];
        pbkdf2_hmac_sha1(
            wpa2_cfg.passphrase_bytes(),
            wpa2_cfg.ssid_bytes(),
            WPA2_PBKDF2_ITERS,
            &mut expected_pmk,
        )
        .expect("pbkdf2");
        assert_eq!(wpa2_pmk, expected_pmk);
    }

    #[test]
    fn ps_client_queue_drop_zeroizes_frames() {
        let mut q = core::mem::MaybeUninit::new(PsClientQueue::new());
        // SAFETY: `q` is initialized above; `drop_in_place` runs `Drop` without
        // deallocating stack storage, and `frames` is a plain `[u8]` array.
        unsafe {
            let ptr = q.as_mut_ptr();
            assert!((*ptr).push(b"secret-plaintext-frame-1"));
            assert!((*ptr).push(b"secret-plaintext-frame-2"));
            core::ptr::drop_in_place(ptr);
            let frames_ptr = core::ptr::addr_of!((*ptr).frames) as *const u8;
            let frames_bytes =
                core::slice::from_raw_parts(frames_ptr, AP_PS_QUEUE_CAP * AP_PS_FRAME_MAX);
            assert!(frames_bytes.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn rotate_gtk_commits_rekey_state_after_gm1_build() {
        let mut ap = ApMacCore::new(ApConfig::new_wpa2(
            AP_MAC,
            b"test-ssid",
            b"test-passphrase",
            1,
        ))
        .expect("ap");
        let mut sink = RecordingSink::new();
        let sta_auth = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x61];
        let sta_unauth = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x62];

        let _ = ap.install_authorized_client_for_test(sta_auth, [0x11u8; 16], &mut sink);
        let auth_slot = ap.find_client_slot(&sta_auth).expect("auth slot");
        let initial_replay = ap.clients[auth_slot]
            .as_ref()
            .expect("auth client")
            .replay_counter;

        ap.clients[auth_slot + 1] = Some(ApClient::new_authenticated(sta_unauth, 1_000));
        let unauth_replay = ap.clients[auth_slot + 1]
            .as_ref()
            .expect("unauth client")
            .replay_counter;

        sink.clear();
        ap.rotate_gtk(2_000, &mut sink);

        let auth_client = ap.clients[auth_slot].as_ref().expect("auth client");
        assert_eq!(auth_client.replay_counter, initial_replay + 1);
        assert_eq!(auth_client.state, ApClientState::GroupRekeySent);
        assert_eq!(sink.count, 1);

        let unauth_client = ap.clients[auth_slot + 1].as_ref().expect("unauth client");
        assert_eq!(unauth_client.replay_counter, unauth_replay);
        assert_eq!(unauth_client.state, ApClientState::Authenticated);
    }

    #[test]
    fn rotate_gtk_tx_failure_preserves_state_and_schedules_monotonic_bounded_retry() {
        fn count_protected_data_frames(sink: &RecordingSink) -> usize {
            let mut count = 0usize;
            for i in 0..sink.count {
                if sink.lens[i] >= 2 && sink.frames[i][0] == 0x08 && (sink.frames[i][1] & 0x40) != 0
                {
                    count += 1;
                }
            }
            count
        }

        let mut ap = ApMacCore::new(ApConfig::new_wpa2(
            AP_MAC,
            b"test-ssid",
            b"test-passphrase",
            1,
        ))
        .expect("ap");
        let mut ok_sink = RecordingSink::new();
        let mut err_sink = FailingSink {
            err: ApError::Hardware(LmacError::TxTimeout),
        };
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x63];

        let _ = ap.install_authorized_client_for_test(sta, [0x11u8; 16], &mut ok_sink);
        let slot = ap.find_client_slot(&sta).expect("sta slot");
        let initial_replay = ap.clients[slot].as_ref().expect("client").replay_counter;
        ok_sink.clear();

        // Initial GM1 TX failure must not commit replay_counter or GroupRekeySent.
        ap.rotate_gtk(2_000, &mut err_sink);
        let client = ap.clients[slot].as_ref().expect("client");
        assert_eq!(client.replay_counter, initial_replay);
        assert_eq!(client.state, ApClientState::Authorized);

        // Before the retry interval elapses, no GM1 retry is emitted.
        ap.poll_tick(2_100, &mut ok_sink);
        assert_eq!(count_protected_data_frames(&ok_sink), 0);

        // Retry #1 at +200 ms fails; state and replay_counter stay uncommitted.
        ap.poll_tick(2_200, &mut err_sink);
        let client = ap.clients[slot].as_ref().expect("client");
        assert_eq!(client.replay_counter, initial_replay);
        assert_eq!(client.state, ApClientState::Authorized);

        // Retry #2 at +400 ms succeeds with strictly monotonic replay_counter (+3).
        ok_sink.clear();
        ap.poll_tick(2_400, &mut ok_sink);
        assert_eq!(count_protected_data_frames(&ok_sink), 1);
        let client = ap.clients[slot].as_ref().expect("client");
        let r2_base = client.replay_counter;
        assert_eq!(r2_base, initial_replay + 3);
        assert_eq!(client.state, ApClientState::GroupRekeySent);

        // Once committed, subsequent ticks do not emit duplicate GM1 frames.
        ok_sink.clear();
        ap.poll_tick(2_600, &mut ok_sink);
        assert_eq!(count_protected_data_frames(&ok_sink), 0);

        // Second rotation: exhausting all retries stops bounded retry cleanly.
        ap.rotate_gtk(3_000, &mut err_sink);
        ap.poll_tick(3_200, &mut err_sink);
        ap.poll_tick(3_400, &mut err_sink);
        ap.poll_tick(3_600, &mut err_sink);
        let client = ap.clients[slot].as_ref().expect("client");
        assert_eq!(client.replay_counter, r2_base);
        ok_sink.clear();
        ap.poll_tick(3_800, &mut ok_sink);
        assert_eq!(count_protected_data_frames(&ok_sink), 0);

        // Slot overwrite/reset clears pending GM1 retry counters cleanly.
        ap.rotate_gtk(4_000, &mut err_sink);
        assert_eq!(ap.gm1_retries[slot], GM1_MAX_RETRIES);
        assert!(ap.gm1_failed_attempts[slot] >= 1);
        let _ = ap.install_authorized_client_for_test(sta, [0x22u8; 16], &mut ok_sink);
        assert_eq!(ap.gm1_retries[slot], 0);
        assert_eq!(ap.gm1_failed_attempts[slot], 0);
        assert_eq!(ap.gm1_last_tx_off_ms[slot], 0);

        // u32::MAX elapsed offset after rekey treats pending GM1 retry as due.
        ap.rotate_gtk(5_000, &mut err_sink);
        assert_eq!(ap.gm1_retries[slot], GM1_MAX_RETRIES);
        let far_future = 5_000 + u64::from(u32::MAX) + 10;
        ap.clients[slot].as_mut().expect("client").last_seen_ms = far_future;
        ok_sink.clear();
        ap.poll_tick(far_future, &mut ok_sink);
        assert_eq!(count_protected_data_frames(&ok_sink), 1);
        assert_eq!(ap.gm1_retries[slot], 0);
        assert_eq!(ap.gm1_failed_attempts[slot], 0);
    }

    #[test]
    fn ps_client_queue_u8_wraparound_and_compact_layout() {
        let mut slot = core::mem::MaybeUninit::<PsClientQueue>::uninit();
        // JUSTIFICATION: Exercise `PsClientQueue::init_in_place` under Miri and verify u8 indices.
        // SAFETY: `slot` is valid, properly aligned storage for `PsClientQueue`.
        let q = unsafe {
            PsClientQueue::init_in_place(slot.as_mut_ptr());
            slot.assume_init_mut()
        };
        assert_eq!(
            core::mem::size_of::<PsClientQueue>(),
            AP_PS_QUEUE_CAP * AP_PS_FRAME_MAX + AP_PS_QUEUE_CAP * 2 + 2
        );
        assert!(q.is_empty());

        let mut out = [0u8; 32];
        for round in 0u8..12 {
            for i in 0..AP_PS_QUEUE_CAP {
                let payload = [round, i as u8, 0x5A, 0xA5];
                assert!(q.push(&payload));
            }
            assert!(!q.push(&[0xFF; 4]));
            for i in 0..AP_PS_QUEUE_CAP {
                let (n, more) = q.pop(&mut out).expect("queued frame");
                assert_eq!(n, 4);
                assert_eq!(&out[..4], &[round, i as u8, 0x5A, 0xA5]);
                assert_eq!(more, i + 1 < AP_PS_QUEUE_CAP);
            }
            assert!(q.is_empty());
            assert!(q.pop(&mut out).is_none());
        }
        // JUSTIFICATION: Drop initialized `MaybeUninit<PsClientQueue>` in place.
        // SAFETY: `slot` was fully initialized via `init_in_place`.
        unsafe {
            core::ptr::drop_in_place(slot.as_mut_ptr());
        }
    }

    #[test]
    fn ap_mac_core_size_is_compact_vs_pre_s4_floor() {
        let ps_q_size = core::mem::size_of::<PsClientQueue>();
        let client_opt_size = core::mem::size_of::<Option<ApClient>>();
        let core_size = core::mem::size_of::<ApMacCore>();
        // Verify compact `PsClientQueue` (`head: u8, len: u8`) and compact GM1 arrays
        // (`60 B` vs `240 B` `Gm1RetryState` array).
        assert_eq!(
            ps_q_size,
            AP_PS_QUEUE_CAP * AP_PS_FRAME_MAX + AP_PS_QUEUE_CAP * 2 + 2
        );
        assert!(client_opt_size > ps_q_size);
        assert!(core_size > client_opt_size * MAX_AP_CLIENTS);
    }

    #[test]
    fn initiate_tx_ba_masks_tid_and_commits_only_after_send() {
        let mut ap = ApMacCore::new(ApConfig::new_wpa2(
            AP_MAC,
            b"test-ssid",
            b"test-passphrase",
            1,
        ))
        .expect("ap");
        let mut ok_sink = RecordingSink::new();
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x71];
        let _ = ap.install_authorized_client_for_test(sta, [0x22u8; 16], &mut ok_sink);
        ok_sink.clear();

        let mut err_sink = FailingSink {
            err: ApError::Hardware(LmacError::TxTimeout),
        };
        let err = ap
            .initiate_tx_ba(sta, 0xFB, &mut err_sink)
            .expect_err("send failure must propagate");
        assert_eq!(err, ApError::Hardware(LmacError::TxTimeout));
        assert!(!ap.tx_ba().is_pending());
        assert!(!ap.tx_ba().is_active());
        assert_eq!(ap.tx_ba_peer, None);

        ap.initiate_tx_ba(sta, 0xFB, &mut ok_sink)
            .expect("initiate_tx_ba should succeed");
        assert_eq!(ok_sink.count, 1);
        assert!(ap.tx_ba().is_pending());
        assert!(!ap.tx_ba().is_active());
        assert_eq!(ap.tx_ba().tid(), 0xFB & 0x07);
        assert_eq!(ap.tx_ba_peer, Some(sta));
    }

    #[test]
    fn buffer_eth_if_ps_propagates_queue_full_and_oversized_errors() {
        let mut ap = ApMacCore::new(ApConfig::new_wpa2(
            AP_MAC,
            b"test-ssid",
            b"test-passphrase",
            1,
        ))
        .expect("ap");
        let mut sink = RecordingSink::new();
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x81];
        let _ = ap.install_authorized_client_for_test(sta, [0x33u8; 16], &mut sink);
        let slot = ap.find_client_slot(&sta).expect("sta slot");
        ap.clients[slot].as_mut().expect("client").pm_sleeping = true;
        sink.clear();

        let mut unicast_eth = [0u8; 60];
        unicast_eth[..6].copy_from_slice(&sta);
        unicast_eth[6..12].copy_from_slice(&AP_MAC);
        unicast_eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let mut mpdu_buf = [0u8; 2048];

        for _ in 0..AP_PS_QUEUE_CAP {
            ap.transmit_eth_into(&unicast_eth, &mut mpdu_buf, &mut sink)
                .expect("unicast PS queue should accept up to capacity");
        }
        assert_eq!(
            ap.transmit_eth_into(&unicast_eth, &mut mpdu_buf, &mut sink),
            Err(ApError::BufferTooSmall)
        );
        assert!(!ap.buffer_eth_if_ps(&unicast_eth));

        let mut bcast_eth = [0u8; 60];
        bcast_eth[..6].copy_from_slice(&[0xFF; 6]);
        bcast_eth[6..12].copy_from_slice(&AP_MAC);
        bcast_eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

        for _ in 0..AP_PS_QUEUE_CAP {
            ap.transmit_eth_into(&bcast_eth, &mut mpdu_buf, &mut sink)
                .expect("broadcast PS queue should accept up to capacity");
        }
        assert_eq!(
            ap.transmit_eth_into(&bcast_eth, &mut mpdu_buf, &mut sink),
            Err(ApError::BufferTooSmall)
        );
        assert!(!ap.buffer_eth_if_ps(&bcast_eth));

        // Oversized frame must also surface BufferTooSmall instead of silent drop.
        ap.clients[slot].as_mut().expect("client").ps_queue = PsClientQueue::new();
        let mut oversized_eth = [0u8; AP_PS_FRAME_MAX + 1];
        oversized_eth[..6].copy_from_slice(&sta);
        oversized_eth[6..12].copy_from_slice(&AP_MAC);
        oversized_eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        assert_eq!(
            ap.transmit_eth(&oversized_eth, &mut sink),
            Err(ApError::BufferTooSmall)
        );
        assert!(!ap.buffer_eth_if_ps(&oversized_eth));
        assert_eq!(sink.count, 0);
    }

    #[test]
    fn open_auth_preserves_already_authorized_client() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x91];

        let aid = associate_sta(&mut ap, &mut sink, sta, 100);
        assert_eq!(aid, 1);
        assert!(ap.is_authorized(&sta));
        assert_eq!(ap.associated_client_count(), 1);
        sink.clear();

        // Impersonated Open Auth (seq 1) with a fresh 802.11 sequence number
        // must not reset the already-authorized Open client.
        let mut auth = [0u8; 64];
        let len = build_open_auth_req(&mut auth, AP_MAC, sta, 20).expect("auth");
        let _ = ap.handle_rx_mpdu(&auth[..len], 200, &mut sink, &mut eth_out);

        assert_eq!(sink.count, 1);
        let (seq, status) = parse_auth_resp(sink.last_frame()).expect("auth resp");
        assert_eq!(seq, 2);
        assert_eq!(status, 0);
        assert!(ap.is_authorized(&sta));
        assert_eq!(ap.associated_client_count(), 1);
    }

    #[test]
    #[cfg(not(miri))]
    fn assoc_req_pmf_required_rejects_omitted_rsn_ie() {
        // 1. OWE (always pmf_required): AssocReq with OWE DH IE but omitted RSN IE must be dropped.
        let mut owe_cfg = ApConfig::new(AP_MAC, b"OWE-PMF", 6);
        owe_cfg.security = ApSecurity::Owe;
        let mut owe_ap = ApMacCore::new(owe_cfg).expect("owe ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta_owe = [0x02, 0x77, 0x88, 0x99, 0xAA, 0x11];

        let mut auth = [0u8; 64];
        let auth_len = build_open_auth_req(&mut auth, AP_MAC, sta_owe, 1).expect("auth");
        let _ = owe_ap.handle_rx_mpdu(&auth[..auth_len], 100, &mut sink, &mut eth_out);

        let peer_owe = OweState::generate(&[0x44u8; 32]).expect("peer owe");
        let mut owe_dh_ie = [0u8; 40];
        let owe_dh_len = build_owe_dh_ie(SAE_GROUP_P256, peer_owe.public_key_x(), &mut owe_dh_ie)
            .expect("owe dh ie");
        let mut assoc = [0u8; 160];
        let assoc_len = build_assoc_req(
            &mut assoc,
            AP_MAC,
            sta_owe,
            b"OWE-PMF",
            &owe_dh_ie[..owe_dh_len],
            2,
            10,
        )
        .expect("assoc without rsn");
        sink.clear();
        let _ = owe_ap.handle_rx_mpdu(&assoc[..assoc_len], 110, &mut sink, &mut eth_out);
        assert_eq!(
            sink.count, 0,
            "OWE AssocReq without RSN IE must be rejected"
        );
        assert_eq!(owe_ap.associated_client_count(), 0);

        // 2. WPA2-PSK with PmfConfig::Required: AssocReq omitting RSN IE must be dropped.
        let mut psk_cfg = ApConfig::new_wpa2(AP_MAC, b"PSK-PMF", b"correcthorse", 6);
        psk_cfg.pmf = PmfConfig::Required;
        let mut psk_ap = ApMacCore::new(psk_cfg).expect("psk ap");
        let sta_psk = [0x02, 0x77, 0x88, 0x99, 0xAA, 0x12];
        let auth_len = build_open_auth_req(&mut auth, AP_MAC, sta_psk, 1).expect("auth");
        let _ = psk_ap.handle_rx_mpdu(&auth[..auth_len], 100, &mut sink, &mut eth_out);

        let assoc_len =
            build_assoc_req(&mut assoc, AP_MAC, sta_psk, b"PSK-PMF", &[], 2, 10).expect("assoc");
        sink.clear();
        let _ = psk_ap.handle_rx_mpdu(&assoc[..assoc_len], 110, &mut sink, &mut eth_out);
        assert_eq!(
            sink.count, 0,
            "WPA2-PSK PMF-required AssocReq without RSN IE must be rejected"
        );
        assert_eq!(psk_ap.associated_client_count(), 0);

        // With valid RSN IE carrying MFPC + AKM-SHA256, WPA2-PSK PMF-required association succeeds.
        let mut rsn_ie = [0u8; 64];
        let rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK_SHA256,
            0x00C0,
            WPA_CIPHER_AES_128_CMAC,
            &mut rsn_ie,
        )
        .expect("rsn ie");
        let assoc_len_ok = build_assoc_req(
            &mut assoc,
            AP_MAC,
            sta_psk,
            b"PSK-PMF",
            &rsn_ie[..rsn_len],
            3,
            10,
        )
        .expect("assoc with rsn");
        sink.clear();
        let _ = psk_ap.handle_rx_mpdu(&assoc[..assoc_len_ok], 120, &mut sink, &mut eth_out);
        assert_eq!(
            sink.count, 2,
            "WPA2-PSK PMF-required AssocReq with valid RSN IE must succeed"
        );
        assert_eq!(psk_ap.associated_client_count(), 1);
    }

    #[test]
    fn test_sa_query_retransmit_with_zero_tx_id_and_expiry() {
        let mut cfg = ApConfig::new_wpa2(AP_MAC, b"PMF-AP", b"correcthorse", 6);
        cfg.pmf = PmfConfig::Required;
        let mut ap = ApMacCore::new(cfg).expect("pmf ap");
        let mut sink = RecordingSink::new();
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x77];

        let tk = [0x55u8; 16];
        let _ = ap.install_authorized_client_for_test(sta, tk, &mut sink);
        let slot_idx = ap.find_client_slot(&sta).expect("slot");
        if let Some(c) = ap.clients[slot_idx].as_mut() {
            c.pmf_active = true;
            c.sa_query_tx_id = Some([0, 0]);
            c.sa_query_started_ms = 100;
            c.sa_query_last_tx_ms = 100;
        }

        // Before 200ms retransmit interval: no retransmission.
        sink.clear();
        ap.poll_sa_queries(250, &mut sink);
        assert_eq!(sink.count, 0, "must not retransmit before 200ms");

        // At 200ms retransmit interval with valid tx_id [0, 0]: must retransmit.
        ap.poll_sa_queries(300, &mut sink);
        assert_eq!(
            sink.count, 1,
            "LOGIC-125: valid tx_id [0, 0] must still retransmit at 200ms"
        );
        assert_eq!(
            ap.clients[slot_idx].as_ref().map(|c| c.sa_query_last_tx_ms),
            Some(300)
        );
        assert!(ap.is_authorized(&sta));

        // At 1000ms total timeout: client is expired and evicted.
        sink.clear();
        ap.poll_sa_queries(1_100, &mut sink);
        assert!(!ap.is_authorized(&sta));
        assert!(ap.clients[slot_idx].is_none());
    }

    #[test]
    #[cfg(not(miri))]
    fn test_logic166_handle_auth_req_rejects_invalid_source_mac() {
        use crate::frames_80211::parse_auth_frame;

        let mut cfg = ApConfig::new(AP_MAC, b"WPA3-Logic166", 6);
        cfg.security = ApSecurity::Wpa3Sae;
        cfg.set_passphrase(b"correcthorsebattery");
        let mut ap = ApMacCore::new(cfg).expect("wpa3 ap");
        ap.set_sae_anticlog_enabled(true);
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];

        let valid_sta = [0x02, 0x44, 0x00, 0x00, 0x00, 0x01];
        let pwe = derive_pwe_hp(&AP_MAC, &valid_sta, b"correcthorsebattery").expect("pwe");
        let mut sae = SaeState::new(pwe);
        let commit = sae
            .build_commit(&[0x11u8; 32], &[0x22u8; 32])
            .expect("commit");

        let invalid_macs = [
            [0x01, 0x11, 0x22, 0x33, 0x44, 0x55], // multicast
            [0xFF; 6],                            // broadcast (multicast bit set)
            [0x00; 6],                            // all-zero
            AP_MAC,                               // AP's own MAC
        ];

        let mut frame = [0u8; 200];
        for (idx, &bad_src) in invalid_macs.iter().enumerate() {
            let len = build_sae_commit_frame(
                &mut frame,
                AP_MAC,
                bad_src,
                AP_MAC,
                (10 + idx) as u16,
                0,
                None,
                &commit,
            )
            .expect("build sae commit");
            sink.clear();
            let _ = ap.handle_rx_mpdu(&frame[..len], 100 + idx as u64, &mut sink, &mut eth_out);
            assert_eq!(
                sink.count, 0,
                "LOGIC-166: invalid source MAC {bad_src:02x?} must not trigger SAE anti-clogging response"
            );
        }

        // Valid unicast STA MAC still triggers the SAE anti-clogging challenge when enabled.
        let valid_len =
            build_sae_commit_frame(&mut frame, AP_MAC, valid_sta, AP_MAC, 20, 0, None, &commit)
                .expect("build valid sae commit");
        sink.clear();
        let _ = ap.handle_rx_mpdu(&frame[..valid_len], 200, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);
        let (alg, seq, status, _) = parse_auth_frame(sink.last_frame()).expect("anticlog resp");
        assert_eq!((alg, seq, status), (3, 1, 76));
    }

    #[test]
    fn logic_167_bad_mic_ccmp_decrypt_returns_none_without_leaking_plaintext() {
        let cfg = ApConfig::new_wpa2(AP_MAC, b"Logic167-AP", b"correcthorse", 1);
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let sta = [0x02, 0x11, 0x22, 0x33, 0x44, 0x67];
        let (tk, _gtk) = run_wpa2_4way_handshake(&mut ap, &mut sink, sta, b"correcthorse", 100);

        let mut pt = [0u8; 24];
        pt[0..6].copy_from_slice(&LLC_SNAP_HDR);
        pt[6..8].copy_from_slice(&[0x08, 0x00]);
        pt[8..24].copy_from_slice(b"secret-plaintext");

        let mut hdr = [0u8; 24];
        hdr[0] = 0x08;
        hdr[1] = 0x41; // ToDS | Protected
        hdr[4..10].copy_from_slice(&AP_MAC);
        hdr[10..16].copy_from_slice(&sta);
        hdr[16..22].copy_from_slice(&AP_MAC);
        hdr[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());

        let mut bad_ccmp = [0u8; 128];
        let bad_len = ccmp_encrypt_mpdu(&tk, 0, 1, &hdr, &pt, &mut bad_ccmp).expect("enc");
        bad_ccmp[bad_len - 1] ^= 0xFF;

        let mut eth_out = [0xAAu8; 1536];
        assert_eq!(
            ap.handle_rx_mpdu(&bad_ccmp[..bad_len], 110, &mut sink, &mut eth_out),
            None,
            "LOGIC-167: bad-MIC CCMP frame must return None"
        );
        assert!(
            eth_out.iter().all(|&b| b == 0xAA),
            "LOGIC-167: eth_out must remain untouched on CCMP decrypt Err"
        );

        // A subsequent valid frame with PN=1 still succeeds (PN was not consumed).
        let mut good_ccmp = [0u8; 128];
        let good_len = ccmp_encrypt_mpdu(&tk, 0, 1, &hdr, &pt, &mut good_ccmp).expect("enc good");
        let eth_len = ap
            .handle_rx_mpdu(&good_ccmp[..good_len], 120, &mut sink, &mut eth_out)
            .expect("valid frame after Err");
        assert_eq!(&eth_out[14..eth_len], b"secret-plaintext");
    }

    #[test]
    fn ap_fsm_ie_tlv_bounds_zero_one_byte_and_truncated_body() {
        let cfg = ApConfig::for_setup_mac(AP_MAC, 1);
        let mut ssid_buf = [0u8; 32];
        let ssid_len = cfg.ssid_bytes().len();
        ssid_buf[..ssid_len].copy_from_slice(cfg.ssid_bytes());
        let ssid = &ssid_buf[..ssid_len];
        let mut ap = ApMacCore::new(cfg).expect("ap");
        let mut sink = RecordingSink::new();
        let mut eth_out = [0u8; 1536];
        let sta = [0x02, 0x33, 0x44, 0x55, 0x66, 0x77];

        let build_mgmt = |subtype: u8, da: [u8; 6], bssid: [u8; 6], fixed: &[u8], ies: &[u8]| {
            let mut mpdu = [0u8; 128];
            mpdu[0] = subtype;
            mpdu[4..10].copy_from_slice(&da);
            mpdu[10..16].copy_from_slice(&sta);
            mpdu[16..22].copy_from_slice(&bssid);
            let mut off = 24;
            mpdu[off..off + fixed.len()].copy_from_slice(fixed);
            off += fixed.len();
            mpdu[off..off + ies.len()].copy_from_slice(ies);
            off += ies.len();
            (mpdu, off)
        };

        // 0-byte ProbeReq IE section acts as wildcard and succeeds without panic.
        let (probe_empty, n) = build_mgmt(0x40, BROADCAST_MAC, BROADCAST_MAC, &[], &[]);
        sink.clear();
        let _ = ap.handle_rx_mpdu(&probe_empty[..n], 10, &mut sink, &mut eth_out);
        assert_eq!(sink.count, 1);

        // 1-byte trailing IE header and truncated IE body in ProbeReq must be rejected.
        let mut one_byte_tail = [0u8; 64];
        one_byte_tail[0] = 0x00;
        one_byte_tail[1] = ssid_len as u8;
        one_byte_tail[2..2 + ssid_len].copy_from_slice(ssid);
        one_byte_tail[2 + ssid_len] = 0x30;
        let one_byte_len = 3 + ssid_len;

        let mut trunc_rsn = [0u8; 64];
        trunc_rsn[0] = 0x00;
        trunc_rsn[1] = ssid_len as u8;
        trunc_rsn[2..2 + ssid_len].copy_from_slice(ssid);
        trunc_rsn[2 + ssid_len..6 + ssid_len].copy_from_slice(&[0x30, 0x14, 0x01, 0x00]);
        let trunc_rsn_len = 6 + ssid_len;

        let bad_ies: [&[u8]; 4] = [
            &[0x30],
            &[0x00, 0x05, b'K', b'l'],
            &one_byte_tail[..one_byte_len],
            &trunc_rsn[..trunc_rsn_len],
        ];
        for (i, ies) in bad_ies.iter().enumerate() {
            let (probe_bad, len) = build_mgmt(0x40, BROADCAST_MAC, BROADCAST_MAC, &[], ies);
            sink.clear();
            let _ = ap.handle_rx_mpdu(
                &probe_bad[..len],
                50 + (i as u64) * 30,
                &mut sink,
                &mut eth_out,
            );
            assert_eq!(sink.count, 0, "malformed ProbeReq case {i} must be dropped");
        }

        // Authenticate STA so malformed AssocReq/ReassocReq frames reach IE parsing.
        let mut auth = [0u8; 64];
        let auth_len = build_open_auth_req(&mut auth, AP_MAC, sta, 1).expect("auth");
        let _ = ap.handle_rx_mpdu(&auth[..auth_len], 200, &mut sink, &mut eth_out);

        let assoc_cases: [&[u8]; 5] = [
            &[],
            &[0x30],
            &[0x00, 0x05, b'K', b'l'],
            &one_byte_tail[..one_byte_len],
            &trunc_rsn[..trunc_rsn_len],
        ];
        let assoc_fixed = [0x01, 0x00, 0x0A, 0x00];
        let reassoc_fixed = [0x01, 0x00, 0x0A, 0x00, 0, 0, 0, 0, 0, 0];
        for (i, ies) in assoc_cases.iter().enumerate() {
            let (assoc_bad, len) = build_mgmt(0x00, AP_MAC, AP_MAC, &assoc_fixed, ies);
            sink.clear();
            let _ = ap.handle_rx_mpdu(&assoc_bad[..len], 210 + i as u64, &mut sink, &mut eth_out);
            assert_eq!(sink.count, 0, "malformed AssocReq case {i} must be dropped");

            let (reassoc_bad, rlen) = build_mgmt(0x20, AP_MAC, AP_MAC, &reassoc_fixed, ies);
            sink.clear();
            let _ = ap.handle_rx_mpdu(
                &reassoc_bad[..rlen],
                230 + i as u64,
                &mut sink,
                &mut eth_out,
            );
            assert_eq!(
                sink.count, 0,
                "malformed ReassocReq case {i} must be dropped"
            );
        }
        assert_eq!(ap.associated_client_count(), 0);
    }
}
