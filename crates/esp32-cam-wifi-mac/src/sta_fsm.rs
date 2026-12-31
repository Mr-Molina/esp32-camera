//! 802.11 Station (STA) MAC Core State Machine.
//!
//! Implements IEEE 802.11 active scanning, open authentication, association,
//! WPA2 4-Way / Group Handshake integration, CCMP encryption/decryption,
//! replay protection, and keepalives in safe, `#![no_std]` Rust.

use crate::ampdu_tx::TxBaSession;
use crate::amsdu_frag::DupCache;
use crate::amsdu_frag::FragReassembler;
use crate::amsdu_frag::WifiProtocolMode;
use crate::ba_reorder::BaInsertResult;
use crate::ba_reorder::CcmpReplayWindow64;
use crate::ba_reorder::RxBaSession;
use crate::ba_reorder::BA_STALL_TIMEOUT_MS;
use crate::frames_80211::build_addba_decline;
use crate::frames_80211::build_addba_req;
use crate::frames_80211::build_addba_resp;
use crate::frames_80211::build_assoc_req_ht;
use crate::frames_80211::build_assoc_req_robust;
use crate::frames_80211::build_deauth;
use crate::frames_80211::build_delba;
use crate::frames_80211::build_null_data_keepalive;
use crate::frames_80211::build_open_auth_req;
use crate::frames_80211::build_probe_req;
use crate::frames_80211::build_ps_poll;
use crate::frames_80211::build_qos_null_data;
use crate::frames_80211::build_sae_commit_frame;
use crate::frames_80211::build_sae_confirm_frame;
use crate::frames_80211::eth_parts_to_80211_data_tid_with_key;
use crate::frames_80211::eth_to_80211_data_hw_ccmp_tid;
use crate::frames_80211::eth_to_80211_data_tid;
use crate::frames_80211::eth_to_80211_data_tid_with_key;
use crate::frames_80211::parse_80211_header;
use crate::frames_80211::parse_assoc_resp_owe_dh;
use crate::frames_80211::parse_assoc_resp_with_ies;
use crate::frames_80211::parse_auth_frame;
use crate::frames_80211::parse_auth_resp;
use crate::frames_80211::parse_bar;
use crate::frames_80211::parse_beacon_or_probe_resp;
use crate::frames_80211::parse_compressed_block_ack;
use crate::frames_80211::parse_deauth_or_disassoc;
use crate::frames_80211::parse_reassoc_resp_with_ies;
use crate::frames_80211::parse_tim_ie;
use crate::frames_80211::parse_wmm_be_edca;
use crate::frames_80211::rx_80211_data_decapsulate_with_keys;
use crate::frames_80211::volatile_zeroize;
use crate::frames_80211::CcmpRxMeta;
use crate::frames_80211::EthTxHeader;
use crate::frames_80211::FrameError;
use crate::frames_80211::FrameType;
use crate::frames_80211::PowerSaveMode;
use crate::frames_80211::RxDataContextWithKeys;
use crate::frames_80211::RxDecapSlice;
use crate::frames_80211::MAX_CCMP_PN;
use crate::frames_80211::{
    build_sa_query_resp, decrypt_protected_mgmt_ccmp, encrypt_protected_mgmt_ccmp,
    parse_addba_req_body, parse_addba_resp_body, parse_delba_body, parse_sa_query,
    ACTION_CAT_SA_QUERY, SA_QUERY_ACTION_REQ,
};
use crate::lmac_mmio::LmacError;
use crate::lmac_mmio::TxCrypto;
use crate::phy_bridge::set_bandwidth;
use crate::phy_bridge::HtSecondaryOffset;
use crate::phy_bridge::PhyBridgeError;
use crate::phy_bridge::WifiBandwidth;
use crate::power_save::ModemSleepScheduler;
use crate::power_save::SleepAction;
use crate::rate_ctrl::classify_eth_wmm_tid;
use crate::rate_ctrl::next_sta_data_fallback_rate_clamped;
use crate::rate_ctrl::RateController;
use crate::regs::WifiPhyRate;
use crate::roam_11kvr::{
    build_btm_resp, build_ft_auth_req, build_ft_reassoc_req, build_neighbor_report_req,
    country_code_from_alpha3, find_csa_ie_in_beacon, parse_btm_req, parse_csa_action,
    parse_ft_auth_resp, parse_neighbor_report_resp, verify_ft_reassoc_resp_ies, CountryPolicy,
    CsaState, NeighborReportEntry, RoamConfig,
};
use core::fmt;
#[cfg(feature = "enterprise-eap")]
use esp32_cam_eap::{EapClient, EapClientConfig};
use esp32_cam_wpa2::crypto::hash::ct_eq;
use esp32_cam_wpa2::ft::FtKeyContext;
use esp32_cam_wpa2::gcmp::{gcmp_decrypt_mpdu, gcmp_encrypt_mpdu, GCMP_HDR_LEN, GCMP_MIC_LEN};
use esp32_cam_wpa2::handshake::HandshakeError;
use esp32_cam_wpa2::handshake::InstalledCipherKey;
use esp32_cam_wpa2::handshake::RxEapolAction;
use esp32_cam_wpa2::handshake::TxDoneAction;
use esp32_cam_wpa2::handshake::WpaStaStateMachine;
use esp32_cam_wpa2::handshake::WIFI_WPA_ALG_CCMP;
use esp32_cam_wpa2::handshake::WIFI_WPA_ALG_GCMP_256;
use esp32_cam_wpa2::ie::build_owe_dh_ie;
use esp32_cam_wpa2::ie::parse_rsn_ie;
use esp32_cam_wpa2::ie::WPA_CIPHER_AES_128_CMAC;
use esp32_cam_wpa2::ie::WPA_CIPHER_AES_GMAC_256;
use esp32_cam_wpa2::ie::WPA_CIPHER_CCMP;
use esp32_cam_wpa2::ie::WPA_CIPHER_GCMP_256;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_FT_PSK;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_FT_SAE;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_IEEE8021X;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_IEEE8021X_SHA256;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_IEEE8021X_SUITE_B_192;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_NONE;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_OWE;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_PSK;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_PSK_SHA256;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_SAE;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_SAE_PK;
use esp32_cam_wpa2::ie::WPA_PROTO_RSN;
use esp32_cam_wpa2::kdf::{pbkdf2_hmac_sha1, WPA2_PBKDF2_ITERS};
use esp32_cam_wpa2::owe::OweState;
use esp32_cam_wpa2::pmf::{BipCipher, IgtkState, PmfConfig};
use esp32_cam_wpa2::sae::derive_pwe_h2e;
use esp32_cam_wpa2::sae::derive_pwe_hp;
use esp32_cam_wpa2::sae::SaeCommit;
use esp32_cam_wpa2::sae::SaeConfirm;
use esp32_cam_wpa2::sae::SaeState;
use esp32_cam_wpa2::sae::SAE_GROUP_P256;
use esp32_cam_wpa2::sae::SAE_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED;
#[cfg(feature = "wapi")]
use esp32_cam_wpa2::wapi::{
    wpi_sms4_decrypt, wpi_sms4_encrypt, WaiAction, WapiKeyPair, WapiStaStateMachine, WAI_ETHERTYPE,
};

#[cfg(feature = "wapi")]
const WPA_KEY_MGMT_WAPI: u32 = 0x8000;
const DEFAULT_BE_EDCA: crate::regs::EdcaParams =
    crate::regs::EdcaParams::for_slot(crate::regs::HwTxSlot::AcBe);
#[cfg(feature = "wps-dpp")]
use esp32_cam_wpa2::wps_dpp::{
    build_dpp_action_frame, build_wps_ie, parse_dpp_action_frame, DppConfigObject, DppEnrollee,
    DppFrameType, WpsCredential, WpsEnrollee, WpsMode, WpsStep,
};

/// STA state machine errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaError {
    /// Configuration parameter was invalid.
    InvalidConfig,
    /// No matching or acceptable AP candidate was found after scanning.
    NoSuitableAp,
    /// 802.11 frame parsing or serialization failure.
    Frame(FrameError),
    /// WPA/WPA2 4-Way or Group key handshake error.
    Handshake(HandshakeError),
    /// CCMP frame replay attack detected.
    ReplayDetected,
    /// Low-level LMAC hardware error.
    Hardware(LmacError),
    /// PHY configuration or RF error.
    Phy(PhyBridgeError),
    /// STA is not connected to an AP.
    NotConnected,
    /// Scratch or output buffer capacity is insufficient.
    BufferTooSmall,
}

impl fmt::Display for StaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "invalid STA configuration"),
            Self::NoSuitableAp => write!(f, "no suitable access point found"),
            Self::Frame(e) => write!(f, "frame error: {e}"),
            Self::Handshake(e) => write!(f, "WPA handshake error: {e:?}"),
            Self::ReplayDetected => write!(f, "CCMP replay attack detected"),
            Self::Hardware(e) => write!(f, "LMAC hardware error: {e}"),
            Self::Phy(e) => write!(f, "PHY error: {e}"),
            Self::NotConnected => write!(f, "STA is not connected"),
            Self::BufferTooSmall => write!(f, "buffer too small for operation"),
        }
    }
}

impl From<FrameError> for StaError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<HandshakeError> for StaError {
    fn from(err: HandshakeError) -> Self {
        Self::Handshake(err)
    }
}

impl From<LmacError> for StaError {
    fn from(err: LmacError) -> Self {
        Self::Hardware(err)
    }
}

impl From<PhyBridgeError> for StaError {
    fn from(err: PhyBridgeError) -> Self {
        Self::Phy(err)
    }
}

/// Operational state of the STA MAC core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaState {
    /// Inactive / unconfigured.
    Idle,
    /// Sweeping channels 1..=13 sending probe requests.
    Scanning,
    /// Awaiting 802.11 Open Authentication response.
    AuthWait,
    /// Awaiting 802.11 WPA3-SAE Commit Authentication response.
    SaeCommitWait,
    /// Awaiting 802.11 WPA3-SAE Confirm Authentication response.
    SaeConfirmWait,
    /// Awaiting 802.11r Fast BSS Transition Authentication response (`alg = 2`).
    FtAuthWait,
    /// Awaiting 802.11 Association response.
    AssocWait,
    /// Awaiting 802.11r Reassociation response.
    ReassocWait,
    /// Performing WPA/WPA2 4-way handshake.
    FourWayWait,
    /// Associated, authenticated, and passing data traffic.
    Connected,
    /// Disconnected, undergoing exponential backoff before scan retry.
    Disconnected,
}

/// Minimum acceptable authentication/encryption threshold for STA association.
///
/// The STA will never silently downgrade to an AP below this threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StaAuthThreshold {
    /// Open (unencrypted) or stronger (OWE, WPA2, WPA3).
    Open,
    /// WEP40/104 or stronger.
    Wep,
    /// WPA1-TKIP or stronger.
    WpaTkip,
    /// WPA2-PSK (CCMP) or stronger (default when passphrase is provided).
    #[default]
    Wpa2Psk,
    /// WPA2/WPA3 transition (PSK or SAE).
    Wpa2Wpa3,
    /// WPA3-SAE only (never downgrades to WPA2-PSK).
    Wpa3Sae,
    /// Opportunistic Wireless Encryption (OWE) only (never downgrades to Open).
    Owe,
    /// WPA2/WPA3-Enterprise (802.1X EAP).
    Enterprise,
}

impl StaAuthThreshold {
    /// Returns `true` if unencrypted Open networks satisfy this threshold.
    #[must_use]
    pub const fn allows_open(self) -> bool {
        matches!(self, Self::Open)
    }

    /// Returns `true` if an AP advertising `akm_mask` and `pairwise_mask`
    /// satisfies this minimum security threshold without downgrading.
    #[must_use]
    pub const fn allows_rsn(self, akm_mask: u32, pairwise_mask: u32) -> bool {
        let has_ccmp = (pairwise_mask & WPA_CIPHER_CCMP) != 0;
        let has_gcmp_256 = (pairwise_mask & WPA_CIPHER_GCMP_256) != 0;
        let has_psk =
            (akm_mask & (WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_PSK_SHA256)) != 0;
        let has_sae = (akm_mask & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE)) != 0;
        let has_owe = (akm_mask & WPA_KEY_MGMT_OWE) != 0;
        let has_suite_b = (akm_mask & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0;
        let has_eap = (akm_mask & (WPA_KEY_MGMT_IEEE8021X | WPA_KEY_MGMT_IEEE8021X_SHA256)) != 0;
        match self {
            Self::Open => has_ccmp && (has_psk || has_sae || has_owe),
            Self::Wep | Self::WpaTkip => has_ccmp && (has_psk || has_sae),
            Self::Wpa2Psk | Self::Wpa2Wpa3 => has_ccmp && (has_psk || has_sae),
            Self::Wpa3Sae => has_ccmp && has_sae,
            Self::Owe => has_ccmp && has_owe,
            Self::Enterprise => (has_ccmp && has_eap) || (has_gcmp_256 && has_suite_b),
        }
    }
}

/// Configuration for connecting to a target Wi-Fi network.
#[derive(Clone, PartialEq, Eq)]
pub struct StaConnectConfig {
    /// Target SSID bytes.
    pub ssid: [u8; 32],
    /// Length of target SSID.
    pub ssid_len: usize,
    /// WPA/WPA2 passphrase or 64-hex-digit PSK.
    pub passphrase: [u8; 64],
    /// Length of passphrase.
    pub passphrase_len: usize,
    /// Optional specific BSSID to lock onto.
    pub target_bssid: Option<[u8; 6]>,
    /// Minimum acceptable RSSI in dBm.
    pub min_rssi: i8,
    /// IEEE 802.11w Protected Management Frames (PMF) policy.
    pub pmf: PmfConfig,
    /// Minimum acceptable authentication threshold (never silently downgraded).
    pub auth_threshold: StaAuthThreshold,
}

impl StaConnectConfig {
    /// Creates an empty, default connection configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ssid: [0u8; 32],
            ssid_len: 0,
            passphrase: [0u8; 64],
            passphrase_len: 0,
            target_bssid: None,
            min_rssi: -128,
            pmf: PmfConfig::Disabled,
            auth_threshold: StaAuthThreshold::Wpa2Psk,
        }
    }

    /// Validates and constructs configuration from byte slices.
    pub fn from_slices(
        ssid: &[u8],
        passphrase: &[u8],
        target_bssid: Option<[u8; 6]>,
        min_rssi: i8,
    ) -> Result<Self, StaError> {
        if ssid.is_empty() || ssid.len() > 32 || passphrase.len() > 64 {
            return Err(StaError::InvalidConfig);
        }
        let mut cfg = Self::new();
        cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        cfg.ssid_len = ssid.len();
        cfg.passphrase[..passphrase.len()].copy_from_slice(passphrase);
        cfg.passphrase_len = passphrase.len();
        cfg.target_bssid = target_bssid;
        cfg.min_rssi = min_rssi;
        cfg.auth_threshold = if passphrase.is_empty() {
            StaAuthThreshold::Open
        } else {
            StaAuthThreshold::Wpa2Psk
        };
        Ok(cfg)
    }

    /// Returns the target SSID slice.
    #[must_use]
    pub fn ssid_bytes(&self) -> &[u8] {
        &self.ssid[..self.ssid_len.min(self.ssid.len())]
    }

    /// Returns the passphrase slice.
    #[must_use]
    pub fn passphrase_bytes(&self) -> &[u8] {
        &self.passphrase[..self.passphrase_len.min(self.passphrase.len())]
    }
}

impl Drop for StaConnectConfig {
    fn drop(&mut self) {
        volatile_zeroize(&mut self.passphrase);
    }
}

impl fmt::Debug for StaConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaConnectConfig")
            .field("ssid", &self.ssid_bytes())
            .field("ssid_len", &self.ssid_len)
            .field("passphrase", &"[REDACTED]")
            .field("passphrase_len", &self.passphrase_len)
            .field("target_bssid", &self.target_bssid)
            .field("min_rssi", &self.min_rssi)
            .field("pmf", &self.pmf)
            .field("auth_threshold", &self.auth_threshold)
            .finish()
    }
}

impl Default for StaConnectConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Regulatory domain for 2.4 GHz channel scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CountryCode {
    /// Worldwide / default (channels 1..=13, all active).
    #[default]
    World,
    /// United States / FCC (channels 1..=13, channels 12..=13 passive).
    Us,
    /// Europe / ETSI (channels 1..=13, all active).
    Eu,
    /// Japan / TELEC (channels 1..=14, all active).
    Jp,
}

impl CountryCode {
    /// Returns the maximum allowed 2.4 GHz channel for this regulatory domain.
    #[must_use]
    pub const fn max_channel(self) -> u8 {
        match self {
            Self::World | Self::Us | Self::Eu => 13,
            Self::Jp => 14,
        }
    }

    /// Returns `true` if `channel` requires passive scanning (no Probe Request).
    #[must_use]
    pub const fn is_passive_channel(self, channel: u8) -> bool {
        matches!(self, Self::Us) && channel >= 12
    }
}

/// Recorded candidate AP discovered during channel scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanCandidate {
    /// BSSID of the candidate AP.
    pub bssid: [u8; 6],
    /// Channel where candidate was observed (1..=14).
    pub channel: u8,
    /// Received Signal Strength Indicator in dBm.
    pub rssi: i8,
    /// Privacy capability flag asserted.
    pub privacy: bool,
    /// CCMP pairwise cipher supported.
    pub has_ccmp: bool,
    /// PSK key management supported.
    pub has_psk: bool,
    /// Group cipher suite selector (from RSN/WPA IE).
    pub group_cipher: u32,
    /// Protocol version (WPA_PROTO_RSN or WPA_PROTO_WPA).
    pub proto: i32,
    /// Raw AP Information Element payload.
    pub ap_ie: [u8; 128],
    /// Valid length of AP IE payload.
    pub ap_ie_len: usize,
    /// Evaluation score for candidate selection ranking.
    pub score: i32,
    /// Bitmask of AP-advertised supported rates (`RATE_LADDER` bits 0..=9).
    pub supported_rates_mask: u16,
    /// Whether the AP advertised 802.11n HT Capabilities.
    pub ht_capable: bool,
    /// AP-advertised 802.11n Rx MCS 0..=7 bitmask.
    pub ht_mcs_mask: u8,
    /// Raw AP HT Capabilities Info field (Tag 45 bytes 0..=1 LE).
    pub ht_cap_info: u16,
    /// Raw AP A-MPDU Parameters byte (Tag 45 byte 2).
    pub ht_ampdu_params: u8,
    /// Whether the AP advertised 20 MHz Short GI.
    pub ht_sgi_20: bool,
    /// Whether the AP advertised 40 MHz (HT40) support.
    pub ht_40mhz: bool,
    /// Whether the AP advertised 40 MHz Short GI.
    pub ht_sgi_40: bool,
    /// Secondary channel offset from HT Operation IE (Tag 61).
    pub ht_sec_offset: HtSecondaryOffset,
    /// Optional 802.11r Mobility Domain Identifier `(mdid, ft_capab)` from MDIE.
    pub mdid: Option<([u8; 2], u8)>,
    /// Whether the AP advertised SAE Hash-to-Element (H2E) support.
    pub has_h2e: bool,
}

const EMPTY_CANDIDATE: ScanCandidate = ScanCandidate {
    bssid: [0u8; 6],
    channel: 0,
    rssi: -128,
    privacy: false,
    has_ccmp: false,
    has_psk: false,
    group_cipher: 0,
    proto: 0,
    ap_ie: [0u8; 128],
    ap_ie_len: 0,
    score: i32::MIN,
    supported_rates_mask: 0,
    ht_capable: false,
    ht_mcs_mask: 0,
    ht_cap_info: 0,
    ht_ampdu_params: 0,
    ht_sgi_20: false,
    ht_40mhz: false,
    ht_sgi_40: false,
    ht_sec_offset: HtSecondaryOffset::None,
    mdid: None,
    has_h2e: false,
};

// DEVIATION R5-1: File-wide assertion ratio in sta_fsm.rs is below 2.0 under S-5, and ensure_sta is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
fn ensure_sta(condition: bool, error: StaError) -> Result<(), StaError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Hardware transmit sink and environment interface.
pub trait StaTxSink {
    /// Transmits an 802.11 MPDU at the given rate.
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        now_ms: u64,
    ) -> Result<(), StaError>;

    /// Transmits an 802.11 MPDU at the given rate with an explicit [`TxCrypto`]
    /// configuration.
    fn send_mpdu_with_crypto(
        &mut self,
        mpdu: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        _tx_crypto: TxCrypto,
        now_ms: u64,
    ) -> Result<(), StaError> {
        self.send_mpdu(mpdu, rate, wait_ack, now_ms)
    }

    /// Switches the active RF channel.
    fn on_channel_switch(&mut self, channel: u8) -> Result<(), StaError>;

    /// Configures RX packet filters for scanning.
    fn on_scan_rx_policy(&mut self) -> Result<(), StaError>;

    /// Notifies hardware layer of associated BSSID for hardware ACK filtering.
    fn on_associated_bssid(&mut self, bssid: [u8; 6]) -> Result<(), StaError>;

    /// Generates a hardware-backed random 32-bit unsigned integer, returning an
    /// error if the hardware RNG is uninitialized or fails health checks (`M-015`).
    fn hw_random_u32(&mut self) -> Result<u32, StaError>;

    /// Installs a hardware CCMP key into the specified key slot (`0..=3` GTK,
    /// `4` PTK).
    fn on_install_ccmp_key(
        &mut self,
        _slot: u8,
        _key_idx: u8,
        _bssid: [u8; 6],
        _key: &[u8; 16],
    ) -> Result<(), StaError> {
        Ok(())
    }

    /// Clears all STA hardware CCMP keys and restores software-crypto passthrough.
    fn on_clear_crypto_keys(&mut self) -> Result<(), StaError> {
        Ok(())
    }

    /// Programs a hardware RX BlockAck scoreboard slot (`0..8`) for unicast `(ta, tid)`.
    // DEVIATION R5-1: File-wide assertion ratio in sta_fsm.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public trait method visibility comes from pub trait StaTxSink in crate public API. Approved by Jose Molina on 2026-12-14.
    fn on_enable_rx_ba(
        &mut self,
        slot: u8,
        ta: [u8; 6],
        tid: u8,
        ssn: u16,
        win_size: u8,
    ) -> Result<(), StaError> {
        ensure_sta(
            slot < crate::regs::MAC_RX_BA_MAX_SLOTS && tid < 16,
            StaError::Hardware(LmacError::InvalidParam),
        )?;
        ensure_sta(
            ssn < 4096 && (1..=64).contains(&win_size) && ta != [0u8; 6] && (ta[0] & 1) == 0,
            StaError::Hardware(LmacError::InvalidParam),
        )?;
        Ok(())
    }

    /// Tears down a hardware RX BlockAck scoreboard slot (`0..8`).
    // DEVIATION R5-1: File-wide assertion ratio in sta_fsm.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public trait method visibility comes from pub trait StaTxSink in crate public API. Approved by Jose Molina on 2026-12-14.
    fn on_disable_rx_ba(&mut self, slot: u8) -> Result<(), StaError> {
        ensure_sta(
            slot < crate::regs::MAC_RX_BA_MAX_SLOTS,
            StaError::Hardware(LmacError::InvalidParam),
        )?;
        Ok(())
    }

    /// Enables or disables baseband PHY RX (`phy_enable_rx` / `phy_disable_rx`).
    fn on_phy_rx_enable(&mut self, _enabled: bool) {}

    /// Reads the current hardware TSF timestamp in microseconds.
    fn read_tsf_us(&self) -> u64 {
        0
    }

    /// Returns `true` when the owning driver manages TX BlockAck retries
    /// asynchronously (for example, via `DriverTxState::poll_ampdu_in_flight`
    /// and `drain_wmm_tx_queue`), so RX Compressed BlockAck handling must only
    /// retire acknowledged slots and skip synchronous retransmission.
    fn defers_ba_retry(&self) -> bool {
        false
    }

    /// Arms the hardware TBTT wakeup timer for `target_tsf_us`.
    fn arm_tbtt_timer_us(&mut self, _target_tsf_us: u64) {}

    /// Returns `true` if the armed TBTT wakeup timer has expired.
    fn is_tbtt_due(&self) -> bool {
        false
    }
}

#[cfg(feature = "compact")]
const MAX_SCAN_CANDIDATES: usize = 4;
#[cfg(not(feature = "compact"))]
const MAX_SCAN_CANDIDATES: usize = 8;
#[cfg(feature = "compact")]
pub(crate) const STA_BA_WIN: usize = 2;
#[cfg(not(feature = "compact"))]
pub(crate) const STA_BA_WIN: usize = 8;
#[cfg(feature = "compact")]
const STA_FRAG_SLOTS: usize = 1;
#[cfg(not(feature = "compact"))]
const STA_FRAG_SLOTS: usize = 4;
const MAX_FAILED_BSSIDS: usize = 8;
const FAILED_BSSID_PENALTY: i32 = 200;
const SCAN_CHANNEL_DWELL_MS: u64 = 110;
const SCAN_SECOND_PROBE_MS: u64 = 25;
/// More visits of each close candidate's channel after the first sweep.
///
/// One RSSI sample moves by about +-6 dB on silicon, so a single sweep picks
/// almost at random between APs of similar strength.
const SCAN_REFINE_PASSES: usize = 2;
/// Score distance to the best candidate within which a candidate is "close".
const SCAN_REFINE_MARGIN_DB: i32 = 10;
/// Most channels that the repeat visits cover.
const SCAN_REFINE_MAX_CHANNELS: usize = 4;
const MGMT_RETRY_INTERVAL_MS: u64 = 80;
const AUTH_TIMEOUT_MS: u64 = 2000;
const ASSOC_TIMEOUT_MS: u64 = 2000;

/// Listen interval announced in Association Requests, in beacon intervals.
const ASSOC_LISTEN_INTERVAL: u16 = 10;

/// `supported_rates_mask` bits of all rates up to 24 Mbps: 1, 2, 5.5, 11, 6,
/// 12 and 24 Mbps (bits 0..=6), 9 and 18 Mbps (bits 10 and 11).
const ROBUST_RATES_MASK: u16 = 0x0C7F;

/// The part of [`ROBUST_RATES_MASK`] that the rate controller can use. Its
/// ladder has no 9 and 18 Mbps.
const ROBUST_LADDER_MASK: u16 = 0x007F;

/// Association Response status codes that refuse the announced capabilities:
/// 10 (capabilities), 18 (basic rates) and 27 (HT required).
const ASSOC_STATUS_RATES_REFUSED: [u16; 3] = [10, 18, 27];

const MGMT_HANDSHAKE_TIMEOUT_MS: u64 = 2000;
const FOUR_WAY_TIMEOUT_MS: u64 = 5000;
const KEEPALIVE_INTERVAL_MS: u64 = 30000;
const DEFAULT_BEACON_MISS_TIMEOUT_MS: u64 = 3000;
const MAX_KEEPALIVE_FAILURES: u8 = 3;
/// Interval between Null Data probes to an AP whose beacons do not arrive.
const BEACON_LOSS_PROBE_INTERVAL_MS: u64 = 250;
/// Beacon-miss timeouts after which ACKs alone no longer hold the association.
const MAX_BEACONLESS_TIMEOUTS: u64 = 10;
const INITIAL_BACKOFF_MS: u64 = 0;
const RECONNECT_BACKOFF_STEP_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 4000;

/// Converts a 6-byte little-endian IEEE 802.11 Key RSC to a 48-bit CCMP PN.
const fn rsc_to_pn(rsc: [u8; 6]) -> u64 {
    (rsc[0] as u64)
        | ((rsc[1] as u64) << 8)
        | ((rsc[2] as u64) << 16)
        | ((rsc[3] as u64) << 24)
        | ((rsc[4] as u64) << 32)
        | ((rsc[5] as u64) << 40)
}

struct EapolRxRef<'a> {
    bssid: [u8; 6],
    parsed: &'a crate::frames_80211::ParsedFrame<'a>,
    raw_mpdu: &'a [u8],
    from_scratch: bool,
    start: usize,
    len: usize,
    ccmp: Option<CcmpRxMeta>,
}

/// Hardware MAC key table slot used for STA Pairwise Transient Key (PTK).
pub(crate) const STA_PTK_KEY_SLOT: u8 = 4;

/// Pure-Rust IEEE 802.11 STA MAC Core.
pub struct StaMacCore {
    sta_mac: [u8; 6],
    state: StaState,
    config: StaConnectConfig,
    rate_ctrl: RateController,
    wpa: WpaStaStateMachine,
    current_channel: u8,
    seq_num: u16,
    tid_seq_num: [u16; 8],
    candidates: [ScanCandidate; MAX_SCAN_CANDIDATES],
    candidate_count: usize,
    /// Sum of all RSSI samples of `candidates[i]` in this scan, in dBm.
    candidate_rssi_sum: [i32; MAX_SCAN_CANDIDATES],
    /// Number of RSSI samples of `candidates[i]` in this scan.
    candidate_samples: [u8; MAX_SCAN_CANDIDATES],
    failed_bssids: [[u8; 6]; MAX_FAILED_BSSIDS],
    failed_bssid_counts: [u8; MAX_FAILED_BSSIDS],
    failed_bssid_len: usize,
    current_scan_channel: u8,
    channel_dwell_start_ms: u64,
    state_entered_ms: u64,
    last_tx_or_rx_ms: u64,
    backoff_ms: u64,
    reconnect_due_ms: u64,
    selected_candidate: Option<ScanCandidate>,
    aid: u16,
    last_rssi: i8,
    cached_pmk: [u8; 32],
    cached_pmk_hex: [u8; 64],
    pmk_cached: bool,
    pmk_cache_ssid: [u8; 32],
    pmk_cache_ssid_len: usize,
    pmk_cache_passphrase: [u8; 64],
    pmk_cache_passphrase_len: usize,
    assoc_ie: [u8; 128],
    assoc_ie_len: usize,
    ptk: Option<InstalledCipherKey>,
    ptk_gcmp256: Option<[u8; 32]>,
    ptk_tx_pn: u64,
    unicast_rx_pn_qos: [u64; 16],
    unicast_rx_replay_qos: [CcmpReplayWindow64; 16],
    unicast_rx_pn_non_qos: u64,
    rx_ba: RxBaSession<STA_BA_WIN>,
    tx_ba: TxBaSession<STA_BA_WIN>,
    gtk: [Option<InstalledCipherKey>; 4],
    gtk_gcmp256: [Option<[u8; 32]>; 4],
    gtk_rx_pn: [u64; 4],
    active_gtk_id: Option<u8>,
    tx_buf: [u8; 1600],
    data_tx_primary_ok: u32,
    data_tx_fallback_ok: u32,
    use_hw_ccmp_tx: bool,
    ampdu_tx_enabled: bool,
    last_addba_resp_status: Option<u16>,
    addba_backoff_until_ms: u64,
    addba_backoff_ms: u64,
    ba_acks_rx: u32,
    ba_subframes_acked: u32,
    last_beacon_ms: u64,
    /// Time of the newest ACK or BlockAck from the AP.
    last_ack_ms: u64,
    last_beacon_probe_ms: u64,
    beacon_miss_timeout_ms: u64,
    consecutive_keepalive_failures: u8,
    country: CountryCode,
    country_policy: CountryPolicy,
    csa_state: CsaState,
    roam_config: RoamConfig,
    pending_ap_csa: Option<(u8, u8)>,
    ft_ctx: FtKeyContext,
    ft_snonce: [u8; 32],
    ft_anonce: [u8; 32],
    ft_pending_ptk: Option<esp32_cam_wpa2::kdf::Ptk>,
    ft_target_bssid: Option<[u8; 6]>,
    ft_target_channel: u8,
    ft_mdid: Option<([u8; 2], u8)>,
    neighbors: [NeighborReportEntry; 8],
    neighbor_count: usize,
    scan_order: [u8; 14],
    scan_order_len: usize,
    scan_order_idx: usize,
    last_connected_channel: Option<u8>,
    /// Best Effort EDCA parameters of the associated AP.
    be_edca: crate::regs::EdcaParams,
    scan_second_probe_sent: bool,
    /// The scan revisits the close candidates after the first sweep.
    scan_refining: bool,
    early_scan_exit: bool,
    last_mgmt_tx_ms: u64,
    ps: ModemSleepScheduler,
    dup_cache: DupCache<32>,
    frag_reasm: FragReassembler<STA_FRAG_SLOTS>,
    protocol_mode: WifiProtocolMode,
    robust_rates: bool,
    /// The current association announced only robust rates.
    robust_rates_active: bool,
    /// An AP refused the robust rates, so later associations use all rates.
    robust_rates_refused: bool,
    sae: Option<SaeState>,
    owe: Option<OweState>,
    sae_commit_cached: Option<SaeCommit>,
    active_key_mgmt: u32,
    igtk: Option<IgtkState>,
    mgmt_rx_pn: u64,
    #[cfg(feature = "enterprise-eap")]
    eap_client: Option<EapClient>,
    #[cfg(feature = "enterprise-eap")]
    eap_authenticated: bool,
    #[cfg(feature = "wps-dpp")]
    wps_enrollee: Option<WpsEnrollee>,
    #[cfg(feature = "wps-dpp")]
    wps_credential: Option<WpsCredential>,
    #[cfg(feature = "wps-dpp")]
    dpp_enrollee: Option<DppEnrollee>,
    #[cfg(feature = "wps-dpp")]
    dpp_config: Option<DppConfigObject>,
    #[cfg(feature = "wapi")]
    wapi_sm: Option<WapiStaStateMachine>,
    #[cfg(feature = "wapi")]
    wapi_usk: Option<WapiKeyPair>,
    #[cfg(feature = "wapi")]
    wapi_msk: Option<WapiKeyPair>,
    #[cfg(feature = "wapi")]
    wapi_usk_rx_pn: u128,
    #[cfg(feature = "wapi")]
    wapi_msk_rx_pn: u128,
}

impl Drop for StaMacCore {
    fn drop(&mut self) {
        self.zeroize_all_secrets();
    }
}

impl StaMacCore {
    /// Initializes a `StaMacCore` directly inside `slot`, avoiding a large
    /// stack allocation when instantiating inside static or heap storage.
    pub fn init_in_place(slot: &mut core::mem::MaybeUninit<Self>, sta_mac: [u8; 6]) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        // Compile-time guard: fails to compile if any field is added to `Self`
        // without updating `init_in_place`.
        let _ = |s: &Self| {
            let Self {
                sta_mac: _,
                state: _,
                config: _,
                rate_ctrl: _,
                wpa: _,
                current_channel: _,
                seq_num: _,
                tid_seq_num: _,
                candidates: _,
                candidate_count: _,
                candidate_rssi_sum: _,
                candidate_samples: _,
                failed_bssids: _,
                failed_bssid_counts: _,
                failed_bssid_len: _,
                current_scan_channel: _,
                channel_dwell_start_ms: _,
                state_entered_ms: _,
                last_tx_or_rx_ms: _,
                backoff_ms: _,
                reconnect_due_ms: _,
                selected_candidate: _,
                aid: _,
                last_rssi: _,
                cached_pmk: _,
                cached_pmk_hex: _,
                pmk_cached: _,
                pmk_cache_ssid: _,
                pmk_cache_ssid_len: _,
                pmk_cache_passphrase: _,
                pmk_cache_passphrase_len: _,
                assoc_ie: _,
                assoc_ie_len: _,
                ptk: _,
                ptk_gcmp256: _,
                ptk_tx_pn: _,
                unicast_rx_pn_qos: _,
                unicast_rx_replay_qos: _,
                unicast_rx_pn_non_qos: _,
                rx_ba: _,
                tx_ba: _,
                gtk: _,
                gtk_gcmp256: _,
                gtk_rx_pn: _,
                active_gtk_id: _,
                tx_buf: _,
                data_tx_primary_ok: _,
                data_tx_fallback_ok: _,
                use_hw_ccmp_tx: _,
                ampdu_tx_enabled: _,
                last_addba_resp_status: _,
                addba_backoff_until_ms: _,
                addba_backoff_ms: _,
                ba_acks_rx: _,
                ba_subframes_acked: _,
                last_beacon_ms: _,
                last_ack_ms: _,
                last_beacon_probe_ms: _,
                beacon_miss_timeout_ms: _,
                consecutive_keepalive_failures: _,
                country: _,
                country_policy: _,
                csa_state: _,
                roam_config: _,
                pending_ap_csa: _,
                ft_ctx: _,
                ft_snonce: _,
                ft_anonce: _,
                ft_pending_ptk: _,
                ft_target_bssid: _,
                ft_target_channel: _,
                ft_mdid: _,
                neighbors: _,
                neighbor_count: _,
                scan_order: _,
                scan_order_len: _,
                scan_order_idx: _,
                last_connected_channel: _,
                be_edca: _,
                scan_second_probe_sent: _,
                scan_refining: _,
                early_scan_exit: _,
                last_mgmt_tx_ms: _,
                ps: _,
                dup_cache: _,
                frag_reasm: _,
                protocol_mode: _,
                robust_rates: _,
                robust_rates_active: _,
                robust_rates_refused: _,
                sae: _,
                owe: _,
                sae_commit_cached: _,
                active_key_mgmt: _,
                igtk: _,
                mgmt_rx_pn: _,
                #[cfg(feature = "enterprise-eap")]
                    eap_client: _,
                #[cfg(feature = "enterprise-eap")]
                    eap_authenticated: _,
                #[cfg(feature = "wps-dpp")]
                    wps_enrollee: _,
                #[cfg(feature = "wps-dpp")]
                    wps_credential: _,
                #[cfg(feature = "wps-dpp")]
                    dpp_enrollee: _,
                #[cfg(feature = "wps-dpp")]
                    dpp_config: _,
                #[cfg(feature = "wapi")]
                    wapi_sm: _,
                #[cfg(feature = "wapi")]
                    wapi_usk: _,
                #[cfg(feature = "wapi")]
                    wapi_msk: _,
                #[cfg(feature = "wapi")]
                    wapi_usk_rx_pn: _,
                #[cfg(feature = "wapi")]
                    wapi_msk_rx_pn: _,
            } = s;
        };

        // JUSTIFICATION: Initializing `StaMacCore` (~7 KiB) directly inside a
        // caller-provided `MaybeUninit` slot avoids allocating an ~7 KiB
        // struct temporary on the 8 KiB Xtensa task stack.
        // SAFETY: `ptr` comes from `&mut MaybeUninit<Self>`, so it is non-null,
        // properly aligned, and uniquely borrowed for `Self`. Every field of
        // `Self` is explicitly initialized via `addr_of_mut!` + `.write(...)`
        // or `write_bytes` without forming intermediate references to
        // uninitialized memory before `slot.assume_init_mut()`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).sta_mac).write(sta_mac);
            core::ptr::addr_of_mut!((*ptr).state).write(StaState::Idle);
            core::ptr::addr_of_mut!((*ptr).config).write(StaConnectConfig::new());
            core::ptr::addr_of_mut!((*ptr).rate_ctrl).write(RateController::new());
            core::ptr::addr_of_mut!((*ptr).wpa).write(WpaStaStateMachine::new());
            core::ptr::addr_of_mut!((*ptr).current_channel).write(1);
            core::ptr::addr_of_mut!((*ptr).seq_num).write(0);
            core::ptr::addr_of_mut!((*ptr).tid_seq_num).write([0u16; 8]);
            let cands_ptr = core::ptr::addr_of_mut!((*ptr).candidates).cast::<ScanCandidate>();
            let mut i = 0;
            while i < MAX_SCAN_CANDIDATES {
                cands_ptr.add(i).write(EMPTY_CANDIDATE);
                i += 1;
            }
            core::ptr::addr_of_mut!((*ptr).candidate_count).write(0);
            core::ptr::addr_of_mut!((*ptr).candidate_rssi_sum).write([0; MAX_SCAN_CANDIDATES]);
            core::ptr::addr_of_mut!((*ptr).candidate_samples).write([0; MAX_SCAN_CANDIDATES]);
            core::ptr::addr_of_mut!((*ptr).failed_bssids).write([[0u8; 6]; MAX_FAILED_BSSIDS]);
            core::ptr::addr_of_mut!((*ptr).failed_bssid_counts).write([0u8; MAX_FAILED_BSSIDS]);
            core::ptr::addr_of_mut!((*ptr).failed_bssid_len).write(0);
            core::ptr::addr_of_mut!((*ptr).current_scan_channel).write(1);
            core::ptr::addr_of_mut!((*ptr).channel_dwell_start_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).state_entered_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).last_tx_or_rx_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).backoff_ms).write(INITIAL_BACKOFF_MS);
            core::ptr::addr_of_mut!((*ptr).reconnect_due_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).selected_candidate).write(None);
            core::ptr::addr_of_mut!((*ptr).aid).write(0);
            core::ptr::addr_of_mut!((*ptr).last_rssi).write(-127);
            core::ptr::addr_of_mut!((*ptr).cached_pmk).write([0u8; 32]);
            core::ptr::addr_of_mut!((*ptr).cached_pmk_hex).write([0u8; 64]);
            core::ptr::addr_of_mut!((*ptr).pmk_cached).write(false);
            core::ptr::addr_of_mut!((*ptr).pmk_cache_ssid).write([0u8; 32]);
            core::ptr::addr_of_mut!((*ptr).pmk_cache_ssid_len).write(0);
            core::ptr::addr_of_mut!((*ptr).pmk_cache_passphrase).write([0u8; 64]);
            core::ptr::addr_of_mut!((*ptr).pmk_cache_passphrase_len).write(0);
            core::ptr::addr_of_mut!((*ptr).assoc_ie).write([0u8; 128]);
            core::ptr::addr_of_mut!((*ptr).assoc_ie_len).write(0);
            core::ptr::addr_of_mut!((*ptr).ptk).write(None);
            core::ptr::addr_of_mut!((*ptr).ptk_gcmp256).write(None);
            core::ptr::addr_of_mut!((*ptr).ptk_tx_pn).write(0);
            core::ptr::addr_of_mut!((*ptr).unicast_rx_pn_qos).write([0u64; 16]);
            core::ptr::addr_of_mut!((*ptr).unicast_rx_replay_qos)
                .write([CcmpReplayWindow64::new(); 16]);
            core::ptr::addr_of_mut!((*ptr).unicast_rx_pn_non_qos).write(0);
            core::ptr::addr_of_mut!((*ptr).rx_ba).write(RxBaSession::new());
            TxBaSession::init_in_place(core::ptr::addr_of_mut!((*ptr).tx_ba));
            core::ptr::addr_of_mut!((*ptr).gtk).write([const { None }; 4]);
            core::ptr::addr_of_mut!((*ptr).gtk_gcmp256).write([const { None }; 4]);
            core::ptr::addr_of_mut!((*ptr).gtk_rx_pn).write([0u64; 4]);
            core::ptr::addr_of_mut!((*ptr).active_gtk_id).write(None);
            core::ptr::addr_of_mut!((*ptr).tx_buf)
                .cast::<u8>()
                .write_bytes(0, 1600);
            core::ptr::addr_of_mut!((*ptr).data_tx_primary_ok).write(0);
            core::ptr::addr_of_mut!((*ptr).data_tx_fallback_ok).write(0);
            core::ptr::addr_of_mut!((*ptr).use_hw_ccmp_tx).write(true);
            core::ptr::addr_of_mut!((*ptr).ampdu_tx_enabled).write(false);
            core::ptr::addr_of_mut!((*ptr).last_addba_resp_status).write(None);
            core::ptr::addr_of_mut!((*ptr).addba_backoff_until_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).addba_backoff_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).ba_acks_rx).write(0);
            core::ptr::addr_of_mut!((*ptr).ba_subframes_acked).write(0);
            core::ptr::addr_of_mut!((*ptr).last_beacon_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).last_ack_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).last_beacon_probe_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).beacon_miss_timeout_ms)
                .write(DEFAULT_BEACON_MISS_TIMEOUT_MS);
            core::ptr::addr_of_mut!((*ptr).consecutive_keepalive_failures).write(0);
            core::ptr::addr_of_mut!((*ptr).country).write(CountryCode::World);
            core::ptr::addr_of_mut!((*ptr).country_policy).write(CountryPolicy::default());
            core::ptr::addr_of_mut!((*ptr).csa_state).write(CsaState::default());
            core::ptr::addr_of_mut!((*ptr).roam_config).write(RoamConfig::default());
            core::ptr::addr_of_mut!((*ptr).pending_ap_csa).write(None);
            core::ptr::addr_of_mut!((*ptr).ft_ctx).write(FtKeyContext::empty());
            core::ptr::addr_of_mut!((*ptr).ft_snonce).write([0u8; 32]);
            core::ptr::addr_of_mut!((*ptr).ft_anonce).write([0u8; 32]);
            core::ptr::addr_of_mut!((*ptr).ft_pending_ptk).write(None);
            core::ptr::addr_of_mut!((*ptr).ft_target_bssid).write(None);
            core::ptr::addr_of_mut!((*ptr).ft_target_channel).write(0);
            core::ptr::addr_of_mut!((*ptr).ft_mdid).write(None);
            core::ptr::addr_of_mut!((*ptr).neighbors).write([NeighborReportEntry::default(); 8]);
            core::ptr::addr_of_mut!((*ptr).neighbor_count).write(0);
            core::ptr::addr_of_mut!((*ptr).scan_order).write([0u8; 14]);
            core::ptr::addr_of_mut!((*ptr).scan_order_len).write(0);
            core::ptr::addr_of_mut!((*ptr).scan_order_idx).write(0);
            core::ptr::addr_of_mut!((*ptr).last_connected_channel).write(None);
            core::ptr::addr_of_mut!((*ptr).be_edca).write(DEFAULT_BE_EDCA);
            core::ptr::addr_of_mut!((*ptr).scan_second_probe_sent).write(false);
            core::ptr::addr_of_mut!((*ptr).scan_refining).write(false);
            core::ptr::addr_of_mut!((*ptr).early_scan_exit).write(false);
            core::ptr::addr_of_mut!((*ptr).last_mgmt_tx_ms).write(0);
            core::ptr::addr_of_mut!((*ptr).ps).write(ModemSleepScheduler::new());
            core::ptr::addr_of_mut!((*ptr).dup_cache).write(DupCache::new());
            FragReassembler::init_in_place(core::ptr::addr_of_mut!((*ptr).frag_reasm));
            core::ptr::addr_of_mut!((*ptr).protocol_mode).write(WifiProtocolMode::BGN);
            core::ptr::addr_of_mut!((*ptr).robust_rates).write(false);
            core::ptr::addr_of_mut!((*ptr).robust_rates_active).write(false);
            core::ptr::addr_of_mut!((*ptr).robust_rates_refused).write(false);
            core::ptr::addr_of_mut!((*ptr).sae).write(None);
            core::ptr::addr_of_mut!((*ptr).owe).write(None);
            core::ptr::addr_of_mut!((*ptr).sae_commit_cached).write(None);
            core::ptr::addr_of_mut!((*ptr).active_key_mgmt).write(WPA_KEY_MGMT_PSK);
            core::ptr::addr_of_mut!((*ptr).igtk).write(None);
            core::ptr::addr_of_mut!((*ptr).mgmt_rx_pn).write(0);
            #[cfg(feature = "enterprise-eap")]
            {
                core::ptr::addr_of_mut!((*ptr).eap_client).write(None);
                core::ptr::addr_of_mut!((*ptr).eap_authenticated).write(false);
            }
            #[cfg(feature = "wps-dpp")]
            {
                core::ptr::addr_of_mut!((*ptr).wps_enrollee).write(None);
                core::ptr::addr_of_mut!((*ptr).wps_credential).write(None);
                core::ptr::addr_of_mut!((*ptr).dpp_enrollee).write(None);
                core::ptr::addr_of_mut!((*ptr).dpp_config).write(None);
            }
            #[cfg(feature = "wapi")]
            {
                core::ptr::addr_of_mut!((*ptr).wapi_sm).write(None);
                core::ptr::addr_of_mut!((*ptr).wapi_usk).write(None);
                core::ptr::addr_of_mut!((*ptr).wapi_msk).write(None);
                core::ptr::addr_of_mut!((*ptr).wapi_usk_rx_pn).write(0);
                core::ptr::addr_of_mut!((*ptr).wapi_msk_rx_pn).write(0);
            }
            slot.assume_init_mut()
        }
    }

    /// Creates a new STA MAC core with the specified hardware MAC address.
    #[must_use]
    pub const fn new(sta_mac: [u8; 6]) -> Self {
        Self {
            sta_mac,
            state: StaState::Idle,
            config: StaConnectConfig::new(),
            rate_ctrl: RateController::new(),
            wpa: WpaStaStateMachine::new(),
            current_channel: 1,
            seq_num: 0,
            tid_seq_num: [0u16; 8],
            candidates: [EMPTY_CANDIDATE; MAX_SCAN_CANDIDATES],
            candidate_count: 0,
            candidate_rssi_sum: [0; MAX_SCAN_CANDIDATES],
            candidate_samples: [0; MAX_SCAN_CANDIDATES],
            failed_bssids: [[0u8; 6]; MAX_FAILED_BSSIDS],
            failed_bssid_counts: [0u8; MAX_FAILED_BSSIDS],
            failed_bssid_len: 0,
            current_scan_channel: 1,
            channel_dwell_start_ms: 0,
            state_entered_ms: 0,
            last_tx_or_rx_ms: 0,
            backoff_ms: INITIAL_BACKOFF_MS,
            reconnect_due_ms: 0,
            selected_candidate: None,
            aid: 0,
            last_rssi: -127,
            cached_pmk: [0u8; 32],
            cached_pmk_hex: [0u8; 64],
            pmk_cached: false,
            pmk_cache_ssid: [0u8; 32],
            pmk_cache_ssid_len: 0,
            pmk_cache_passphrase: [0u8; 64],
            pmk_cache_passphrase_len: 0,
            assoc_ie: [0u8; 128],
            assoc_ie_len: 0,
            ptk: None,
            ptk_gcmp256: None,
            ptk_tx_pn: 0,
            unicast_rx_pn_qos: [0u64; 16],
            unicast_rx_replay_qos: [CcmpReplayWindow64::new(); 16],
            unicast_rx_pn_non_qos: 0,
            rx_ba: RxBaSession::new(),
            tx_ba: TxBaSession::new(),
            gtk: [const { None }; 4],
            gtk_gcmp256: [const { None }; 4],
            gtk_rx_pn: [0u64; 4],
            active_gtk_id: None,
            tx_buf: [0u8; 1600],
            data_tx_primary_ok: 0,
            data_tx_fallback_ok: 0,
            use_hw_ccmp_tx: true,
            ampdu_tx_enabled: false,
            last_addba_resp_status: None,
            addba_backoff_until_ms: 0,
            addba_backoff_ms: 0,
            ba_acks_rx: 0,
            ba_subframes_acked: 0,
            last_beacon_ms: 0,
            last_ack_ms: 0,
            last_beacon_probe_ms: 0,
            beacon_miss_timeout_ms: DEFAULT_BEACON_MISS_TIMEOUT_MS,
            consecutive_keepalive_failures: 0,
            country: CountryCode::World,
            country_policy: CountryPolicy::Manual(CountryCode::World),
            csa_state: CsaState::empty(),
            roam_config: RoamConfig::empty(),
            pending_ap_csa: None,
            ft_ctx: FtKeyContext::empty(),
            ft_snonce: [0u8; 32],
            ft_anonce: [0u8; 32],
            ft_pending_ptk: None,
            ft_target_bssid: None,
            ft_target_channel: 0,
            ft_mdid: None,
            neighbors: [NeighborReportEntry::empty(); 8],
            neighbor_count: 0,
            scan_order: [0u8; 14],
            scan_order_len: 0,
            scan_order_idx: 0,
            last_connected_channel: None,
            be_edca: DEFAULT_BE_EDCA,
            scan_second_probe_sent: false,
            scan_refining: false,
            early_scan_exit: false,
            last_mgmt_tx_ms: 0,
            ps: ModemSleepScheduler::new(),
            dup_cache: DupCache::new(),
            frag_reasm: FragReassembler::new(),
            protocol_mode: WifiProtocolMode::BGN,
            robust_rates: false,
            robust_rates_active: false,
            robust_rates_refused: false,
            sae: None,
            owe: None,
            sae_commit_cached: None,
            active_key_mgmt: WPA_KEY_MGMT_PSK,
            igtk: None,
            mgmt_rx_pn: 0,
            #[cfg(feature = "enterprise-eap")]
            eap_client: None,
            #[cfg(feature = "enterprise-eap")]
            eap_authenticated: false,
            #[cfg(feature = "wps-dpp")]
            wps_enrollee: None,
            #[cfg(feature = "wps-dpp")]
            wps_credential: None,
            #[cfg(feature = "wps-dpp")]
            dpp_enrollee: None,
            #[cfg(feature = "wps-dpp")]
            dpp_config: None,
            #[cfg(feature = "wapi")]
            wapi_sm: None,
            #[cfg(feature = "wapi")]
            wapi_usk: None,
            #[cfg(feature = "wapi")]
            wapi_msk: None,
            #[cfg(feature = "wapi")]
            wapi_usk_rx_pn: 0,
            #[cfg(feature = "wapi")]
            wapi_msk_rx_pn: 0,
        }
    }

    /// Returns `true` when 802.11w PMF is active for the current association.
    #[must_use]
    pub fn pmf_active(&self) -> bool {
        self.wpa.pmf_active()
    }

    /// Returns `true` when SHA-256 KDF is used for PTK derivation.
    #[must_use]
    pub fn uses_sha256_kdf(&self) -> bool {
        self.wpa.uses_sha256_kdf()
    }

    fn zeroize_all_secrets(&mut self) {
        self.reset_crypto_and_keys();
        volatile_zeroize(&mut self.cached_pmk);
        volatile_zeroize(&mut self.cached_pmk_hex);
        volatile_zeroize(&mut self.pmk_cache_passphrase);
        volatile_zeroize(&mut self.config.passphrase);
        volatile_zeroize(&mut self.tx_buf);
    }

    /// Resets all internal state, buffers, and cryptographic contexts in place
    /// with the specified MAC address, avoiding large stack allocations.
    pub fn reset_with_mac(&mut self, sta_mac: [u8; 6]) {
        self.zeroize_all_secrets();
        self.sta_mac = sta_mac;
        self.state = StaState::Idle;
        self.config = StaConnectConfig::new();
        self.rate_ctrl = RateController::new();
        self.wpa.reset();
        self.active_key_mgmt = WPA_KEY_MGMT_PSK;
        self.current_channel = 1;
        self.seq_num = 0;
        self.tid_seq_num = [0u16; 8];
        self.candidates.fill(EMPTY_CANDIDATE);
        self.candidate_count = 0;
        self.failed_bssids.fill([0u8; 6]);
        self.failed_bssid_counts.fill(0);
        self.failed_bssid_len = 0;
        self.current_scan_channel = 1;
        self.channel_dwell_start_ms = 0;
        self.state_entered_ms = 0;
        self.last_tx_or_rx_ms = 0;
        self.backoff_ms = INITIAL_BACKOFF_MS;
        self.reconnect_due_ms = 0;
        self.selected_candidate = None;
        self.aid = 0;
        self.last_rssi = -127;
        self.pmk_cached = false;
        self.pmk_cache_ssid.fill(0);
        self.pmk_cache_ssid_len = 0;
        self.pmk_cache_passphrase_len = 0;
        self.assoc_ie.fill(0);
        self.assoc_ie_len = 0;
        self.data_tx_primary_ok = 0;
        self.data_tx_fallback_ok = 0;
        self.last_addba_resp_status = None;
        self.addba_backoff_until_ms = 0;
        self.addba_backoff_ms = 0;
        self.ba_acks_rx = 0;
        self.ba_subframes_acked = 0;
        self.last_beacon_ms = 0;
        self.last_ack_ms = 0;
        self.last_beacon_probe_ms = 0;
        self.beacon_miss_timeout_ms = DEFAULT_BEACON_MISS_TIMEOUT_MS;
        self.consecutive_keepalive_failures = 0;
        self.country = CountryCode::World;
        self.country_policy = CountryPolicy::Manual(CountryCode::World);
        self.csa_state = CsaState::empty();
        self.pending_ap_csa = None;
        self.ft_ctx.zeroize();
        self.ft_ctx = FtKeyContext::empty();
        volatile_zeroize(&mut self.ft_snonce);
        volatile_zeroize(&mut self.ft_anonce);
        if let Some(ref mut pending_ptk) = self.ft_pending_ptk {
            pending_ptk.zeroize();
        }
        self.ft_pending_ptk = None;
        self.ft_target_bssid = None;
        self.ft_target_channel = 0;
        self.ft_ctx.zeroize();
        self.ft_ctx = FtKeyContext::empty();
        self.ft_mdid = None;
        self.ft_mdid = None;
        self.neighbors = [NeighborReportEntry::empty(); 8];
        self.neighbor_count = 0;
        self.scan_order = [0u8; 14];
        self.scan_order_len = 0;
        self.scan_order_idx = 0;
        self.last_connected_channel = None;
        self.scan_refining = false;
        self.scan_second_probe_sent = false;
        self.early_scan_exit = false;
        self.last_mgmt_tx_ms = 0;
        self.ps.reset_connection_state();
        self.dup_cache.clear();
        self.frag_reasm.on_rekey();
        self.protocol_mode = WifiProtocolMode::BGN;
        self.robust_rates_active = false;
        self.robust_rates_refused = false;
        #[cfg(feature = "enterprise-eap")]
        {
            self.eap_authenticated = false;
            self.eap_client = None;
        }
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

    /// Enables or disables robust-rates mode from the next association on.
    /// Defaults to `false`. A reset keeps the setting.
    ///
    /// When enabled, the station announces no rate above 24 Mbps and no HT, and
    /// data TX stays at or below 24 Mbps. The AP then cannot use the fast rates
    /// that need a clean channel. This suits devices that exchange little data
    /// over a busy channel.
    ///
    /// The mode gives way when it would prevent a link: an AP without a usable
    /// rate up to 24 Mbps gets all rates, and so does each later association
    /// after an AP refused the request because of its rates or the missing HT.
    /// A new call of this function starts over.
    pub fn set_robust_rates(&mut self, enabled: bool) {
        self.robust_rates = enabled;
        self.robust_rates_refused = false;
    }

    /// Returns `true` when robust-rates mode is enabled.
    #[must_use]
    pub const fn robust_rates(&self) -> bool {
        self.robust_rates
    }

    /// Returns `true` when the latest association announced only robust rates.
    #[must_use]
    pub const fn robust_rates_active(&self) -> bool {
        self.robust_rates_active
    }

    /// Returns the Best Effort EDCA parameters of the associated AP, or the IEEE
    /// 802.11 defaults when the AP announced none.
    #[must_use]
    pub const fn be_edca(&self) -> crate::regs::EdcaParams {
        self.be_edca
    }

    /// Returns `(ht_cap_info, ht_ampdu_params)` advertised by the selected AP.
    #[must_use]
    pub const fn selected_ht_params(&self) -> (u16, u8) {
        match self.selected_candidate {
            Some(cand) => (cand.ht_cap_info, cand.ht_ampdu_params),
            None => (0, 0),
        }
    }

    /// Returns `true` when HT20 Short GI (`72.2 Mbps` MCS7 SGI) is enabled in
    /// the active rate controller.
    #[must_use]
    pub const fn ht_sgi_20(&self) -> bool {
        self.rate_ctrl.ht_sgi_20()
    }

    /// Returns `true` when this station uses HT with `cand`.
    fn uses_ht(&self, cand: &ScanCandidate) -> bool {
        cand.ht_capable
            && !self.robust_rates_active
            && self.protocol_mode.contains(WifiProtocolMode::N)
    }

    /// Builds the Association Request for `cand` in `tx_buf` and returns its length.
    fn build_assoc_req_for(&mut self, cand: &ScanCandidate) -> Result<usize, FrameError> {
        let seq = self.next_seq();
        self.robust_rates_active = self.robust_rates
            && !self.robust_rates_refused
            && (cand.supported_rates_mask == 0
                || cand.supported_rates_mask & ROBUST_LADDER_MASK != 0);
        let include_ht = self.uses_ht(cand);
        let ssid = self.config.ssid_bytes();
        let rsn_ie = &self.assoc_ie[..self.assoc_ie_len];
        if self.robust_rates_active {
            return build_assoc_req_robust(
                &mut self.tx_buf,
                cand.bssid,
                self.sta_mac,
                ssid,
                rsn_ie,
                seq,
                ASSOC_LISTEN_INTERVAL,
            );
        }
        build_assoc_req_ht(
            &mut self.tx_buf,
            cand.bssid,
            self.sta_mac,
            ssid,
            rsn_ie,
            seq,
            ASSOC_LISTEN_INTERVAL,
            include_ht,
        )
    }

    /// Returns `(data_tx_primary_ok, data_tx_fallback_ok)` counters.
    #[must_use]
    pub const fn data_tx_counts(&self) -> (u32, u32) {
        (self.data_tx_primary_ok, self.data_tx_fallback_ok)
    }

    /// Enables or disables hardware CCMP encryption for STA data frame TX.
    ///
    /// Defaults to `true` (`TxCrypto::Hardware { key_slot: 4 }`).
    pub fn set_hw_ccmp_tx(&mut self, enabled: bool) {
        self.use_hw_ccmp_tx = enabled;
    }

    /// Returns `true` when hardware CCMP encryption is enabled for STA data TX.
    #[must_use]
    pub const fn hw_ccmp_tx(&self) -> bool {
        self.use_hw_ccmp_tx
    }

    /// Returns the [`TxCrypto`] mode used for STA data frame TX.
    #[must_use]
    pub(crate) const fn data_tx_crypto(&self) -> TxCrypto {
        if self.active_key_mgmt == WPA_KEY_MGMT_NONE || self.ptk_gcmp256.is_some() {
            return TxCrypto::SoftwareBypass;
        }
        #[cfg(feature = "wapi")]
        if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
            return TxCrypto::SoftwareBypass;
        }
        if self.use_hw_ccmp_tx {
            TxCrypto::Hardware {
                key_slot: STA_PTK_KEY_SLOT,
            }
        } else {
            TxCrypto::SoftwareBypass
        }
    }

    /// Returns the current state machine status.
    #[must_use]
    pub const fn state(&self) -> StaState {
        self.state
    }

    /// Returns true if currently associated, authenticated, and passing data.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self.state, StaState::Connected)
    }

    /// Returns the active BSSID if connected or in an association sequence.
    #[must_use]
    pub fn bssid(&self) -> Option<[u8; 6]> {
        self.selected_candidate.as_ref().map(|c| c.bssid)
    }

    /// Returns the active operating RF channel.
    #[must_use]
    pub const fn channel(&self) -> u8 {
        self.current_channel
    }

    /// Returns the STA hardware MAC address.
    #[must_use]
    pub const fn sta_mac(&self) -> [u8; 6] {
        self.sta_mac
    }

    /// Returns a reference to the active rate controller.
    #[must_use]
    pub const fn rate_controller(&self) -> &RateController {
        &self.rate_ctrl
    }

    /// Returns the last measured RSSI from the associated AP, or -127 dBm.
    #[must_use]
    pub const fn rssi(&self) -> i8 {
        self.last_rssi
    }

    /// Returns the assigned Association Identifier (AID), or 0 if unassigned.
    #[must_use]
    pub const fn aid(&self) -> u16 {
        self.aid
    }

    /// Returns the candidate access points discovered in the latest scan.
    #[must_use]
    pub fn scan_candidates(&self) -> &[ScanCandidate] {
        &self.candidates[..self.candidate_count]
    }

    /// Returns the number of frames averaged into scan candidate `index`, or 0
    /// if there is no such candidate.
    #[must_use]
    pub fn scan_candidate_samples(&self, index: usize) -> u8 {
        if index < self.candidate_count {
            self.candidate_samples[index]
        } else {
            0
        }
    }

    /// Sets the beacon-miss link-loss timeout in milliseconds (`0` disables).
    pub fn set_beacon_miss_timeout_ms(&mut self, timeout_ms: u64) {
        self.beacon_miss_timeout_ms = timeout_ms;
    }

    /// Returns the beacon-miss link-loss timeout in milliseconds.
    #[must_use]
    pub const fn beacon_miss_timeout_ms(&self) -> u64 {
        self.beacon_miss_timeout_ms
    }

    /// Sets the regulatory domain used for channel scanning.
    pub fn set_country(&mut self, country: CountryCode) {
        self.country = country;
        self.country_policy = CountryPolicy::Manual(country);
    }

    /// Returns the active regulatory domain used for channel scanning.
    #[must_use]
    pub const fn country(&self) -> CountryCode {
        self.country
    }

    /// Sets the 802.11d country selection policy (`Manual` or `Auto80211d`).
    pub fn set_country_policy(&mut self, policy: CountryPolicy) {
        self.country_policy = policy;
        if let CountryPolicy::Manual(cc) = policy {
            self.country = cc;
        }
    }

    /// Returns the current 802.11d country selection policy.
    #[must_use]
    pub const fn country_policy(&self) -> CountryPolicy {
        self.country_policy
    }

    /// Configures background RSSI-threshold roaming parameters.
    pub fn set_roam_config(&mut self, cfg: RoamConfig) {
        self.roam_config = cfg;
    }

    /// Returns the active background roaming configuration.
    #[must_use]
    pub const fn roam_config(&self) -> RoamConfig {
        self.roam_config
    }

    /// Configures the 802.11r `R0KH-ID` and derives `PMK-R0` if connected with an FT AKM.
    pub fn set_ft_r0kh_id(&mut self, r0kh_id: &[u8]) -> Result<(), StaError> {
        if self.state != StaState::Connected {
            return Err(StaError::NotConnected);
        }
        let Some((mdid, _)) = self.ft_mdid else {
            return Err(StaError::InvalidConfig);
        };
        let mut pmk = match self.active_key_mgmt {
            WPA_KEY_MGMT_FT_SAE => {
                let Some(sae_pmk) = self.wpa.pmk().copied() else {
                    return Err(StaError::InvalidConfig);
                };
                sae_pmk
            }
            WPA_KEY_MGMT_FT_PSK => {
                if let Some(psk_pmk) = self.wpa.pmk().copied() {
                    psk_pmk
                } else {
                    self.ensure_cached_pmk()?;
                    self.cached_pmk
                }
            }
            _ => return Err(StaError::InvalidConfig),
        };
        let res = self
            .ft_ctx
            .init_r0(&pmk, self.config.ssid_bytes(), mdid, r0kh_id, self.sta_mac);
        volatile_zeroize(&mut pmk);
        res.map_err(|_| StaError::InvalidConfig)
    }

    /// Takes any pending `(new_channel, count)` SoftAP CSA sync request.
    pub fn take_pending_ap_csa(&mut self) -> Option<(u8, u8)> {
        self.pending_ap_csa.take()
    }

    /// Updates the STA's recorded channel after an external CSA switch.
    pub fn set_channel_for_csa(&mut self, ch: u8) {
        if (1..=14).contains(&ch) {
            self.current_channel = ch;
            self.last_connected_channel = Some(ch);
        }
    }

    /// Sends an 802.11k Neighbor Report Request (`Category 5, Action 4`) to the associated AP.
    pub fn request_neighbor_report(
        &mut self,
        ssid: Option<&[u8]>,
        sink: &mut dyn StaTxSink,
        now_ms: u64,
    ) -> Result<(), StaError> {
        let Some(bssid) = self.selected_candidate.map(|c| c.bssid) else {
            return Err(StaError::NotConnected);
        };
        let seq = self.next_seq();
        let len = build_neighbor_report_req(&mut self.tx_buf, bssid, self.sta_mac, 1, ssid, seq)?;
        self.send_action_mpdu(len, now_ms, sink)
    }

    /// Returns the currently installed pairwise Temporal Key (`TK`) for tests.
    #[cfg(any(test, not(target_os = "none")))]
    #[must_use]
    pub fn sta_tk_for_test(&self) -> Option<[u8; 16]> {
        self.ptk.as_ref().map(|p| *p.as_bytes())
    }

    /// Enables or disables early scan exit once a matching candidate is found.
    pub fn set_early_scan_exit(&mut self, enabled: bool) {
        self.early_scan_exit = enabled;
    }

    /// Returns the bitmask of the rates usable with the selected candidate, or
    /// `0` if no candidate is selected.
    ///
    /// This is the AP's supported rates bitmask, without the rates above
    /// 24 Mbps when the association uses robust rates
    /// ([`Self::robust_rates_active`]).
    #[must_use]
    pub fn selected_supported_rates_mask(&self) -> u16 {
        let Some(cand) = self.selected_candidate.as_ref() else {
            return 0;
        };
        match cand.supported_rates_mask {
            mask if !self.robust_rates_active => mask,
            // The AP's rates are unknown.
            0 => ROBUST_RATES_MASK,
            mask => mask & ROBUST_RATES_MASK,
        }
    }

    /// Returns the active data rate clamped to the selected AP's supported rates.
    #[must_use]
    pub fn current_data_rate(&self) -> WifiPhyRate {
        self.rate_ctrl
            .current_data_rate_clamped(self.selected_supported_rates_mask())
    }

    /// Returns the MCS mask of the AP, or 0 when HT rates are not in use.
    #[must_use]
    pub const fn active_ht_mcs_mask(&self) -> u8 {
        self.rate_ctrl.active_ht_mcs_mask()
    }

    /// Returns the highest data rate that the selected AP supports.
    #[must_use]
    pub fn max_data_rate(&self) -> WifiPhyRate {
        self.rate_ctrl
            .max_data_rate_clamped(self.selected_supported_rates_mask())
    }

    /// Returns the count of STA data frames acknowledged at the primary PHY rate.
    #[must_use]
    pub const fn data_tx_primary_ok(&self) -> u32 {
        self.data_tx_primary_ok
    }

    /// Returns the count of STA data frames acknowledged after fallback retries.
    #[must_use]
    pub const fn data_tx_fallback_ok(&self) -> u32 {
        self.data_tx_fallback_ok
    }

    /// Sets the 802.11 power save mode.
    pub fn set_power_save_mode(&mut self, mode: PowerSaveMode) {
        self.ps.set_mode(mode);
    }

    /// Returns the active 802.11 power save mode.
    #[must_use]
    pub const fn power_save_mode(&self) -> PowerSaveMode {
        self.ps.mode()
    }

    /// Sets the Modem Sleep listen interval in beacon intervals (`PowerSaveMode::Maximum`).
    pub fn set_ps_listen_interval(&mut self, listen_interval: u16) {
        self.ps.set_listen_interval(listen_interval);
    }

    /// Configures WMM-PS `U-APSD` enabled Access Categories bitmask (`0..=0x0F`).
    pub fn set_uapsd_ac_mask(&mut self, mask: u8) {
        self.ps.set_uapsd_ac_mask(mask);
    }

    /// Sets the active-traffic holdoff in milliseconds before entering Modem Sleep.
    pub fn set_ps_active_hold_ms(&mut self, hold_ms: u32) {
        self.ps.set_active_traffic_hold_ms(hold_ms);
    }

    /// Returns a shared reference to the [`ModemSleepScheduler`].
    #[must_use]
    pub const fn modem_sleep(&self) -> &ModemSleepScheduler {
        &self.ps
    }

    fn execute_sleep_action(
        &mut self,
        action: SleepAction,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        match action {
            SleepAction::None => {}
            SleepAction::WakePhy => {
                sink.on_phy_rx_enable(true);
            }
            SleepAction::EnterSleep { next_wake_tsf_us } => {
                sink.on_phy_rx_enable(false);
                sink.arm_tbtt_timer_us(next_wake_tsf_us);
            }
            SleepAction::SendNullDataPm { pm } => {
                if let Some(bssid) = self.bssid() {
                    let seq = self.next_seq();
                    let len =
                        build_null_data_keepalive(&mut self.tx_buf, bssid, self.sta_mac, seq, pm)?;
                    if sink
                        .send_mpdu(
                            &self.tx_buf[..len],
                            self.rate_ctrl.mgmt_rate(),
                            true,
                            now_ms,
                        )
                        .is_ok()
                        && pm
                    {
                        let tsf = sink.read_tsf_us();
                        let next = self.ps.on_null_data_pm1_acked(tsf);
                        self.execute_sleep_action(next, now_ms, sink)?;
                    }
                }
            }
            SleepAction::SendPsPoll => {
                if let Some(bssid) = self.bssid() {
                    if self.aid != 0 {
                        let len = build_ps_poll(&mut self.tx_buf, bssid, self.sta_mac, self.aid)?;
                        let _ = sink.send_mpdu(
                            &self.tx_buf[..len],
                            self.rate_ctrl.mgmt_rate(),
                            false,
                            now_ms,
                        );
                    }
                }
            }
            SleepAction::SendUapsdTrigger { tid } => {
                if let Some(bssid) = self.bssid() {
                    let seq = self.next_seq();
                    let len =
                        build_qos_null_data(&mut self.tx_buf, bssid, self.sta_mac, seq, tid, true)?;
                    let _ = sink.send_mpdu(
                        &self.tx_buf[..len],
                        self.rate_ctrl.mgmt_rate(),
                        true,
                        now_ms,
                    );
                }
            }
        }
        Ok(())
    }

    fn apply_connect_config(&mut self, config: StaConnectConfig) -> Result<(), StaError> {
        if config.ssid_len == 0 || config.ssid_len > 32 || config.passphrase_len > 64 {
            return Err(StaError::InvalidConfig);
        }
        let creds_changed = self.config.ssid_bytes() != config.ssid_bytes()
            || !ct_eq(self.config.passphrase_bytes(), config.passphrase_bytes());
        if creds_changed {
            volatile_zeroize(&mut self.config.passphrase);
            volatile_zeroize(&mut self.cached_pmk);
            volatile_zeroize(&mut self.cached_pmk_hex);
            volatile_zeroize(&mut self.pmk_cache_passphrase);
            self.pmk_cache_passphrase_len = 0;
            self.pmk_cache_ssid.fill(0);
            self.pmk_cache_ssid_len = 0;
            self.pmk_cached = false;
            self.wpa.clear_pmk();
            self.ft_ctx.zeroize();
            self.ft_ctx = FtKeyContext::empty();
            self.ft_mdid = None;
            self.failed_bssids.fill([0u8; 6]);
            self.failed_bssid_counts.fill(0);
            self.failed_bssid_len = 0;
        }
        #[cfg(feature = "enterprise-eap")]
        if config.auth_threshold != StaAuthThreshold::Enterprise {
            self.eap_client = None;
            self.eap_authenticated = false;
        }
        self.config = config;
        Ok(())
    }

    /// Precomputes and caches the WPA2 PMK for `config` ahead of
    /// [`Self::start_connect`] so `start_connect` sees unchanged credentials
    /// and a populated PMK cache.
    pub fn precompute_pmk(&mut self, config: &StaConnectConfig) -> Result<(), StaError> {
        self.apply_connect_config(config.clone())?;
        self.ensure_cached_pmk()
    }

    /// Configures 802.1X EAP-TLS/PEAP/TTLS credentials for Enterprise AKMs.
    #[cfg(feature = "enterprise-eap")]
    pub fn set_eap_config(&mut self, cfg: &EapClientConfig<'_>) {
        self.eap_client = Some(EapClient::new(cfg));
        self.eap_authenticated = false;
        self.ft_ctx.zeroize();
        self.ft_ctx = FtKeyContext::empty();
        self.ft_mdid = None;
    }

    /// Arms a WPS Enrollee session (PBC or 8-digit PIN) for credential provisioning.
    #[cfg(feature = "wps-dpp")]
    pub fn start_wps(&mut self, mode: WpsMode, entropy: &[u8; 32]) -> Result<(), StaError> {
        let uuid = [
            entropy[0],
            entropy[1],
            entropy[2],
            entropy[3],
            entropy[4],
            entropy[5],
            entropy[6],
            entropy[7],
            entropy[8],
            entropy[9],
            entropy[10],
            entropy[11],
            entropy[12],
            entropy[13],
            entropy[14],
            entropy[15],
        ];
        if let Some(ref mut cred) = self.wps_credential {
            cred.zeroize();
        }
        self.wps_credential = None;
        self.wps_enrollee = Some(
            WpsEnrollee::new(mode, self.sta_mac, uuid, entropy)
                .map_err(|_| StaError::InvalidConfig)?,
        );
        Ok(())
    }

    /// Returns a `StaConnectConfig` built from the provisioned WPS credential, if any.
    #[cfg(feature = "wps-dpp")]
    pub fn wps_connect_config(&self) -> Option<StaConnectConfig> {
        let cred = self.wps_credential.as_ref()?;
        const VALID_AUTH_BITS: u16 = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0020;
        const VALID_ENC_BITS: u16 = 0x0001 | 0x0002 | 0x0004 | 0x0008;
        if (cred.auth_type & !VALID_AUTH_BITS) != 0 || (cred.enc_type & !VALID_ENC_BITS) != 0 {
            return None;
        }
        let threshold = match (cred.auth_type, cred.enc_type) {
            (0x0001, 0x0001) => StaAuthThreshold::Open,
            (0x0004, 0x0002) if !cred.key_bytes().is_empty() => StaAuthThreshold::Wep,
            (auth, enc) if (auth & 0x0020) != 0 && (enc & 0x0008) != 0 => {
                if cred.key_bytes().is_empty() {
                    return None;
                }
                StaAuthThreshold::Wpa2Psk
            }
            (auth, enc) if (auth & (0x0008 | 0x0010)) != 0 && (enc & (0x0004 | 0x0008)) != 0 => {
                StaAuthThreshold::Enterprise
            }
            (auth, enc) if (auth & 0x0002) != 0 && (enc & (0x0004 | 0x0008)) != 0 => {
                if cred.key_bytes().is_empty() {
                    return None;
                }
                StaAuthThreshold::WpaTkip
            }
            _ => return None,
        };
        let mut cfg =
            StaConnectConfig::from_slices(cred.ssid_bytes(), cred.key_bytes(), None, -90).ok()?;
        cfg.auth_threshold = threshold;
        Some(cfg)
    }

    /// Encodes a WPS Vendor-Specific IE for Probe Request / Association Request frames.
    #[cfg(feature = "wps-dpp")]
    pub fn build_wps_probe_ie(&self, is_assoc: bool, out: &mut [u8]) -> Result<usize, StaError> {
        build_wps_ie(is_assoc, out).map_err(|_| StaError::BufferTooSmall)
    }

    /// Installs a DPP Enrollee state machine for Wi-Fi Easy Connect bootstrapping.
    #[cfg(feature = "wps-dpp")]
    pub fn set_dpp_enrollee(&mut self, enrollee: DppEnrollee) {
        self.dpp_enrollee = Some(enrollee);
        if let Some(ref mut cfg) = self.dpp_config {
            cfg.zeroize();
        }
        self.dpp_config = None;
    }

    /// Returns the received DPP Configuration Object, if provisioning completed.
    #[cfg(feature = "wps-dpp")]
    pub const fn dpp_config(&self) -> Option<DppConfigObject> {
        self.dpp_config
    }

    /// Configures WAPI-PSK authentication (`EtherType 0x88B4`) for the target AP.
    #[cfg(feature = "wapi")]
    pub fn set_wapi_psk(&mut self, psk: &[u8], ap_mac: [u8; 6]) {
        if self.state == StaState::Connected {
            self.state = StaState::Disconnected;
        }
        self.ptk = None;
        for slot in &mut self.gtk {
            *slot = None;
        }
        self.active_gtk_id = None;
        self.igtk = None;
        self.ptk_tx_pn = 0;
        self.unicast_rx_pn_qos.fill(0);
        self.unicast_rx_replay_qos.fill(CcmpReplayWindow64::new());
        self.unicast_rx_pn_non_qos = 0;
        self.gtk_rx_pn.fill(0);
        self.wapi_usk_rx_pn = 0;
        self.wapi_msk_rx_pn = 0;
        self.rx_ba.reset();
        self.tx_ba.stop();
        self.addba_backoff_until_ms = 0;
        self.addba_backoff_ms = 0;
        self.frag_reasm.on_rekey();
        self.wapi_sm = Some(WapiStaStateMachine::from_psk(psk, self.sta_mac, ap_mac));
        if let Some(ref mut usk) = self.wapi_usk {
            usk.zeroize();
        }
        self.wapi_usk = None;
        if let Some(ref mut msk) = self.wapi_msk {
            msk.zeroize();
        }
        self.wapi_msk = None;
        self.active_key_mgmt = WPA_KEY_MGMT_WAPI;
    }

    /// Returns the installed WAPI unicast key pair, if negotiated.
    #[cfg(feature = "wapi")]
    pub const fn wapi_unicast_key(&self) -> Option<WapiKeyPair> {
        self.wapi_usk
    }

    /// Initiates connection sequence to a Wi-Fi network.
    pub fn start_connect(
        &mut self,
        config: StaConnectConfig,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        self.apply_connect_config(config)?;
        self.backoff_ms = INITIAL_BACKOFF_MS;
        let _ = sink.on_clear_crypto_keys();
        self.start_scan(now_ms, sink)
    }

    /// Disconnects from the current AP, sending a deauthentication frame.
    pub fn disconnect(
        &mut self,
        reason: u16,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        if let Some(bssid) = self.bssid() {
            let seq = self.next_seq();
            if let Ok(len) = build_deauth(&mut self.tx_buf, bssid, self.sta_mac, reason, seq) {
                let _ = sink.send_mpdu(
                    &self.tx_buf[..len],
                    self.rate_ctrl.mgmt_rate(),
                    false,
                    now_ms,
                );
            }
        }
        self.selected_candidate = None;
        self.reset_crypto_and_keys();
        let _ = sink.on_clear_crypto_keys();
        self.wpa.on_disconnected();
        self.rate_ctrl.set_ht_capable(false, 0);
        self.last_beacon_ms = 0;
        self.last_ack_ms = 0;
        self.last_beacon_probe_ms = 0;
        self.consecutive_keepalive_failures = 0;
        self.state = StaState::Disconnected;
        self.reconnect_due_ms = now_ms.saturating_add(self.backoff_ms);
        Ok(())
    }

    /// Periodic polling tick for channel dwell, timers, keepalives, backoffs.
    pub fn poll_tick(&mut self, now_ms: u64, sink: &mut dyn StaTxSink) -> Result<(), StaError> {
        if self.state == StaState::Connected {
            self.rx_ba.flush_aged(now_ms, BA_STALL_TIMEOUT_MS);
        }
        match self.state {
            StaState::Scanning => {
                if self.scan_early_complete() {
                    self.finish_scan_sweep(now_ms, sink)?;
                    return Ok(());
                }
                let elapsed = now_ms.saturating_sub(self.channel_dwell_start_ms);
                if elapsed >= SCAN_CHANNEL_DWELL_MS {
                    let next_idx = if self.scan_order_idx + 1 < self.scan_order_len {
                        Some(self.scan_order_idx + 1)
                    } else if self.begin_scan_refine() {
                        Some(0)
                    } else {
                        None
                    };
                    if let Some(idx) = next_idx {
                        self.scan_order_idx = idx;
                        let next_ch = self.scan_order[self.scan_order_idx];
                        self.current_scan_channel = next_ch;
                        self.channel_dwell_start_ms = now_ms;
                        self.scan_second_probe_sent = false;
                        sink.on_channel_switch(next_ch)?;
                        if !self.country.is_passive_channel(next_ch) {
                            let seq = self.next_seq();
                            let len = build_probe_req(
                                &mut self.tx_buf,
                                self.sta_mac,
                                Some(self.config.ssid_bytes()),
                                seq,
                            )?;
                            // Broadcast ProbeReq timeout is non-fatal; passive beacons still arrive.
                            if let Err(e) = sink.send_mpdu(
                                &self.tx_buf[..len],
                                self.rate_ctrl.mgmt_rate(),
                                false,
                                now_ms,
                            ) {
                                if !matches!(e, StaError::Hardware(LmacError::TxTimeout)) {
                                    return Err(e);
                                }
                            }
                        }
                    } else {
                        self.finish_scan_sweep(now_ms, sink)?;
                    }
                } else if !self.scan_second_probe_sent
                    && elapsed >= SCAN_SECOND_PROBE_MS
                    && !self.country.is_passive_channel(self.current_scan_channel)
                {
                    self.scan_second_probe_sent = true;
                    let seq = self.next_seq();
                    let len = build_probe_req(
                        &mut self.tx_buf,
                        self.sta_mac,
                        Some(self.config.ssid_bytes()),
                        seq,
                    )?;
                    // Broadcast ProbeReq timeout is non-fatal; passive beacons still arrive.
                    if let Err(e) = sink.send_mpdu(
                        &self.tx_buf[..len],
                        self.rate_ctrl.mgmt_rate(),
                        false,
                        now_ms,
                    ) {
                        if !matches!(e, StaError::Hardware(LmacError::TxTimeout)) {
                            return Err(e);
                        }
                    }
                }
            }
            StaState::AuthWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= AUTH_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                } else if now_ms.saturating_sub(self.last_mgmt_tx_ms) >= MGMT_RETRY_INTERVAL_MS {
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        let seq = self.next_seq();
                        let len = build_open_auth_req(&mut self.tx_buf, bssid, self.sta_mac, seq)?;
                        if sink
                            .send_mpdu(
                                &self.tx_buf[..len],
                                self.rate_ctrl.mgmt_rate(),
                                true,
                                now_ms,
                            )
                            .is_ok()
                        {
                            self.last_mgmt_tx_ms = now_ms;
                        }
                    }
                }
            }
            StaState::SaeCommitWait | StaState::SaeConfirmWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= AUTH_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                }
            }
            StaState::AssocWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= ASSOC_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                } else if now_ms.saturating_sub(self.last_mgmt_tx_ms) >= MGMT_RETRY_INTERVAL_MS {
                    if let Some(cand) = self.selected_candidate {
                        let len = self.build_assoc_req_for(&cand)?;
                        if sink
                            .send_mpdu(
                                &self.tx_buf[..len],
                                self.rate_ctrl.mgmt_rate(),
                                true,
                                now_ms,
                            )
                            .is_ok()
                        {
                            self.last_mgmt_tx_ms = now_ms;
                        }
                    }
                }
            }
            StaState::FourWayWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= FOUR_WAY_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                }
            }
            StaState::Connected => {
                if self.beacon_miss_timeout_ms > 0 && self.last_beacon_ms > 0 {
                    self.supervise_beacons(now_ms, sink)?;
                    if self.state != StaState::Connected {
                        return Ok(());
                    }
                }
                let (now_tsf_us, tbtt_due) = if self.ps.mode() == PowerSaveMode::None {
                    (0, false)
                } else {
                    (sink.read_tsf_us(), sink.is_tbtt_due())
                };
                let ps_action = self.ps.poll_tick(now_ms, now_tsf_us, tbtt_due);
                self.execute_sleep_action(ps_action, now_ms, sink)?;
                if now_ms.saturating_sub(self.last_tx_or_rx_ms) >= KEEPALIVE_INTERVAL_MS
                    && self.ps.is_rf_awake()
                {
                    if let Some(bssid) = self.bssid() {
                        let seq = self.next_seq();
                        let len = build_null_data_keepalive(
                            &mut self.tx_buf,
                            bssid,
                            self.sta_mac,
                            seq,
                            false,
                        )?;
                        match sink.send_mpdu(
                            &self.tx_buf[..len],
                            self.rate_ctrl.mgmt_rate(),
                            true,
                            now_ms,
                        ) {
                            Ok(()) => {
                                self.last_tx_or_rx_ms = now_ms;
                                self.last_ack_ms = now_ms;
                                self.consecutive_keepalive_failures = 0;
                            }
                            Err(StaError::Hardware(LmacError::TxBusy)) => {}
                            Err(_) => {
                                self.last_tx_or_rx_ms = now_ms;
                                self.consecutive_keepalive_failures =
                                    self.consecutive_keepalive_failures.saturating_add(1);
                                if self.consecutive_keepalive_failures >= MAX_KEEPALIVE_FAILURES {
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
            StaState::Disconnected => {
                if self.reconnect_due_ms != 0 && now_ms >= self.reconnect_due_ms {
                    self.start_scan(now_ms, sink)?;
                }
            }
            StaState::FtAuthWait | StaState::ReassocWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= MGMT_HANDSHAKE_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                }
            }
            StaState::Idle => {}
        }
        Ok(())
    }

    /// Ends the association when the AP is gone.
    ///
    /// Beacons have no retry, so interference can hide them from a station that
    /// the AP still serves. In the last third of the timeout, Null Data probes ask
    /// the AP for an ACK. The link ends at the timeout only without a recent ACK,
    /// so an AP that is really gone is detected as fast as before.
    fn supervise_beacons(&mut self, now_ms: u64, sink: &mut dyn StaTxSink) -> Result<(), StaError> {
        let timeout_ms = self.beacon_miss_timeout_ms;
        let probe_window_ms = timeout_ms / 3;
        let silent_ms = now_ms.saturating_sub(self.last_beacon_ms);
        if silent_ms < timeout_ms - probe_window_ms {
            return Ok(());
        }
        let recent = |t: u64, window: u64| t > 0 && now_ms.saturating_sub(t) < window;
        if silent_ms >= timeout_ms
            && (!recent(self.last_ack_ms, probe_window_ms)
                || silent_ms >= timeout_ms.saturating_mul(MAX_BEACONLESS_TIMEOUTS))
        {
            return self.handle_disconnection(now_ms, sink);
        }
        if recent(self.last_ack_ms, BEACON_LOSS_PROBE_INTERVAL_MS)
            || recent(self.last_beacon_probe_ms, BEACON_LOSS_PROBE_INTERVAL_MS)
            || !self.ps.is_rf_awake()
        {
            return Ok(());
        }
        let Some(bssid) = self.bssid() else {
            return Ok(());
        };
        let seq = self.next_seq();
        let len = build_null_data_keepalive(&mut self.tx_buf, bssid, self.sta_mac, seq, false)?;
        let sent = sink.send_mpdu(
            &self.tx_buf[..len],
            self.rate_ctrl.mgmt_rate(),
            true,
            now_ms,
        );
        if !matches!(sent, Err(StaError::Hardware(LmacError::TxBusy))) {
            self.last_beacon_probe_ms = now_ms;
        }
        if sent.is_ok() {
            self.last_ack_ms = now_ms;
            self.last_tx_or_rx_ms = now_ms;
        }
        Ok(())
    }

    /// Processes an incoming raw MPDU from the hardware RX ring.
    pub fn handle_rx_mpdu<F: FnMut(&[u8])>(
        &mut self,
        raw_mpdu: &[u8],
        rssi: i8,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        on_eth_rx: F,
    ) -> Result<(), StaError> {
        self.handle_rx_mpdu_ext(raw_mpdu, rssi, false, now_ms, sink, on_eth_rx)
    }

    /// Processes an incoming raw MPDU from the hardware RX ring, optionally
    /// accepting hardware-decrypted CCMP payloads (`hw_ccmp_decrypted`).
    pub fn handle_rx_mpdu_ext<F: FnMut(&[u8])>(
        &mut self,
        raw_mpdu: &[u8],
        rssi: i8,
        hw_ccmp_decrypted: bool,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        mut on_eth_rx: F,
    ) -> Result<(), StaError> {
        let is_data = raw_mpdu
            .first()
            .is_some_and(|&fc0| ((fc0 >> 2) & 0x03) == 2);
        if !is_data && !self.rx_ba.has_buffered() {
            let _ =
                self.handle_rx_mpdu_into(raw_mpdu, rssi, hw_ccmp_decrypted, now_ms, sink, &mut [])?;
            if self.rx_ba.has_buffered() {
                // Non-Data BAR on an empty reorder buffer sets flush_until;
                // advance win_start immediately without allocating eth_buf.
                let _ = self.pop_ba_reordered_eth(&mut []);
            }
            return Ok(());
        }
        let mut eth_buf = [0u8; 1600];
        if let Some(total_eth_len) = self.handle_rx_mpdu_into(
            raw_mpdu,
            rssi,
            hw_ccmp_decrypted,
            now_ms,
            sink,
            &mut eth_buf,
        )? {
            on_eth_rx(&eth_buf[..total_eth_len]);
        }
        if self.rx_ba.has_buffered() {
            while let Some(len) = self.pop_ba_reordered_eth(&mut eth_buf) {
                on_eth_rx(&eth_buf[..len]);
            }
        }
        Ok(())
    }

    /// Returns `true` when the RX BlockAck reorder buffer holds queued frames.
    #[must_use]
    pub const fn has_ba_reordered_frames(&self) -> bool {
        self.rx_ba.has_buffered()
    }

    /// Pops the next in-order Ethernet frame released from the RX BlockAck reorder buffer.
    pub fn pop_ba_reordered_eth(&mut self, eth_out: &mut [u8]) -> Option<usize> {
        self.rx_ba.pop_ready(eth_out)
    }

    /// Initiates an 802.11n TX BlockAck (`ADDBA Request`) session with the associated AP.
    pub fn initiate_tx_ba(
        &mut self,
        tid: u8,
        sink: &mut impl StaTxSink,
        now_ms: u64,
    ) -> Result<(), StaError> {
        if self.state != StaState::Connected {
            return Err(StaError::NotConnected);
        }
        if now_ms < self.addba_backoff_until_ms {
            return Err(StaError::Hardware(LmacError::TxBusy));
        }
        let cand = self.selected_candidate.ok_or(StaError::NotConnected)?;
        if !cand.ht_capable {
            return Err(StaError::Frame(FrameError::UnsupportedSubtype));
        }
        let seq = self.next_seq();
        let dialog_token = (seq as u8) | 1;
        let start_seq = self.tid_seq_num[usize::from(tid & 0x07)];
        self.tx_ba.start_negotiation(tid, dialog_token, start_seq);
        // An older status, possibly from another AP, is no answer to this request.
        self.last_addba_resp_status = None;
        let len = build_addba_req(
            &mut self.tx_buf,
            cand.bssid,
            self.sta_mac,
            cand.bssid,
            dialog_token,
            tid,
            STA_BA_WIN as u16,
            start_seq,
            seq,
        )?;
        self.send_action_mpdu(len, now_ms, sink)
    }

    /// Enables or disables opt-in A-MPDU TX aggregation and queueing.
    ///
    /// Defaults to `false` until Classic ESP32 A-MPDU TX silicon behavior is
    /// certified ([`crate::ampdu_tx::AMPDU_TX_HW_CERTIFIED`]). Disabling stops
    /// any active or pending TX BlockAck session so subsequent traffic falls
    /// back cleanly to single-MPDU TX.
    pub fn set_ampdu_tx_enabled(&mut self, enabled: bool) {
        self.ampdu_tx_enabled = enabled;
        if !enabled {
            self.tx_ba.stop();
        }
    }

    /// Returns whether opt-in A-MPDU TX aggregation is enabled.
    #[must_use]
    pub const fn ampdu_tx_enabled(&self) -> bool {
        self.ampdu_tx_enabled
    }

    /// Returns `true` if `tid` can currently aggregate data frames into an
    /// A-MPDU burst (opt-in enabled, connected to an HT AP, active TX BA
    /// session for `tid`, and an HT data rate is selected).
    #[must_use]
    pub fn can_tx_ampdu(&self, tid: u8) -> bool {
        self.ampdu_tx_enabled
            && self.state == StaState::Connected
            && self.tx_ba.is_active()
            && self.tx_ba.tid() == (tid & 0x0F)
            && self.selected_candidate.is_some_and(|cand| cand.ht_capable)
            && self.current_data_rate().is_ht()
    }

    /// Sends an outgoing `DELBA` Action frame (`initiator = true`) tearing down
    /// the local TX BlockAck session and clears `self.tx_ba`.
    pub fn send_delba_tx_ba(
        &mut self,
        reason: u16,
        sink: &mut impl StaTxSink,
        now_ms: u64,
    ) -> Result<(), StaError> {
        if !self.tx_ba.is_active() && !self.tx_ba.is_pending() {
            return Ok(());
        }
        let tid = self.tx_ba.tid();
        self.tx_ba.stop();
        if self.state != StaState::Connected {
            return Ok(());
        }
        let Some(cand) = self.selected_candidate else {
            return Ok(());
        };
        let seq = self.next_seq();
        let len = build_delba(
            &mut self.tx_buf,
            cand.bssid,
            self.sta_mac,
            cand.bssid,
            tid,
            true,
            reason,
            seq,
        )?;
        self.send_action_mpdu(len, now_ms, sink)
    }

    /// Encodes an Ethernet-II frame and queues it in the active TX BlockAck
    /// window when A-MPDU TX is enabled and eligible.
    ///
    /// Returns `Ok(true)` if the frame was queued into `self.tx_ba`, or
    /// `Ok(false)` when the caller must fall back to single-MPDU TX (opt-in
    /// disabled, BA inactive, TID mismatch, non-HT rate, window full, or MPDU
    /// larger than `TX_BA_MAX_MPDU`). Checks eligibility and window space
    /// before allocating a sequence number or CCMP PN.
    pub fn queue_eth_for_ampdu(
        &mut self,
        eth_frame: &[u8],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<bool, StaError> {
        self.queue_eth_for_ampdu_inner(eth_frame, now_ms, sink, self.use_hw_ccmp_tx)
    }

    /// Encodes an Ethernet-II frame with independent software CCMP encryption
    /// and queues it in the active TX BlockAck window for A-MPDU TX.
    pub fn queue_eth_for_ampdu_sw_ccmp(
        &mut self,
        eth_frame: &[u8],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<bool, StaError> {
        self.queue_eth_for_ampdu_inner(eth_frame, now_ms, sink, false)
    }

    #[inline]
    fn expected_ampdu_mpdu_len(&self, eth_frame_len: usize, tid: u8) -> Option<usize> {
        let payload_len = eth_frame_len.checked_sub(14)?;
        let non_ccmp_hdr = if (tid & 0x07) != 0 { 26usize } else { 24usize };
        let overhead = if self.ptk_gcmp256.is_some() {
            non_ccmp_hdr + 8 + 8 + 16
        } else {
            #[cfg(feature = "wapi")]
            if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
                non_ccmp_hdr + 18 + 8 + 16
            } else if self.ptk.is_some() {
                26 + 8 + 8 + 8
            } else {
                non_ccmp_hdr + 8
            }
            #[cfg(not(feature = "wapi"))]
            if self.ptk.is_some() {
                26 + 8 + 8 + 8
            } else {
                non_ccmp_hdr + 8
            }
        };
        payload_len.checked_add(overhead)
    }

    fn queue_eth_for_ampdu_inner(
        &mut self,
        eth_frame: &[u8],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        use_hw_ccmp_tx: bool,
    ) -> Result<bool, StaError> {
        let tid = classify_eth_wmm_tid(eth_frame);
        if !self.can_tx_ampdu(tid) {
            return Ok(false);
        }
        let Some(expected_len) = self.expected_ampdu_mpdu_len(eth_frame.len(), tid) else {
            return Err(StaError::Frame(FrameError::InvalidPayload));
        };
        if expected_len > crate::ampdu_tx::TX_BA_MAX_MPDU || expected_len > self.tx_buf.len() {
            return Ok(false);
        }
        let next_seq = self.tid_seq_num[usize::from(tid & 0x07)];
        if !self.tx_ba.has_space_for(next_seq) {
            return Ok(false);
        }
        let (bssid, pn, seq) = self.begin_staged_eth_tx_tid(tid, now_ms, sink)?;
        let len = if let Some(ref tk) = self.ptk_gcmp256 {
            Self::encode_gcmp256_eth_mpdu_into(
                tk,
                &self.sta_mac,
                (bssid, pn, seq),
                tid,
                eth_frame,
                &mut self.tx_buf,
            )?
        } else {
            #[cfg(feature = "wapi")]
            let encoded = if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
                let usk = self.wapi_usk.as_ref().ok_or(StaError::NotConnected)?;
                Self::encode_wapi_eth_mpdu_into(
                    usk,
                    (bssid, pn, seq),
                    tid,
                    eth_frame,
                    &mut self.tx_buf,
                )?
            } else {
                Self::encode_eth_mpdu_into(
                    use_hw_ccmp_tx,
                    self.ptk.as_ref(),
                    &self.sta_mac,
                    (bssid, pn, seq),
                    tid,
                    eth_frame,
                    &mut self.tx_buf,
                )?
            };
            #[cfg(not(feature = "wapi"))]
            let encoded = Self::encode_eth_mpdu_into(
                use_hw_ccmp_tx,
                self.ptk.as_ref(),
                &self.sta_mac,
                (bssid, pn, seq),
                tid,
                eth_frame,
                &mut self.tx_buf,
            )?;
            encoded
        };
        if self.tx_ba.queue_frame(seq, &self.tx_buf[..len]).is_ok() {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Returns `true` when `eth_len` bytes of a TID `tid` Ethernet-II frame can
    /// be written directly into `self.tx_ba` at [`HW_CCMP_ETH_PRE_OFFSET`] (`28`)
    /// using inline hardware AES-CCMP with zero staging copies.
    #[inline]
    pub(crate) fn can_queue_eth_inplace_hw_ccmp(&self, eth_len: usize, tid: u8) -> bool {
        if !self.can_tx_ampdu(tid)
            || !self.use_hw_ccmp_tx
            || self.active_key_mgmt == WPA_KEY_MGMT_NONE
            || self.ptk_gcmp256.is_some()
            || self.ptk.is_none()
            || self.ptk_tx_pn >= MAX_CCMP_PN
            || self.selected_candidate.is_none()
        {
            return false;
        }
        #[cfg(feature = "wapi")]
        if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
            return false;
        }
        if eth_len < 14
            || crate::frames_80211::HW_CCMP_ETH_PRE_OFFSET
                .saturating_add(eth_len)
                .saturating_add(8)
                > crate::ampdu_tx::TX_BA_MAX_MPDU
        {
            return false;
        }
        let next_seq = self.tid_seq_num[usize::from(tid & 0x07)];
        self.tx_ba.has_space_for(next_seq)
    }

    /// Writes an Ethernet-II frame directly into the active TX BlockAck slot at
    /// [`HW_CCMP_ETH_PRE_OFFSET`] (`28`) and finalizes the STA hardware-CCMP
    /// QoS Data header, CCMP IV, LLC/SNAP header, and trailing zero MIC in
    /// place without touching `self.tx_buf`.
    ///
    /// Returns `Err((writer, None))` without calling `writer` if ineligible.
    /// If the classified WMM TID of the written bytes differs from `tid`,
    /// invokes `on_tid_mismatch(eth_bytes, actual_tid)` and leaves the BA slot,
    /// CCMP PN, and sequence number unchanged, returning `Ok((ret, None))`.
    pub(crate) fn queue_eth_writer_for_ampdu<R, F, M>(
        &mut self,
        eth_len: usize,
        tid: u8,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        writer: F,
        on_tid_mismatch: M,
    ) -> Result<(R, Option<Result<(), StaError>>), F>
    where
        F: FnOnce(&mut [u8]) -> R,
        M: FnOnce(&[u8], u8),
    {
        if !self.can_queue_eth_inplace_hw_ccmp(eth_len, tid) {
            return Err(writer);
        }
        let Some(bssid) = self.bssid() else {
            return Err(writer);
        };
        let sta_mac = self.sta_mac;
        let next_pn = self.ptk_tx_pn + 1;
        let tid_idx = usize::from(tid & 0x07);
        let next_seq = self.tid_seq_num[tid_idx];
        let pre_off = crate::frames_80211::HW_CCMP_ETH_PRE_OFFSET;
        let Some(end) = pre_off.checked_add(eth_len).filter(|v| {
            v.checked_add(8)
                .is_some_and(|t| t <= crate::ampdu_tx::TX_BA_MAX_MPDU)
        }) else {
            return Err(writer);
        };
        let mut tid_mismatched = false;
        let mut mismatch_cb = Some(on_tid_mismatch);
        let qres = self
            .tx_ba
            .queue_frame_with_ret(next_seq, writer, |mpdu, write_eth| {
                let ret = write_eth(&mut mpdu[pre_off..end]);
                let actual_tid = classify_eth_wmm_tid(&mpdu[pre_off..end]);
                if actual_tid != tid {
                    tid_mismatched = true;
                    if let Some(cb) = mismatch_cb.take() {
                        cb(&mpdu[pre_off..end], actual_tid);
                    }
                    return (Err(FrameError::InvalidPayload), ret);
                }
                let fin = crate::frames_80211::finalize_hw_ccmp_qos_mpdu_inplace(
                    mpdu,
                    eth_len,
                    crate::frames_80211::HwCcmpQosParams {
                        bssid,
                        sta_mac,
                        seq: next_seq,
                        tid,
                        key_id: 0,
                        pn: next_pn,
                    },
                );
                (fin, ret)
            });
        match qres {
            Err((_, writer_back)) => Err(writer_back),
            Ok((_res, ret)) if tid_mismatched => Ok((ret, None)),
            Ok((Ok(_), ret)) => {
                self.ptk_tx_pn = next_pn;
                self.tid_seq_num[tid_idx] = (next_seq.wrapping_add(1)) & 0x0FFF;
                let (wake_phy, send_pm0) = self.ps.on_tx_wakeup(now_ms);
                if wake_phy {
                    sink.on_phy_rx_enable(true);
                }
                if send_pm0 {
                    let mgmt_seq = self.next_seq();
                    let mut null_buf = [0u8; 32];
                    if let Ok(nlen) = build_null_data_keepalive(
                        &mut null_buf,
                        bssid,
                        self.sta_mac,
                        mgmt_seq,
                        false,
                    ) {
                        // Keepalive failure must not discard the queued data MPDU,
                        // so re-latch `pending_pm0_exit` for retry on the next TX.
                        if sink
                            .send_mpdu(&null_buf[..nlen], self.rate_ctrl.mgmt_rate(), true, now_ms)
                            .is_err()
                        {
                            self.ps.restore_pending_pm0_exit();
                        }
                    } else {
                        self.ps.restore_pending_pm0_exit();
                    }
                }
                Ok((ret, Some(Ok(()))))
            }
            Ok((Err(_), ret)) => Ok((ret, Some(Err(StaError::BufferTooSmall)))),
        }
    }

    /// Returns the next 12-bit QoS sequence number for `tid` (`0..=7`).
    #[must_use]
    pub const fn current_tid_seq_num(&self, tid: u8) -> u16 {
        self.tid_seq_num[(tid & 0x07) as usize]
    }

    /// Records hardware-confirmed TX BlockAck completions observed on Classic
    /// ESP32 `TX_BA_*` registers.
    pub fn record_hw_ba_ack(&mut self, subframes_acked: u32) {
        self.ba_acks_rx = self.ba_acks_rx.saturating_add(1);
        self.ba_subframes_acked = self.ba_subframes_acked.saturating_add(subframes_acked);
    }

    /// Returns TX BlockAck diagnostics: `(ba_active, last_addba_resp_status,
    /// ba_acks_rx, ba_subframes_acked)`.
    #[must_use]
    pub const fn tx_ba_diag(&self) -> (bool, Option<u16>, u32, u32) {
        (
            self.tx_ba.is_active(),
            self.last_addba_resp_status,
            self.ba_acks_rx,
            self.ba_subframes_acked,
        )
    }

    /// Copies the first pending TX BlockAck MPDU at or after 12-bit `min_seq`
    /// (modulo 4096 within the active TX BA window) directly into `self.tx_buf`.
    ///
    /// Returns `Some((seq, len))` if a matching frame exists.
    pub(crate) fn copy_tx_ba_frame_from_seq_to_tx_buf(
        &mut self,
        min_seq: u16,
    ) -> Option<(u16, usize)> {
        let min12 = min_seq & 0x0FFF;
        let win_size = usize::from(self.tx_ba.win_size());
        for idx in 0..win_size {
            let (seq, len) = self.tx_ba.next_retry_frame(idx, &mut self.tx_buf)?;
            let delta = (seq.wrapping_sub(min12)) & 0x0FFF;
            if delta < 2048 {
                return Some((seq, len));
            }
        }
        None
    }

    /// Assembles pending A-MPDU subframes into `out` when opt-in A-MPDU TX is
    /// enabled and the TX BlockAck session is active.
    pub fn build_pending_ampdu(
        &self,
        out: &mut [u8],
    ) -> Result<(usize, usize), crate::ampdu_tx::AmpduTxError> {
        if !self.ampdu_tx_enabled {
            return Err(crate::ampdu_tx::AmpduTxError::SessionInactive);
        }
        self.tx_ba.build_ampdu_fitting(out)
    }

    /// Returns a shared reference to the STA TX BlockAck session.
    #[must_use]
    pub const fn tx_ba(&self) -> &TxBaSession<STA_BA_WIN> {
        &self.tx_ba
    }

    /// Returns a mutable reference to the STA TX BlockAck session.
    pub fn tx_ba_mut(&mut self) -> &mut TxBaSession<STA_BA_WIN> {
        &mut self.tx_ba
    }

    /// Processes an incoming raw MPDU from the hardware RX ring, decapsulating
    /// any accepted Ethernet-II data frame directly into `eth_out` and returning
    /// `Ok(Some(eth_len))` without intermediate Ethernet staging buffers.
    pub fn handle_rx_mpdu_into(
        &mut self,
        raw_mpdu: &[u8],
        rssi: i8,
        hw_ccmp_decrypted: bool,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        eth_out: &mut [u8],
    ) -> Result<Option<usize>, StaError> {
        // Fast-path Addr1 unicast/multicast filter before full header parsing
        // and stack copy of Addr1/Addr2/Addr3 (IEEE 802.11 Addr1 is bytes 4..10
        // for all valid Control >=10 B and Mgmt/Data >=24 B frames).
        if raw_mpdu.len() < 10 {
            return Ok(None);
        }
        let addr1 = &raw_mpdu[4..10];
        let is_broadcast = (addr1[0] & 0x01) != 0;
        if addr1 != self.sta_mac && !is_broadcast {
            return Ok(None);
        }

        let parsed = match parse_80211_header(raw_mpdu) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };

        if !is_broadcast && matches!(parsed.frame_type, FrameType::Mgmt | FrameType::Data) {
            let is_retry = (raw_mpdu[1] & 0x08) != 0;
            let tid_or_nonqos = if parsed.frame_type == FrameType::Data
                && parsed.subtype == 0x08
                && raw_mpdu.len() >= 26
            {
                raw_mpdu[24] & 0x0F
            } else {
                0xFF
            };
            if self.dup_cache.check_and_insert(
                parsed.addr2,
                tid_or_nonqos,
                parsed.seq_ctrl,
                is_retry,
            ) {
                return Ok(None);
            }
        }

        if let Some(cand) = self.selected_candidate.as_ref() {
            if parsed.addr2 == cand.bssid {
                self.last_rssi = if self.last_rssi == 0 || self.last_rssi == -127 {
                    rssi
                } else {
                    (((i32::from(self.last_rssi) * 3) + i32::from(rssi)) / 4) as i8
                };
            }
        }

        match parsed.frame_type {
            FrameType::Mgmt => {
                self.handle_mgmt_frame(raw_mpdu, &parsed, rssi, now_ms, sink)?;
                Ok(None)
            }
            FrameType::Data => {
                self.handle_data_frame(raw_mpdu, &parsed, hw_ccmp_decrypted, now_ms, sink, eth_out)
            }
            FrameType::Control if parsed.subtype == 0x08 && self.state == StaState::Connected => {
                if let Ok((tid, ssn)) = parse_bar(raw_mpdu) {
                    if self.bssid() == Some(parsed.addr2) {
                        self.rx_ba.on_bar(tid, ssn);
                        return Ok(self.rx_ba.pop_ready(eth_out));
                    }
                }
                Ok(None)
            }
            FrameType::Control if parsed.subtype == 0x09 && self.state == StaState::Connected => {
                if self.tx_ba.is_active() {
                    if let Ok((tid, start_seq, bitmap)) = parse_compressed_block_ack(raw_mpdu) {
                        if self.bssid() == Some(parsed.addr2) && tid == self.tx_ba.tid() {
                            let acked = self.tx_ba.process_block_ack(start_seq, bitmap);
                            self.ba_acks_rx = self.ba_acks_rx.saturating_add(1);
                            self.ba_subframes_acked =
                                self.ba_subframes_acked.saturating_add(acked as u32);
                            if acked > 0 {
                                self.last_tx_or_rx_ms = now_ms;
                                self.last_ack_ms = now_ms;
                            }
                            if !sink.defers_ba_retry() {
                                let mut retry_idx = 0usize;
                                let supported_mask = self.selected_supported_rates_mask();
                                let rate = self.rate_ctrl.current_data_rate_clamped(supported_mask);
                                let tx_crypto = self.data_tx_crypto();
                                while let Some((_seq, len)) =
                                    self.tx_ba.next_retry_frame(retry_idx, &mut self.tx_buf)
                                {
                                    let _ = sink.send_mpdu_with_crypto(
                                        &self.tx_buf[..len],
                                        rate,
                                        true,
                                        tx_crypto,
                                        now_ms,
                                    );
                                    retry_idx += 1;
                                }
                            }
                        }
                    }
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    #[inline]
    pub(crate) fn tx_buf_slice(&self) -> &[u8] {
        &self.tx_buf
    }

    #[inline]
    pub(crate) fn tx_buf_mut(&mut self) -> &mut [u8] {
        &mut self.tx_buf
    }

    #[inline]
    pub(crate) fn begin_staged_eth_tx_tid(
        &mut self,
        tid: u8,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<([u8; 6], u64, u16), StaError> {
        if self.state != StaState::Connected {
            return Err(StaError::NotConnected);
        }
        let bssid = self.bssid().ok_or(StaError::NotConnected)?;
        let (wake_phy, send_pm0) = self.ps.on_tx_wakeup(now_ms);
        if wake_phy {
            sink.on_phy_rx_enable(true);
        }
        if send_pm0 {
            let seq = self.next_seq();
            let mut null_buf = [0u8; 32];
            let len = build_null_data_keepalive(&mut null_buf, bssid, self.sta_mac, seq, false)?;
            let _ = sink.send_mpdu(&null_buf[..len], self.rate_ctrl.mgmt_rate(), true, now_ms);
        }
        if self.active_key_mgmt == WPA_KEY_MGMT_NONE {
            let seq = self.next_tid_seq(tid);
            return Ok((bssid, 0, seq));
        }
        #[cfg(feature = "wapi")]
        if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
            if self.wapi_usk.is_none() {
                return Err(StaError::NotConnected);
            }
            let pn = self.allocate_ptk_tx_pn(now_ms, sink)?;
            let seq = self.next_tid_seq(tid);
            return Ok((bssid, pn, seq));
        }
        if !self.has_ptk() {
            return Err(StaError::NotConnected);
        }
        let pn = self.allocate_ptk_tx_pn(now_ms, sink)?;
        let seq = self.next_tid_seq(tid);
        Ok((bssid, pn, seq))
    }

    fn encode_eth_mpdu_into(
        use_hw_ccmp_tx: bool,
        ptk: Option<&InstalledCipherKey>,
        sta_mac: &[u8; 6],
        (bssid, pn, seq): ([u8; 6], u64, u16),
        tid: u8,
        eth_frame: &[u8],
        out_mpdu: &mut [u8],
    ) -> Result<usize, StaError> {
        let len = match ptk {
            Some(tk) => {
                if use_hw_ccmp_tx {
                    eth_to_80211_data_hw_ccmp_tid(
                        out_mpdu, eth_frame, &bssid, sta_mac, seq, tid, 0, pn,
                    )?
                } else {
                    eth_to_80211_data_tid_with_key(
                        out_mpdu,
                        eth_frame,
                        bssid,
                        seq,
                        tid,
                        Some((tk.expanded(), 0u8, pn)),
                    )?
                }
            }
            None => eth_to_80211_data_tid(out_mpdu, eth_frame, bssid, seq, tid, None)?,
        };
        Ok(len)
    }

    #[cfg(feature = "wapi")]
    fn encode_wapi_eth_mpdu_into(
        usk: &WapiKeyPair,
        (bssid, pn, seq): ([u8; 6], u64, u16),
        tid: u8,
        eth_frame: &[u8],
        out_mpdu: &mut [u8],
    ) -> Result<usize, StaError> {
        if eth_frame.len() < 14 {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let plain_mpdu_len = eth_to_80211_data_tid(out_mpdu, eth_frame, bssid, seq, tid, None)?;
        let is_qos = ((out_mpdu[0] >> 4) & 0x0F) == 0x08;
        let hdr_len = if is_qos { 26 } else { 24 };
        if plain_mpdu_len < hdr_len + 8 {
            let zlen = plain_mpdu_len.min(out_mpdu.len());
            volatile_zeroize(&mut out_mpdu[..zlen]);
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        // Set Protected Frame bit (FC1 bit 6 = 0x40) for WPI-SMS4 data MPDU.
        out_mpdu[1] |= 0x40;
        let mut aad = [0u8; 26];
        aad[..hdr_len].copy_from_slice(&out_mpdu[..hdr_len]);
        // Mask Retry bit (0x08) so fallback retransmissions preserve the MIC.
        aad[1] &= !0x08;
        let mut pn16 = [0u8; 16];
        pn16[..8].copy_from_slice(&pn.to_le_bytes());
        let plain_body_len = plain_mpdu_len - hdr_len;
        let mut plain_buf = [0u8; 1536];
        if plain_body_len > plain_buf.len() {
            let zlen = plain_mpdu_len.min(out_mpdu.len());
            volatile_zeroize(&mut out_mpdu[..zlen]);
            return Err(StaError::BufferTooSmall);
        }
        plain_buf[..plain_body_len].copy_from_slice(&out_mpdu[hdr_len..plain_mpdu_len]);
        let enc_res = wpi_sms4_encrypt(
            &usk.enc_key,
            &usk.mic_key,
            usk.key_idx,
            &pn16,
            &aad[..hdr_len],
            &plain_buf[..plain_body_len],
            &mut out_mpdu[hdr_len..],
        );
        volatile_zeroize(&mut plain_buf[..plain_body_len]);
        match enc_res {
            Ok(enc_len) => Ok(hdr_len + enc_len),
            Err(_) => {
                volatile_zeroize(&mut out_mpdu[..]);
                Err(StaError::BufferTooSmall)
            }
        }
    }

    fn has_ptk(&self) -> bool {
        self.ptk.is_some() || self.ptk_gcmp256.is_some()
    }

    fn clear_gcmp256_keys(&mut self) {
        if let Some(ref mut tk) = self.ptk_gcmp256 {
            volatile_zeroize(tk);
        }
        self.ptk_gcmp256 = None;
        for slot in &mut self.gtk_gcmp256 {
            if let Some(ref mut gtk) = slot {
                volatile_zeroize(gtk);
            }
            *slot = None;
        }
    }

    fn encode_gcmp256_eth_mpdu_into(
        tk: &[u8; 32],
        sta_mac: &[u8; 6],
        (bssid, pn, seq): ([u8; 6], u64, u16),
        tid: u8,
        eth_frame: &[u8],
        out_mpdu: &mut [u8],
    ) -> Result<usize, StaError> {
        let mut plain_mpdu = [0u8; 1600];
        let plain_len = eth_to_80211_data_tid(&mut plain_mpdu, eth_frame, bssid, seq, tid, None)?;
        let is_qos = ((plain_mpdu[0] >> 4) & 0x0F) == 0x08;
        let hdr_len = if is_qos { 26 } else { 24 };
        if plain_len < hdr_len + 8 {
            let zlen = plain_len.min(plain_mpdu.len());
            volatile_zeroize(&mut plain_mpdu[..zlen]);
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let mut hdr = [0u8; 26];
        hdr[..hdr_len].copy_from_slice(&plain_mpdu[..hdr_len]);
        let _ = sta_mac;
        let res = gcmp_encrypt_mpdu(
            tk,
            0,
            pn,
            &hdr[..hdr_len],
            &plain_mpdu[hdr_len..plain_len],
            out_mpdu,
        )
        .map_err(|_| StaError::BufferTooSmall);
        volatile_zeroize(&mut plain_mpdu[..plain_len]);
        res
    }

    #[inline]
    pub(crate) fn encode_staged_eth_mpdu_tid(
        &self,
        eth_len: usize,
        tid: u8,
        bssid: [u8; 6],
        pn: u64,
        seq: u16,
        out_mpdu: &mut [u8],
    ) -> Result<usize, StaError> {
        let eth_frame = self.tx_buf.get(..eth_len).ok_or(StaError::BufferTooSmall)?;
        self.encode_eth_mpdu_slice_tid(eth_frame, tid, bssid, pn, seq, out_mpdu)
    }

    #[inline]
    pub(crate) fn encode_eth_mpdu_slice_tid(
        &self,
        eth_frame: &[u8],
        tid: u8,
        bssid: [u8; 6],
        pn: u64,
        seq: u16,
        out_mpdu: &mut [u8],
    ) -> Result<usize, StaError> {
        #[cfg(feature = "wapi")]
        if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
            let usk = self.wapi_usk.as_ref().ok_or(StaError::NotConnected)?;
            return Self::encode_wapi_eth_mpdu_into(
                usk,
                (bssid, pn, seq),
                tid,
                eth_frame,
                out_mpdu,
            );
        }
        if self.active_key_mgmt != WPA_KEY_MGMT_NONE && !self.has_ptk() {
            return Err(StaError::NotConnected);
        }
        if let Some(ref tk) = self.ptk_gcmp256 {
            return Self::encode_gcmp256_eth_mpdu_into(
                tk,
                &self.sta_mac,
                (bssid, pn, seq),
                tid,
                eth_frame,
                out_mpdu,
            );
        }
        Self::encode_eth_mpdu_into(
            self.use_hw_ccmp_tx,
            self.ptk.as_ref(),
            &self.sta_mac,
            (bssid, pn, seq),
            tid,
            eth_frame,
            out_mpdu,
        )
    }

    pub(crate) fn record_eth_tx_sample(&mut self, rate: WifiPhyRate, ok: bool) {
        self.rate_ctrl.record_minstrel_sample(rate, ok);
        if !ok {
            let supported_mask = self.selected_supported_rates_mask();
            self.rate_ctrl
                .step_down_if_ewma_low_for_active(rate, supported_mask);
        }
    }

    pub(crate) fn record_eth_tx_outcome(&mut self, ok: bool, used_fallback: bool, now_ms: u64) {
        self.record_eth_tx_outcome_ext(ok, used_fallback, false, now_ms);
    }

    pub(crate) fn record_eth_tx_outcome_ext(
        &mut self,
        ok: bool,
        used_fallback: bool,
        same_rate_retried: bool,
        now_ms: u64,
    ) {
        if ok {
            if used_fallback {
                self.data_tx_fallback_ok = self.data_tx_fallback_ok.saturating_add(1);
                self.rate_ctrl.on_tx_failure();
            } else if same_rate_retried {
                // Collision-recovered primary attempt must not advance rate upward.
                self.data_tx_primary_ok = self.data_tx_primary_ok.saturating_add(1);
                self.rate_ctrl.dampen_success_streak();
            } else {
                self.data_tx_primary_ok = self.data_tx_primary_ok.saturating_add(1);
                let supported_mask = self.selected_supported_rates_mask();
                self.rate_ctrl.on_tx_success_with_probe(supported_mask);
            }
            self.last_tx_or_rx_ms = now_ms;
            self.last_ack_ms = now_ms;
        } else {
            self.rate_ctrl.on_tx_failure();
        }
    }

    /// Encapsulates and transmits an Ethernet-II frame over the Wi-Fi link.
    pub fn transmit_eth(
        &mut self,
        eth_frame: &[u8],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        let tid = classify_eth_wmm_tid(eth_frame);
        let (bssid, pn, seq) = self.begin_staged_eth_tx_tid(tid, now_ms, sink)?;
        let tx_crypto = self.data_tx_crypto();
        let len = if let Some(ref tk) = self.ptk_gcmp256 {
            Self::encode_gcmp256_eth_mpdu_into(
                tk,
                &self.sta_mac,
                (bssid, pn, seq),
                tid,
                eth_frame,
                &mut self.tx_buf,
            )?
        } else {
            #[cfg(feature = "wapi")]
            if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
                let usk = self.wapi_usk.as_ref().ok_or(StaError::NotConnected)?;
                Self::encode_wapi_eth_mpdu_into(
                    usk,
                    (bssid, pn, seq),
                    tid,
                    eth_frame,
                    &mut self.tx_buf,
                )?
            } else {
                Self::encode_eth_mpdu_into(
                    self.use_hw_ccmp_tx,
                    self.ptk.as_ref(),
                    &self.sta_mac,
                    (bssid, pn, seq),
                    tid,
                    eth_frame,
                    &mut self.tx_buf,
                )?
            }
            #[cfg(not(feature = "wapi"))]
            Self::encode_eth_mpdu_into(
                self.use_hw_ccmp_tx,
                self.ptk.as_ref(),
                &self.sta_mac,
                (bssid, pn, seq),
                tid,
                eth_frame,
                &mut self.tx_buf,
            )?
        };
        let supported_mask = self.selected_supported_rates_mask();
        let mut rate = self.rate_ctrl.current_data_rate_clamped(supported_mask);
        let mut used_fallback = false;
        let mut same_rate_retried = false;
        let res;
        loop {
            match sink.send_mpdu_with_crypto(&self.tx_buf[..len], rate, true, tx_crypto, now_ms) {
                Ok(()) => {
                    self.rate_ctrl.record_minstrel_sample(rate, true);
                    res = Ok(());
                    break;
                }
                Err(e @ StaError::Hardware(LmacError::TxDrainFailed | LmacError::TxBusy)) => {
                    res = Err(e);
                    break;
                }
                Err(e) => {
                    self.rate_ctrl.record_minstrel_sample(rate, false);
                    if !same_rate_retried {
                        if let Some(fc1) = self.tx_buf.get_mut(1) {
                            *fc1 |= 0x08;
                        }
                        same_rate_retried = true;
                        continue;
                    }
                    let Some(next_rate) = next_sta_data_fallback_rate_clamped(rate, supported_mask)
                    else {
                        res = Err(e);
                        break;
                    };
                    // Set 802.11 Retry bit (FC1 bit 3) on fallback retransmission;
                    // FC Retry is masked in CCMP AAD so the MIC remains valid.
                    if let Some(fc1) = self.tx_buf.get_mut(1) {
                        *fc1 |= 0x08;
                    }
                    used_fallback = true;
                    rate = next_rate;
                }
            }
        }
        if !matches!(res, Err(StaError::Hardware(LmacError::TxBusy))) {
            self.record_eth_tx_outcome_ext(res.is_ok(), used_fallback, same_rate_retried, now_ms);
        }
        res
    }

    fn allocate_ptk_tx_pn(
        &mut self,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<u64, StaError> {
        if self.ptk_tx_pn >= MAX_CCMP_PN {
            let _ = self.handle_disconnection(now_ms, sink);
            return Err(StaError::Frame(FrameError::InvalidPacketNumber));
        }
        self.ptk_tx_pn += 1;
        Ok(self.ptk_tx_pn)
    }

    fn build_scan_order(&mut self) {
        let max_ch = self
            .country
            .max_channel()
            .min(crate::phy_bridge::phy_regulatory_domain().max_channel());
        let mut len = 0usize;
        if let Some(last_ch) = self.last_connected_channel {
            if (1..=max_ch).contains(&last_ch) {
                self.scan_order[len] = last_ch;
                len += 1;
            }
        }
        let mut ch = 1u8;
        while ch <= max_ch {
            if self.last_connected_channel != Some(ch) {
                self.scan_order[len] = ch;
                len += 1;
            }
            ch += 1;
        }
        self.scan_order_len = len;
        self.scan_order_idx = 0;
    }

    const fn scan_early_complete(&self) -> bool {
        self.early_scan_exit && self.candidate_count > 0
    }

    /// Plans repeat visits of the close candidates' channels, one time for each
    /// scan. Returns `false` if the first sweep already gave a clear choice.
    fn begin_scan_refine(&mut self) -> bool {
        if self.scan_refining || self.early_scan_exit {
            return false;
        }
        let found = &self.candidates[..self.candidate_count];
        let Some(best) = found.iter().map(|c| c.score).max() else {
            return false;
        };
        let floor = best.saturating_sub(SCAN_REFINE_MARGIN_DB);
        let mut channels = [0u8; SCAN_REFINE_MAX_CHANNELS];
        let mut channel_count = 0usize;
        let mut close = 0usize;
        for c in found.iter().filter(|c| c.score >= floor) {
            close += 1;
            if channel_count < channels.len() && !channels[..channel_count].contains(&c.channel) {
                channels[channel_count] = c.channel;
                channel_count += 1;
            }
        }
        if close < 2 {
            return false;
        }
        let mut len = 0usize;
        for _ in 0..SCAN_REFINE_PASSES {
            for &ch in &channels[..channel_count] {
                self.scan_order[len] = ch;
                len += 1;
            }
        }
        self.scan_order_len = len;
        self.scan_order_idx = 0;
        self.scan_refining = true;
        true
    }

    const fn next_backoff_ms(current: u64) -> u64 {
        if current == 0 {
            RECONNECT_BACKOFF_STEP_MS
        } else {
            let doubled = current.saturating_mul(2);
            if doubled > MAX_BACKOFF_MS {
                MAX_BACKOFF_MS
            } else {
                doubled
            }
        }
    }

    fn start_scan(&mut self, now_ms: u64, sink: &mut dyn StaTxSink) -> Result<(), StaError> {
        self.candidate_count = 0;
        self.selected_candidate = None;
        self.reset_crypto_and_keys();
        self.wpa.reset();
        self.active_key_mgmt = WPA_KEY_MGMT_PSK;
        self.rate_ctrl.set_ht_capable(false, 0);
        self.last_beacon_ms = 0;
        self.last_ack_ms = 0;
        self.last_beacon_probe_ms = 0;
        self.consecutive_keepalive_failures = 0;
        self.build_scan_order();
        let first_ch = self.scan_order[0];
        self.current_scan_channel = first_ch;
        self.channel_dwell_start_ms = now_ms;
        self.scan_second_probe_sent = false;
        self.scan_refining = false;
        self.state = StaState::Scanning;
        self.state_entered_ms = now_ms;

        sink.on_scan_rx_policy()?;
        sink.on_channel_switch(first_ch)?;

        if !self.country.is_passive_channel(first_ch) {
            let seq = self.next_seq();
            let len = build_probe_req(
                &mut self.tx_buf,
                self.sta_mac,
                Some(self.config.ssid_bytes()),
                seq,
            )?;
            // Broadcast ProbeReq timeout on channel 1 is non-fatal; stay in Scanning for beacons.
            if let Err(e) = sink.send_mpdu(
                &self.tx_buf[..len],
                self.rate_ctrl.mgmt_rate(),
                false,
                now_ms,
            ) {
                if !matches!(e, StaError::Hardware(LmacError::TxTimeout)) {
                    return Err(e);
                }
            }
        }
        self.last_tx_or_rx_ms = now_ms;
        Ok(())
    }

    fn finish_scan_sweep(&mut self, now_ms: u64, sink: &mut dyn StaTxSink) -> Result<(), StaError> {
        if self.candidate_count == 0 {
            self.state = StaState::Disconnected;
            self.reconnect_due_ms = now_ms.saturating_add(self.backoff_ms);
            self.backoff_ms = Self::next_backoff_ms(self.backoff_ms);
            return Err(StaError::NoSuitableAp);
        }

        let mut best_idx = 0;
        let mut best_score = self.candidates[0].score;
        let mut i = 1;
        while i < self.candidate_count {
            if self.candidates[i].score > best_score {
                best_score = self.candidates[i].score;
                best_idx = i;
            }
            i += 1;
        }

        let candidate = self.candidates[best_idx];

        if !candidate.privacy && candidate.proto == 0 {
            if self.config.passphrase_len != 0 || !self.config.auth_threshold.allows_open() {
                self.record_bssid_failure(candidate.bssid);
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(StaError::InvalidConfig);
            }
            self.active_key_mgmt = WPA_KEY_MGMT_NONE;
            let seq = self.next_seq();
            let len = build_open_auth_req(&mut self.tx_buf, candidate.bssid, self.sta_mac, seq)?;
            if let Err(e) = sink
                .on_channel_switch(candidate.channel)
                .and_then(|()| sink.on_associated_bssid(candidate.bssid))
                .and_then(|()| {
                    sink.send_mpdu(
                        &self.tx_buf[..len],
                        self.rate_ctrl.mgmt_rate(),
                        true,
                        now_ms,
                    )
                })
            {
                self.record_bssid_failure(candidate.bssid);
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(e);
            }
            self.selected_candidate = Some(candidate);
            self.current_channel = candidate.channel;
            self.last_rssi = candidate.rssi;
            self.assoc_ie_len = 0;
            self.state = StaState::AuthWait;
            self.state_entered_ms = now_ms;
            self.last_mgmt_tx_ms = now_ms;
            self.last_tx_or_rx_ms = now_ms;
            return Ok(());
        }

        let rsn_data = parse_rsn_ie(&candidate.ap_ie[..candidate.ap_ie_len]).ok();
        let ap_akms = rsn_data.map_or(WPA_KEY_MGMT_PSK, |d| d.key_mgmt);
        let eap_enabled = {
            #[cfg(feature = "enterprise-eap")]
            {
                self.eap_client.is_some()
            }
            #[cfg(not(feature = "enterprise-eap"))]
            {
                false
            }
        };
        let selected_akm = if eap_enabled
            && (ap_akms & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0
            && rsn_data.is_some_and(|d| {
                (d.pairwise_cipher & WPA_CIPHER_GCMP_256) != 0
                    && d.group_cipher == WPA_CIPHER_GCMP_256
                    && d.mgmt_group_cipher == WPA_CIPHER_AES_GMAC_256
            })
            && self
                .config
                .auth_threshold
                .allows_rsn(WPA_KEY_MGMT_IEEE8021X_SUITE_B_192, WPA_CIPHER_GCMP_256)
        {
            WPA_KEY_MGMT_IEEE8021X_SUITE_B_192
        } else if eap_enabled
            && (ap_akms & WPA_KEY_MGMT_IEEE8021X_SHA256) != 0
            && self
                .config
                .auth_threshold
                .allows_rsn(WPA_KEY_MGMT_IEEE8021X_SHA256, WPA_CIPHER_CCMP)
        {
            WPA_KEY_MGMT_IEEE8021X_SHA256
        } else if eap_enabled
            && (ap_akms & WPA_KEY_MGMT_IEEE8021X) != 0
            && self
                .config
                .auth_threshold
                .allows_rsn(WPA_KEY_MGMT_IEEE8021X, WPA_CIPHER_CCMP)
        {
            WPA_KEY_MGMT_IEEE8021X
        } else if self.config.passphrase_len == 0
            && (ap_akms & WPA_KEY_MGMT_OWE) != 0
            && self
                .config
                .auth_threshold
                .allows_rsn(WPA_KEY_MGMT_OWE, WPA_CIPHER_CCMP)
        {
            WPA_KEY_MGMT_OWE
        } else if self.config.passphrase_len > 0
            && (ap_akms & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE)) != 0
            && self.config.auth_threshold.allows_rsn(
                ap_akms & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE),
                WPA_CIPHER_CCMP,
            )
        {
            if (ap_akms & WPA_KEY_MGMT_FT_SAE) != 0 {
                WPA_KEY_MGMT_FT_SAE
            } else {
                WPA_KEY_MGMT_SAE
            }
        } else if self.config.passphrase_len > 0
            && (ap_akms & (WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_PSK_SHA256)) != 0
            && self.config.auth_threshold.allows_rsn(
                ap_akms & (WPA_KEY_MGMT_PSK | WPA_KEY_MGMT_FT_PSK | WPA_KEY_MGMT_PSK_SHA256),
                WPA_CIPHER_CCMP,
            )
        {
            if (ap_akms & WPA_KEY_MGMT_FT_PSK) != 0 {
                WPA_KEY_MGMT_FT_PSK
            } else if (ap_akms & WPA_KEY_MGMT_PSK_SHA256) != 0
                && (self.config.pmf != PmfConfig::Disabled || (ap_akms & WPA_KEY_MGMT_PSK) == 0)
            {
                WPA_KEY_MGMT_PSK_SHA256
            } else {
                WPA_KEY_MGMT_PSK
            }
        } else {
            self.record_bssid_failure(candidate.bssid);
            let _ = self.handle_disconnection(now_ms, sink);
            return Err(StaError::InvalidConfig);
        };
        let required_pairwise = if selected_akm == WPA_KEY_MGMT_IEEE8021X_SUITE_B_192 {
            WPA_CIPHER_GCMP_256
        } else {
            WPA_CIPHER_CCMP
        };
        if !self
            .config
            .auth_threshold
            .allows_rsn(selected_akm, required_pairwise)
        {
            self.record_bssid_failure(candidate.bssid);
            let _ = self.handle_disconnection(now_ms, sink);
            return Err(StaError::InvalidConfig);
        }
        self.active_key_mgmt = selected_akm;
        self.ft_ctx.zeroize();
        self.ft_ctx = FtKeyContext::empty();
        self.ft_mdid = if selected_akm == WPA_KEY_MGMT_FT_PSK || selected_akm == WPA_KEY_MGMT_FT_SAE
        {
            candidate.mdid
        } else {
            None
        };

        if selected_akm == WPA_KEY_MGMT_SAE || selected_akm == WPA_KEY_MGMT_FT_SAE {
            let use_h2e = candidate.has_h2e;
            let pwe_res = if use_h2e {
                derive_pwe_h2e(
                    self.config.ssid_bytes(),
                    self.config.passphrase_bytes(),
                    None,
                    &self.sta_mac,
                    &candidate.bssid,
                )
            } else {
                derive_pwe_hp(
                    &self.sta_mac,
                    &candidate.bssid,
                    self.config.passphrase_bytes(),
                )
            };
            let pwe = match pwe_res {
                Ok(p) => p,
                Err(_) => {
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::InvalidConfig);
                }
            };
            let mut sae = SaeState::new(pwe);
            let mut rand_seed = match Self::hw_random_bytes_32(sink) {
                Ok(s) => s,
                Err(e) => {
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(e);
                }
            };
            let mut mask_seed = match Self::hw_random_bytes_32(sink) {
                Ok(s) => s,
                Err(e) => {
                    volatile_zeroize(&mut rand_seed);
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(e);
                }
            };
            let commit_res = sae.build_commit(&rand_seed, &mask_seed);
            volatile_zeroize(&mut rand_seed);
            volatile_zeroize(&mut mask_seed);
            let Ok(commit) = commit_res else {
                self.record_bssid_failure(candidate.bssid);
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(StaError::InvalidConfig);
            };
            let seq = self.next_seq();
            let status = if use_h2e { 126 } else { 0 };
            let len = build_sae_commit_frame(
                &mut self.tx_buf,
                candidate.bssid,
                self.sta_mac,
                candidate.bssid,
                seq,
                status,
                None,
                &commit,
            )?;
            if let Err(e) = sink
                .on_channel_switch(candidate.channel)
                .and_then(|()| sink.on_associated_bssid(candidate.bssid))
                .and_then(|()| {
                    sink.send_mpdu(
                        &self.tx_buf[..len],
                        self.rate_ctrl.mgmt_rate(),
                        true,
                        now_ms,
                    )
                })
            {
                self.record_bssid_failure(candidate.bssid);
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(e);
            }
            self.sae = Some(sae);
            self.sae_commit_cached = Some(commit);
            self.selected_candidate = Some(candidate);
            self.current_channel = candidate.channel;
            self.last_rssi = candidate.rssi;
            self.state = StaState::SaeCommitWait;
            self.state_entered_ms = now_ms;
            self.last_mgmt_tx_ms = now_ms;
            self.last_tx_or_rx_ms = now_ms;
            return Ok(());
        }

        let (mgmt_group_supp, rsn_caps) = self.pmf_params_for_akm(selected_akm);
        let (mut assoc_ie, mut assoc_ie_len) = if selected_akm == WPA_KEY_MGMT_OWE {
            let mut seed = match Self::hw_random_bytes_32(sink) {
                Ok(s) => s,
                Err(e) => {
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(e);
                }
            };
            let owe_res = OweState::generate(&seed);
            volatile_zeroize(&mut seed);
            let owe = match owe_res {
                Ok(o) => o,
                Err(_) => {
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::InvalidConfig);
                }
            };
            let connect_res = self.wpa.start_connect_with_pmk(
                self.sta_mac,
                candidate.bssid,
                None,
                &candidate.ap_ie[..candidate.ap_ie_len],
                candidate.proto,
                WPA_CIPHER_CCMP,
                candidate.group_cipher,
                WPA_KEY_MGMT_OWE,
                mgmt_group_supp,
                rsn_caps,
            );
            let (mut ie, mut ie_len) = match connect_res {
                Ok(res) => res,
                Err(e) => {
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::Handshake(e));
                }
            };
            let dh_len =
                match build_owe_dh_ie(SAE_GROUP_P256, owe.public_key_x(), &mut ie[ie_len..]) {
                    Ok(len) => len,
                    Err(_) => {
                        self.record_bssid_failure(candidate.bssid);
                        let _ = self.handle_disconnection(now_ms, sink);
                        return Err(StaError::InvalidConfig);
                    }
                };
            ie_len += dh_len;
            self.owe = Some(owe);
            (ie, ie_len)
        } else if matches!(
            selected_akm,
            WPA_KEY_MGMT_IEEE8021X
                | WPA_KEY_MGMT_IEEE8021X_SHA256
                | WPA_KEY_MGMT_IEEE8021X_SUITE_B_192
        ) {
            #[cfg(feature = "enterprise-eap")]
            {
                self.eap_authenticated = false;
                if let Some(ref mut eap) = self.eap_client {
                    eap.reset();
                }
            }
            let pairwise_cipher = if selected_akm == WPA_KEY_MGMT_IEEE8021X_SUITE_B_192 {
                WPA_CIPHER_GCMP_256
            } else {
                WPA_CIPHER_CCMP
            };
            let connect_res = self.wpa.start_connect_with_pmk(
                self.sta_mac,
                candidate.bssid,
                None,
                &candidate.ap_ie[..candidate.ap_ie_len],
                candidate.proto,
                pairwise_cipher,
                candidate.group_cipher,
                selected_akm,
                mgmt_group_supp,
                rsn_caps,
            );
            match connect_res {
                Ok(res) => res,
                Err(e) => {
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::Handshake(e));
                }
            }
        } else {
            // Perform fallible PMK derivation, WPA handshake setup, and Auth frame
            // construction BEFORE mutating FSM candidate state or hardware filters.
            if let Err(e) = self.ensure_cached_pmk() {
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(e);
            }

            match self.wpa.start_connect(
                self.sta_mac,
                candidate.bssid,
                self.config.ssid_bytes(),
                &self.cached_pmk_hex,
                &candidate.ap_ie[..candidate.ap_ie_len],
                candidate.proto,
                WPA_CIPHER_CCMP,
                candidate.group_cipher,
                selected_akm,
                mgmt_group_supp,
                rsn_caps,
            ) {
                Ok(res) => res,
                Err(e) => {
                    self.record_bssid_failure(candidate.bssid);
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::Handshake(e));
                }
            }
        };
        let _ = (&mut assoc_ie, &mut assoc_ie_len);

        let seq = self.next_seq();
        let len = match build_open_auth_req(&mut self.tx_buf, candidate.bssid, self.sta_mac, seq) {
            Ok(l) => l,
            Err(e) => {
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(StaError::Frame(e));
            }
        };

        if let Err(e) = sink
            .on_channel_switch(candidate.channel)
            .and_then(|()| sink.on_associated_bssid(candidate.bssid))
        {
            self.record_bssid_failure(candidate.bssid);
            let _ = self.handle_disconnection(now_ms, sink);
            return Err(e);
        }

        let initial_tx_ok = match sink.send_mpdu(
            &self.tx_buf[..len],
            self.rate_ctrl.mgmt_rate(),
            true,
            now_ms,
        ) {
            Ok(()) => true,
            Err(StaError::Hardware(LmacError::TxTimeout | LmacError::TxAckFailed(_))) => false,
            Err(e) => {
                self.record_bssid_failure(candidate.bssid);
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(e);
            }
        };

        self.selected_candidate = Some(candidate);
        self.current_channel = candidate.channel;
        self.last_rssi = candidate.rssi;
        self.assoc_ie = assoc_ie;
        self.assoc_ie_len = assoc_ie_len;
        self.state = StaState::AuthWait;
        self.state_entered_ms = now_ms;
        // On a transient initial TX failure, arm immediate retry on the next retry tick.
        self.last_mgmt_tx_ms = if initial_tx_ok {
            now_ms
        } else {
            now_ms.saturating_sub(MGMT_RETRY_INTERVAL_MS)
        };
        self.last_tx_or_rx_ms = now_ms;
        Ok(())
    }

    // DEVIATION R4-2: 802.11 STA management frame dispatcher exceeds 60 lines across subtype arms. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in sta_fsm.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R8-8: Optional enterprise-eap and wps-dpp Cargo feature gates remain inside management frame dispatch. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-6: StaTxSink trait object parameter preserves existing zero-recursion hardware/mock TX sink boundary. Approved by Jose Molina on 2026-12-14.
    fn handle_mgmt_frame(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        rssi: i8,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        if raw_mpdu.len() < 24 {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        match parsed.subtype {
            8 | 5 => {
                if self.state == StaState::Scanning {
                    self.record_scan_beacon(raw_mpdu, rssi);
                } else if parsed.subtype == 8
                    && matches!(self.state, StaState::FourWayWait | StaState::Connected)
                {
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        if parsed.addr2 == bssid {
                            self.last_beacon_ms = now_ms.max(1);
                            // The AP can change its WMM parameters at any time.
                            if let Some(edca) = raw_mpdu.get(36..).and_then(parse_wmm_be_edca) {
                                self.be_edca = edca;
                            }
                            if let Some(csa) = find_csa_ie_in_beacon(raw_mpdu) {
                                self.pending_ap_csa = Some((csa.new_channel, csa.count));
                                if let Some(new_ch) = self.csa_state.arm(csa) {
                                    self.current_channel = new_ch;
                                    self.last_connected_channel = Some(new_ch);
                                    sink.on_channel_switch(new_ch)?;
                                }
                            } else if let Some(new_ch) = self.csa_state.on_beacon_tick() {
                                self.current_channel = new_ch;
                                self.last_connected_channel = Some(new_ch);
                                sink.on_channel_switch(new_ch)?;
                            }
                            if self.state == StaState::Connected
                                && self.ps.mode() != PowerSaveMode::None
                                && self.aid != 0
                                && raw_mpdu.len() > 36
                            {
                                let beacon_tsf_us = u64::from_le_bytes([
                                    raw_mpdu[24],
                                    raw_mpdu[25],
                                    raw_mpdu[26],
                                    raw_mpdu[27],
                                    raw_mpdu[28],
                                    raw_mpdu[29],
                                    raw_mpdu[30],
                                    raw_mpdu[31],
                                ]);
                                let beacon_interval_tu =
                                    u16::from_le_bytes([raw_mpdu[32], raw_mpdu[33]]);
                                if let Some(tim) = parse_tim_ie(&raw_mpdu[36..], self.aid) {
                                    let action = self.ps.on_beacon_tim(
                                        tim,
                                        beacon_tsf_us,
                                        beacon_interval_tu,
                                        now_ms,
                                    );
                                    self.execute_sleep_action(action, now_ms, sink)?;
                                }
                            }
                        }
                    }
                }
            }
            11 => {
                // Auth Response is unicast-only to our STA MAC.
                if parsed.addr1 == self.sta_mac {
                    if self.state == StaState::FtAuthWait {
                        if let Some(target) = self.ft_target_bssid {
                            if parsed.addr2 == target {
                                if let Some(resp) = parse_ft_auth_resp(raw_mpdu) {
                                    if resp.status == 0 {
                                        let Some((expected_mdid, ft_capab)) = self.ft_mdid else {
                                            self.handle_disconnection(now_ms, sink)?;
                                            return Ok(());
                                        };
                                        if resp.mdid != expected_mdid
                                            || !ct_eq(&resp.snonce, &self.ft_snonce)
                                        {
                                            self.handle_disconnection(now_ms, sink)?;
                                            return Ok(());
                                        }
                                        let r1kh = resp.r1kh_id.unwrap_or(target);
                                        let Ok(mut ptk_ft) = self.ft_ctx.derive_target_ptk(
                                            r1kh,
                                            self.sta_mac,
                                            &self.ft_snonce,
                                            &resp.anonce,
                                            target,
                                        ) else {
                                            self.handle_disconnection(now_ms, sink)?;
                                            return Ok(());
                                        };
                                        let current_ap =
                                            self.selected_candidate.map_or(target, |c| c.bssid);
                                        let (mgmt_group_supp, rsn_caps) =
                                            self.pmf_params_for_akm(self.active_key_mgmt);
                                        let mut rsn_buf = [0u8; 32];
                                        let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
                                            WPA_PROTO_RSN,
                                            WPA_CIPHER_CCMP,
                                            WPA_CIPHER_CCMP,
                                            self.active_key_mgmt,
                                            rsn_caps,
                                            mgmt_group_supp,
                                            &mut rsn_buf,
                                        )
                                        .unwrap_or(0);
                                        let seq = self.next_seq();
                                        let r0kh_slice = resp.r0kh_id.or_else(|| {
                                            (self.ft_ctx.r0kh_id_len > 0).then_some(
                                                &self.ft_ctx.r0kh_id[..self.ft_ctx.r0kh_id_len],
                                            )
                                        });
                                        let len = match build_ft_reassoc_req(
                                            &mut self.tx_buf,
                                            target,
                                            current_ap,
                                            self.sta_mac,
                                            self.config.ssid_bytes(),
                                            &rsn_buf[..rsn_len],
                                            (resp.mdid, ft_capab),
                                            (
                                                &resp.anonce,
                                                &self.ft_snonce,
                                                Some(&r1kh),
                                                r0kh_slice,
                                            ),
                                            &ptk_ft.kck,
                                            seq,
                                        ) {
                                            Ok(l) => l,
                                            Err(e) => {
                                                ptk_ft.zeroize();
                                                // Secondary disconnect cleanup failure must not mask the primary frame build error.
                                                let _ = self.handle_disconnection(now_ms, sink);
                                                return Err(StaError::Frame(e));
                                            }
                                        };
                                        if let Err(e) = sink.send_mpdu(
                                            &self.tx_buf[..len],
                                            self.rate_ctrl.mgmt_rate(),
                                            true,
                                            now_ms,
                                        ) {
                                            ptk_ft.zeroize();
                                            // Secondary disconnect cleanup failure must not mask the primary TX error.
                                            let _ = self.handle_disconnection(now_ms, sink);
                                            return Err(e);
                                        }
                                        if let Some(ref mut prev) = self.ft_pending_ptk {
                                            prev.zeroize();
                                        }
                                        self.ft_anonce = resp.anonce;
                                        self.ft_pending_ptk = Some(ptk_ft);
                                        self.state = StaState::ReassocWait;
                                        self.state_entered_ms = now_ms;
                                        self.last_mgmt_tx_ms = now_ms;
                                        self.last_tx_or_rx_ms = now_ms;
                                    } else {
                                        self.handle_disconnection(now_ms, sink)?;
                                    }
                                }
                            }
                        }
                    } else if let Some(cand) = self.selected_candidate {
                        if parsed.addr2 == cand.bssid {
                            if self.state == StaState::AuthWait {
                                let (auth_seq_num, status) = parse_auth_resp(raw_mpdu)?;
                                if auth_seq_num == 2 && status == 0 {
                                    let len = match self.build_assoc_req_for(&cand) {
                                        Ok(l) => l,
                                        Err(e) => {
                                            // Secondary disconnect cleanup failure must not mask the primary frame build error.
                                            let _ = self.handle_disconnection(now_ms, sink);
                                            return Err(StaError::Frame(e));
                                        }
                                    };
                                    let assoc_tx_ok = match sink.send_mpdu(
                                        &self.tx_buf[..len],
                                        self.rate_ctrl.mgmt_rate(),
                                        true,
                                        now_ms,
                                    ) {
                                        Ok(()) => true,
                                        Err(StaError::Hardware(
                                            LmacError::TxTimeout | LmacError::TxAckFailed(_),
                                        )) => false,
                                        Err(e) => {
                                            // Secondary disconnect cleanup failure must not mask the primary TX error.
                                            let _ = self.handle_disconnection(now_ms, sink);
                                            return Err(e);
                                        }
                                    };
                                    self.state = StaState::AssocWait;
                                    self.state_entered_ms = now_ms;
                                    self.last_mgmt_tx_ms = if assoc_tx_ok {
                                        now_ms
                                    } else {
                                        now_ms.saturating_sub(MGMT_RETRY_INTERVAL_MS)
                                    };
                                    self.last_tx_or_rx_ms = now_ms;
                                } else {
                                    self.handle_disconnection(now_ms, sink)?;
                                }
                            } else if self.state == StaState::SaeCommitWait {
                                let (alg, auth_seq, status, body) = parse_auth_frame(raw_mpdu)?;
                                if alg != 3 || auth_seq != 1 {
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                }
                                if status == SAE_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED {
                                    if body.len() < 2 {
                                        self.handle_disconnection(now_ms, sink)?;
                                        return Ok(());
                                    }
                                    let group = u16::from_le_bytes([body[0], body[1]]);
                                    let token = &body[2..];
                                    if group != SAE_GROUP_P256 || token.is_empty() {
                                        self.handle_disconnection(now_ms, sink)?;
                                        return Ok(());
                                    }
                                    if let Some(commit) = self.sae_commit_cached {
                                        let seq = self.next_seq();
                                        let use_h2e = cand.has_h2e;
                                        let st = if use_h2e { 126 } else { 0 };
                                        let len = match build_sae_commit_frame(
                                            &mut self.tx_buf,
                                            cand.bssid,
                                            self.sta_mac,
                                            cand.bssid,
                                            seq,
                                            st,
                                            Some(token),
                                            &commit,
                                        ) {
                                            Ok(l) => l,
                                            Err(e) => {
                                                // Secondary disconnect cleanup failure must not mask the primary frame build error.
                                                let _ = self.handle_disconnection(now_ms, sink);
                                                return Err(StaError::Frame(e));
                                            }
                                        };
                                        if let Err(e) = sink.send_mpdu(
                                            &self.tx_buf[..len],
                                            self.rate_ctrl.mgmt_rate(),
                                            true,
                                            now_ms,
                                        ) {
                                            // Secondary disconnect cleanup failure must not mask the primary TX error.
                                            let _ = self.handle_disconnection(now_ms, sink);
                                            return Err(e);
                                        }
                                        self.last_mgmt_tx_ms = now_ms;
                                        self.last_tx_or_rx_ms = now_ms;
                                    }
                                } else if status == if cand.has_h2e { 126 } else { 0 } {
                                    if body.len() < 2 + 96 {
                                        self.handle_disconnection(now_ms, sink)?;
                                        return Ok(());
                                    }
                                    let group = u16::from_le_bytes([body[0], body[1]]);
                                    if group != SAE_GROUP_P256 {
                                        self.handle_disconnection(now_ms, sink)?;
                                        return Ok(());
                                    }
                                    let mut peer_commit = SaeCommit {
                                        scalar: [0u8; 32],
                                        element_x: [0u8; 32],
                                        element_y: [0u8; 32],
                                    };
                                    peer_commit.scalar.copy_from_slice(&body[2..34]);
                                    peer_commit.element_x.copy_from_slice(&body[34..66]);
                                    peer_commit.element_y.copy_from_slice(&body[66..98]);
                                    let confirm_res = self.sae.as_mut().and_then(|s| {
                                        s.process_commit(&peer_commit).ok()?;
                                        s.build_confirm().ok()
                                    });
                                    let Some(confirm) = confirm_res else {
                                        self.handle_disconnection(now_ms, sink)?;
                                        return Ok(());
                                    };
                                    let seq = self.next_seq();
                                    let len = match build_sae_confirm_frame(
                                        &mut self.tx_buf,
                                        cand.bssid,
                                        self.sta_mac,
                                        cand.bssid,
                                        seq,
                                        &confirm,
                                    ) {
                                        Ok(l) => l,
                                        Err(e) => {
                                            // Secondary disconnect cleanup failure must not mask the primary frame build error.
                                            let _ = self.handle_disconnection(now_ms, sink);
                                            return Err(StaError::Frame(e));
                                        }
                                    };
                                    if let Err(e) = sink.send_mpdu(
                                        &self.tx_buf[..len],
                                        self.rate_ctrl.mgmt_rate(),
                                        true,
                                        now_ms,
                                    ) {
                                        // Secondary disconnect cleanup failure must not mask the primary TX error.
                                        let _ = self.handle_disconnection(now_ms, sink);
                                        return Err(e);
                                    }
                                    self.state = StaState::SaeConfirmWait;
                                    self.state_entered_ms = now_ms;
                                    self.last_mgmt_tx_ms = now_ms;
                                    self.last_tx_or_rx_ms = now_ms;
                                } else {
                                    self.handle_disconnection(now_ms, sink)?;
                                }
                            } else if self.state == StaState::SaeConfirmWait {
                                let (alg, auth_seq, status, body) = parse_auth_frame(raw_mpdu)?;
                                if alg != 3 || auth_seq != 2 || status != 0 || body.len() < 34 {
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                }
                                let peer_confirm = SaeConfirm {
                                    send_confirm: u16::from_le_bytes([body[0], body[1]]),
                                    confirm: {
                                        let mut c = [0u8; 32];
                                        c.copy_from_slice(&body[2..34]);
                                        c
                                    },
                                };
                                let pmk_opt = self
                                    .sae
                                    .as_mut()
                                    .and_then(|s| s.process_confirm(&peer_confirm).ok());
                                let Some(mut pmk) = pmk_opt else {
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                };
                                let (mgmt_group_supp, rsn_caps) =
                                    self.pmf_params_for_akm(self.active_key_mgmt);
                                let connect_res = self.wpa.start_connect_with_pmk(
                                    self.sta_mac,
                                    cand.bssid,
                                    Some(&pmk),
                                    &cand.ap_ie[..cand.ap_ie_len],
                                    cand.proto,
                                    WPA_CIPHER_CCMP,
                                    cand.group_cipher,
                                    self.active_key_mgmt,
                                    mgmt_group_supp,
                                    rsn_caps,
                                );
                                volatile_zeroize(&mut pmk);
                                let (assoc_ie, assoc_ie_len) =
                                    connect_res.map_err(StaError::Handshake)?;
                                self.assoc_ie = assoc_ie;
                                self.assoc_ie_len = assoc_ie_len;
                                let len = self.build_assoc_req_for(&cand)?;
                                sink.send_mpdu(
                                    &self.tx_buf[..len],
                                    self.rate_ctrl.mgmt_rate(),
                                    true,
                                    now_ms,
                                )?;
                                self.state = StaState::AssocWait;
                                self.state_entered_ms = now_ms;
                                self.last_mgmt_tx_ms = now_ms;
                                self.last_tx_or_rx_ms = now_ms;
                            }
                        }
                    }
                }
            }
            3 => {
                // Reassociation Response (802.11r FT Roam).
                if self.state == StaState::ReassocWait && parsed.addr1 == self.sta_mac {
                    if let Some(target) = self.ft_target_bssid {
                        if parsed.addr2 == target {
                            let (status, aid, ies) = parse_reassoc_resp_with_ies(raw_mpdu)?;
                            if status == 0 {
                                let Some(mut ptk_ft) = self.ft_pending_ptk.take() else {
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                };
                                let Some((expected_mdid, _)) = self.ft_mdid else {
                                    ptk_ft.zeroize();
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                };
                                let Some(mut verified) = verify_ft_reassoc_resp_ies(
                                    ies,
                                    self.sta_mac,
                                    target,
                                    expected_mdid,
                                    &self.ft_anonce,
                                    &self.ft_snonce,
                                    &ptk_ft.kck,
                                    &ptk_ft.kek,
                                ) else {
                                    ptk_ft.zeroize();
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                };

                                let (expected_mgmt_group, rsn_caps) =
                                    self.pmf_params_for_akm(self.active_key_mgmt);
                                let rsne_ok = verified
                                    .rsne
                                    .and_then(|rie| parse_rsn_ie(rie).ok())
                                    .is_some_and(|parsed| {
                                        let sta_mfpr = (rsn_caps & 0x0040) != 0;
                                        let sta_mfpc = (rsn_caps & 0x0080) != 0;
                                        let ap_mfpr = (parsed.capabilities & 0x0040) != 0;
                                        let ap_mfpc = (parsed.capabilities & 0x0080) != 0;
                                        let pmf_policy_ok =
                                            (!sta_mfpr || ap_mfpc) && (!ap_mfpr || sta_mfpc);
                                        let pmf_will_be_active = sta_mfpr || (sta_mfpc && ap_mfpc);
                                        let mgmt_cipher_ok = !pmf_will_be_active
                                            || parsed.mgmt_group_cipher == expected_mgmt_group;
                                        let igtk_ok =
                                            !pmf_will_be_active || verified.igtk.is_some();
                                        parsed.proto == WPA_PROTO_RSN
                                            && (parsed.pairwise_cipher & WPA_CIPHER_CCMP) != 0
                                            && parsed.group_cipher == WPA_CIPHER_CCMP
                                            && (parsed.key_mgmt & self.active_key_mgmt) != 0
                                            && self
                                                .config
                                                .auth_threshold
                                                .allows_rsn(parsed.key_mgmt, parsed.pairwise_cipher)
                                            && pmf_policy_ok
                                            && mgmt_cipher_ok
                                            && igtk_ok
                                    });
                                if !rsne_ok {
                                    verified.zeroize();
                                    ptk_ft.zeroize();
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                }

                                if let Err(e) = sink.on_install_ccmp_key(
                                    STA_PTK_KEY_SLOT,
                                    0,
                                    target,
                                    &ptk_ft.tk,
                                ) {
                                    verified.zeroize();
                                    ptk_ft.zeroize();
                                    // Secondary disconnect cleanup failure must not mask the primary key-install error.
                                    let _ = self.handle_disconnection(now_ms, sink);
                                    return Err(e);
                                }
                                self.ptk = Some(InstalledCipherKey::new(&ptk_ft.tk));
                                self.ptk_tx_pn = 1;
                                self.unicast_rx_pn_qos.fill(0);
                                self.unicast_rx_replay_qos.fill(CcmpReplayWindow64::new());
                                self.unicast_rx_pn_non_qos = 0;
                                self.mgmt_rx_pn = 0;
                                for slot in &mut self.gtk {
                                    *slot = None;
                                }
                                self.gtk_rx_pn.fill(0);
                                self.active_gtk_id = None;
                                self.igtk = None;
                                self.rx_ba.reset();
                                // Hardware RX BA slot 0 teardown error does not abort FT key install.
                                let _ = sink.on_disable_rx_ba(0);
                                self.tx_ba.stop();
                                self.frag_reasm.on_rekey();
                                self.dup_cache.clear();
                                self.tid_seq_num = [0u16; 8];
                                self.be_edca = parse_wmm_be_edca(ies).unwrap_or(DEFAULT_BE_EDCA);

                                if let Some((gtk_id, gtk_rsc, mut gtk_key)) = verified.gtk {
                                    let gtk_kid = gtk_id & 0x03;
                                    let idx = usize::from(gtk_kid);
                                    self.gtk[idx] = Some(InstalledCipherKey::new(&gtk_key));
                                    self.gtk_rx_pn[idx] = gtk_rsc & MAX_CCMP_PN;
                                    self.active_gtk_id = Some(gtk_kid);
                                    let gtk_slot = if (gtk_kid & 1) == 1 { 0 } else { 1 };
                                    let gtk_res = sink
                                        .on_install_ccmp_key(gtk_slot, gtk_kid, target, &gtk_key);
                                    volatile_zeroize(&mut gtk_key);
                                    if let Err(e) = gtk_res {
                                        verified.zeroize();
                                        ptk_ft.zeroize();
                                        // Secondary disconnect cleanup failure must not mask the primary GTK install error.
                                        let _ = self.handle_disconnection(now_ms, sink);
                                        return Err(e);
                                    }
                                }

                                if let Some((igtk_id, ipn, mut igtk_key)) = verified.igtk {
                                    let igtk_res = IgtkState::new(
                                        igtk_id,
                                        &igtk_key,
                                        BipCipher::Cmac128,
                                        ipn & MAX_CCMP_PN,
                                    );
                                    volatile_zeroize(&mut igtk_key);
                                    match igtk_res {
                                        Ok(igtk_state) => self.igtk = Some(igtk_state),
                                        Err(_) => {
                                            verified.zeroize();
                                            ptk_ft.zeroize();
                                            self.handle_disconnection(now_ms, sink)?;
                                            return Ok(());
                                        }
                                    }
                                }

                                let target_rsne = verified.rsne;
                                let ft_gtk =
                                    verified.gtk.as_ref().map(|(id, _, k)| (*id & 0x03, &k[..]));
                                let ft_igtk =
                                    verified.igtk.as_ref().map(|(id, _, k)| (*id, &k[..]));
                                if self
                                    .wpa
                                    .on_ft_roam_completed(
                                        target,
                                        self.active_key_mgmt,
                                        target_rsne,
                                        rsn_caps,
                                        &ptk_ft.kck,
                                        &ptk_ft.kek,
                                        &ptk_ft.tk,
                                        ft_gtk,
                                        ft_igtk,
                                    )
                                    .is_err()
                                {
                                    verified.zeroize();
                                    ptk_ft.zeroize();
                                    volatile_zeroize(&mut self.ft_anonce);
                                    volatile_zeroize(&mut self.ft_snonce);
                                    self.handle_disconnection(now_ms, sink)?;
                                    return Ok(());
                                }
                                verified.zeroize();
                                ptk_ft.zeroize();
                                volatile_zeroize(&mut self.ft_anonce);
                                volatile_zeroize(&mut self.ft_snonce);

                                let target_ch = self.ft_target_channel;
                                self.ft_target_bssid = None;
                                self.ft_target_channel = 0;
                                self.aid = aid;
                                if let Some(ref mut sel_cand) = self.selected_candidate {
                                    sel_cand.bssid = target;
                                    if target_ch != 0 {
                                        sel_cand.channel = target_ch;
                                    }
                                    if let Some(rie) = target_rsne {
                                        if rie.len() <= sel_cand.ap_ie.len() {
                                            sel_cand.ap_ie[..rie.len()].copy_from_slice(rie);
                                            sel_cand.ap_ie_len = rie.len();
                                        }
                                    }
                                }
                                if target_ch != 0 {
                                    self.current_channel = target_ch;
                                    self.last_connected_channel = Some(target_ch);
                                    if let Err(e) = sink.on_channel_switch(target_ch) {
                                        // Secondary disconnect cleanup failure must not mask the primary channel-switch error.
                                        let _ = self.handle_disconnection(now_ms, sink);
                                        return Err(e);
                                    }
                                }
                                if let Err(e) = sink.on_associated_bssid(target) {
                                    // Secondary disconnect cleanup failure must not mask the primary BSSID-update error.
                                    let _ = self.handle_disconnection(now_ms, sink);
                                    return Err(e);
                                }
                                self.clear_bssid_failure(target);
                                self.state = StaState::Connected;
                                self.last_beacon_ms = now_ms.max(1);
                                self.consecutive_keepalive_failures = 0;
                                self.backoff_ms = INITIAL_BACKOFF_MS;
                                self.state_entered_ms = now_ms;
                                self.last_tx_or_rx_ms = now_ms;
                            } else {
                                self.handle_disconnection(now_ms, sink)?;
                            }
                        }
                    }
                }
            }
            1 => {
                // Assoc Response is unicast-only to our STA MAC.
                if self.state == StaState::AssocWait && parsed.addr1 == self.sta_mac {
                    if let Some(cand) = self.selected_candidate {
                        if parsed.addr2 == cand.bssid {
                            let (status, aid, ies) = parse_assoc_resp_with_ies(raw_mpdu)?;
                            if status == 0 {
                                if self.active_key_mgmt == WPA_KEY_MGMT_OWE {
                                    let Some(peer_pub) = parse_assoc_resp_owe_dh(raw_mpdu) else {
                                        self.handle_disconnection(now_ms, sink)?;
                                        return Ok(());
                                    };
                                    let pmk_res = self
                                        .owe
                                        .as_mut()
                                        .and_then(|o| o.derive_pmk(peer_pub, true).ok());
                                    let Some((mut pmk, _)) = pmk_res else {
                                        self.handle_disconnection(now_ms, sink)?;
                                        return Ok(());
                                    };
                                    self.wpa.set_pmk(&pmk);
                                    volatile_zeroize(&mut pmk);
                                }
                                self.aid = aid;
                                self.be_edca = parse_wmm_be_edca(ies).unwrap_or(DEFAULT_BE_EDCA);
                                let ht_enabled = self.uses_ht(&cand);
                                // Rate and EWMA history belong to the previous AP.
                                self.rate_ctrl.reset();
                                self.rate_ctrl.set_ht_capable(ht_enabled, cand.ht_mcs_mask);
                                // Keep HT20 Short GI (72.2 Mbps) disabled by default until
                                // paired A -> B -> A silicon runs certify `TX_HTSIG1_SHORT_GI` (P-1/P-2).
                                let _ = cand.ht_sgi_20;
                                self.rate_ctrl.set_ht_options(false, false, false);
                                set_bandwidth(WifiBandwidth::Ht20);
                                sink.on_associated_bssid(cand.bssid)?;
                                if self.active_key_mgmt == WPA_KEY_MGMT_NONE {
                                    self.state = StaState::Connected;
                                    self.ps.note_activity(now_ms);
                                    self.last_connected_channel = Some(cand.channel);
                                    self.backoff_ms = 0;
                                } else {
                                    self.state = StaState::FourWayWait;
                                    // DEVIATION R8-8: Enterprise EAP EAPOL-Start trigger is compiled only when feature `enterprise-eap` is enabled. Approved by Jose Molina on 2026-12-14.
                                    #[cfg(feature = "enterprise-eap")]
                                    if matches!(
                                        self.active_key_mgmt,
                                        WPA_KEY_MGMT_IEEE8021X
                                            | WPA_KEY_MGMT_IEEE8021X_SHA256
                                            | WPA_KEY_MGMT_IEEE8021X_SUITE_B_192
                                    ) {
                                        if let Some(ref eap) = self.eap_client {
                                            let start = eap.start_eapol();
                                            let seq = self.next_seq();
                                            if let Ok(mpdu_len) =
                                                eth_parts_to_80211_data_tid_with_key(
                                                    &mut self.tx_buf,
                                                    EthTxHeader {
                                                        da: cand.bssid,
                                                        sa: self.sta_mac,
                                                        ethertype: [0x88, 0x8E],
                                                    },
                                                    &start,
                                                    cand.bssid,
                                                    seq,
                                                    0,
                                                    None,
                                                )
                                            {
                                                // Best-effort EAPOL-Start hint; the authenticator transmits EAP-Request/Identity either way.
                                                let _ = sink.send_mpdu(
                                                    &self.tx_buf[..mpdu_len],
                                                    self.rate_ctrl.mgmt_rate(),
                                                    true,
                                                    now_ms,
                                                );
                                            }
                                        }
                                    }
                                }
                                self.state_entered_ms = now_ms;
                                self.last_tx_or_rx_ms = now_ms;
                            } else {
                                if self.robust_rates_active
                                    && ASSOC_STATUS_RATES_REFUSED.contains(&status)
                                {
                                    self.robust_rates_refused = true;
                                }
                                self.handle_disconnection(now_ms, sink)?;
                            }
                        }
                    }
                }
            }
            10 | 12 => {
                // Ignore Deauth/Disassoc unless actively authenticating,
                // associating, handshaking, or connected, and only when the
                // frame parses cleanly.
                if matches!(
                    self.state,
                    StaState::AuthWait
                        | StaState::SaeCommitWait
                        | StaState::SaeConfirmWait
                        | StaState::AssocWait
                        | StaState::FourWayWait
                        | StaState::Connected
                ) {
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        if parsed.addr2 == bssid {
                            if self.state == StaState::Connected && self.pmf_active() {
                                if parsed.addr1 == self.sta_mac {
                                    // Unicast Deauth/Disassoc under PMF MUST be CCMP/GCMP-protected.
                                    let mut plain = [0u8; 64];
                                    let dec_res = if let Some(ref tk) = self.ptk_gcmp256 {
                                        gcmp_decrypt_mpdu(tk, raw_mpdu, &mut plain)
                                            .map(|(plen, pn, _kid)| (plen, pn))
                                            .map_err(|_| FrameError::InvalidCrcOrMic)
                                    } else if let Some(ref ptk) = self.ptk {
                                        decrypt_protected_mgmt_ccmp(
                                            ptk.as_bytes(),
                                            raw_mpdu,
                                            &mut plain,
                                        )
                                    } else {
                                        Err(FrameError::MissingKey)
                                    };
                                    volatile_zeroize(&mut plain);
                                    if let Ok((plen, pn)) = dec_res {
                                        if plen >= 2 && pn > self.mgmt_rx_pn {
                                            self.mgmt_rx_pn = pn;
                                            self.handle_disconnection(now_ms, sink)?;
                                        }
                                    }
                                } else if (parsed.addr1[0] & 0x01) != 0 && !parsed.is_protected {
                                    // Broadcast/multicast Deauth/Disassoc under PMF MUST carry valid MMIE.
                                    let fc = [raw_mpdu[0], raw_mpdu[1]];
                                    let valid = self.igtk.as_mut().is_some_and(|igtk| {
                                        igtk.verify_mmie(
                                            fc,
                                            parsed.addr1,
                                            parsed.addr2,
                                            parsed.addr3,
                                            parsed.payload,
                                        )
                                        .is_ok()
                                    });
                                    if valid {
                                        self.handle_disconnection(now_ms, sink)?;
                                    }
                                }
                            } else if (parsed.addr1 == self.sta_mac
                                || (parsed.addr1[0] & 0x01) != 0)
                                && parse_deauth_or_disassoc(raw_mpdu).is_ok()
                            {
                                self.handle_disconnection(now_ms, sink)?;
                            }
                        }
                    }
                }
            }
            // DPP Public Action frames (Category 4, Action 9, OUI 50:6F:9A, Type 0x1A)
            // DEVIATION R8-8: Wi-Fi Easy Connect DPP Action handler is compiled only when feature `wps-dpp` is enabled. Approved by Jose Molina on 2026-12-14.
            #[cfg(feature = "wps-dpp")]
            13 if parsed.addr1 == self.sta_mac
                && parse_dpp_action_frame(parsed.payload).is_ok() =>
            {
                if let (Ok((ftype, payload)), Some(ref mut dpp)) = (
                    parse_dpp_action_frame(parsed.payload),
                    self.dpp_enrollee.as_mut(),
                ) {
                    let mut resp_payload = [0u8; 256];
                    match ftype {
                        DppFrameType::AuthRequest => {
                            if let Ok(rlen) = dpp.handle_auth_req(payload, &mut resp_payload) {
                                let mut action_body = [0u8; 264];
                                if let Ok(blen) = build_dpp_action_frame(
                                    DppFrameType::AuthResponse,
                                    &resp_payload[..rlen],
                                    &mut action_body,
                                ) {
                                    let seq = self.next_seq();
                                    let total = 24 + blen;
                                    if total <= self.tx_buf.len() {
                                        self.tx_buf[0..2].copy_from_slice(&[0xD0, 0x00]);
                                        self.tx_buf[2..4].copy_from_slice(&[0x00, 0x00]);
                                        self.tx_buf[4..10].copy_from_slice(&parsed.addr2);
                                        self.tx_buf[10..16].copy_from_slice(&self.sta_mac);
                                        self.tx_buf[16..22].copy_from_slice(&parsed.addr2);
                                        self.tx_buf[22..24]
                                            .copy_from_slice(&(seq << 4).to_le_bytes());
                                        self.tx_buf[24..total]
                                            .copy_from_slice(&action_body[..blen]);
                                        // Best-effort DPP AuthResponse TX; the peer retransmits AuthRequest on loss.
                                        let _ = sink.send_mpdu(
                                            &self.tx_buf[..total],
                                            self.rate_ctrl.mgmt_rate(),
                                            true,
                                            now_ms,
                                        );
                                    }
                                }
                            }
                        }
                        DppFrameType::AuthConfirm => {
                            if dpp.handle_auth_confirm(payload).is_ok() {
                                if let Ok(rlen) = dpp.build_config_req(&mut resp_payload) {
                                    let mut action_body = [0u8; 264];
                                    if let Ok(blen) = build_dpp_action_frame(
                                        DppFrameType::ConfigRequest,
                                        &resp_payload[..rlen],
                                        &mut action_body,
                                    ) {
                                        let seq = self.next_seq();
                                        let total = 24 + blen;
                                        if total <= self.tx_buf.len() {
                                            self.tx_buf[0..2].copy_from_slice(&[0xD0, 0x00]);
                                            self.tx_buf[2..4].copy_from_slice(&[0x00, 0x00]);
                                            self.tx_buf[4..10].copy_from_slice(&parsed.addr2);
                                            self.tx_buf[10..16].copy_from_slice(&self.sta_mac);
                                            self.tx_buf[16..22].copy_from_slice(&parsed.addr2);
                                            self.tx_buf[22..24]
                                                .copy_from_slice(&(seq << 4).to_le_bytes());
                                            self.tx_buf[24..total]
                                                .copy_from_slice(&action_body[..blen]);
                                            // Best-effort DPP ConfigRequest TX; the enrollee retries on timeout if lost.
                                            let _ = sink.send_mpdu(
                                                &self.tx_buf[..total],
                                                self.rate_ctrl.mgmt_rate(),
                                                true,
                                                now_ms,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        DppFrameType::ConfigResponse => {
                            if let Ok(mut cfg) = dpp.handle_config_resp(payload) {
                                if let Some(ref mut old_cfg) = self.dpp_config {
                                    old_cfg.zeroize();
                                }
                                self.dpp_config = Some(cfg);
                                cfg.zeroize();
                            }
                        }
                        _ => {}
                    }
                    volatile_zeroize(&mut resp_payload);
                }
            }
            // Action/ADDBA Request, DELBA, or SA Query is unicast-only and valid only when Connected.
            13 if self.state == StaState::Connected && parsed.addr1 == self.sta_mac => {
                if parsed.is_protected {
                    if self
                        .selected_candidate
                        .is_some_and(|cand| parsed.addr2 == cand.bssid)
                        && self.has_ptk()
                    {
                        let mut plain = [0u8; 512];
                        let dec_res = if let Some(ref tk) = self.ptk_gcmp256 {
                            gcmp_decrypt_mpdu(tk, raw_mpdu, &mut plain)
                                .map(|(plen, pn, _kid)| (plen, pn))
                                .map_err(|_| FrameError::InvalidCrcOrMic)
                        } else if let Some(ref ptk) = self.ptk {
                            decrypt_protected_mgmt_ccmp(ptk.as_bytes(), raw_mpdu, &mut plain)
                        } else {
                            Err(FrameError::MissingKey)
                        };
                        let res = match dec_res {
                            Ok((plen, pn)) if pn > self.mgmt_rx_pn => {
                                self.mgmt_rx_pn = pn;
                                let body = &plain[..plen];
                                if let Some((SA_QUERY_ACTION_REQ, tx_id)) = parse_sa_query(body) {
                                    if let Some(cand) = self.selected_candidate {
                                        self.send_protected_sa_query_resp(
                                            cand.bssid, tx_id, now_ms, sink,
                                        )
                                    } else {
                                        Ok(())
                                    }
                                } else {
                                    self.handle_connected_action_body(
                                        parsed.addr2,
                                        body,
                                        now_ms,
                                        sink,
                                    )
                                }
                            }
                            _ => Ok(()),
                        };
                        volatile_zeroize(&mut plain);
                        res?;
                    }
                } else if self.pmf_active()
                    && is_unprotected_disallowed_action_when_pmf_active(parsed.payload)
                {
                    // Drop unprotected Robust Management Action frames and Public Action
                    // frames with a Protected Dual when PMF is active.
                } else {
                    self.handle_connected_action_body(parsed.addr2, parsed.payload, now_ms, sink)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn record_scan_beacon(&mut self, raw_mpdu: &[u8], rssi: i8) {
        let info = match parse_beacon_or_probe_resp(raw_mpdu, rssi) {
            Ok(i) => i,
            Err(_) => return,
        };

        if self.country_policy == CountryPolicy::Auto80211d {
            if let Some(cie) = info.country_ie {
                self.country = country_code_from_alpha3(&cie.code);
            }
        }

        let Some(channel) = info.channel else {
            return;
        };
        if channel == 0 || channel > self.country.max_channel() {
            return;
        }
        if info.ssid != self.config.ssid_bytes() {
            return;
        }
        if let Some(target) = self.config.target_bssid {
            if info.bssid != target {
                return;
            }
        }
        if info.rssi < self.config.min_rssi {
            return;
        }
        if !info.privacy {
            if self.config.passphrase_len != 0 || !self.config.auth_threshold.allows_open() {
                return;
            }
            let mut score: i32 = i32::from(info.rssi);
            if self.config.target_bssid == Some(info.bssid) {
                score = score.saturating_add(1000);
            }
            let fail_count = self.bssid_failure_count(info.bssid);
            if fail_count > 0 {
                let penalty = i32::from(fail_count).saturating_mul(FAILED_BSSID_PENALTY);
                score = score.saturating_sub(penalty);
            }
            let candidate = ScanCandidate {
                bssid: info.bssid,
                channel,
                rssi: info.rssi,
                privacy: false,
                has_ccmp: false,
                has_psk: false,
                group_cipher: 0,
                proto: 0,
                ap_ie: [0u8; 128],
                ap_ie_len: 0,
                score,
                supported_rates_mask: info.supported_rates_mask,
                ht_capable: info.ht_capable,
                ht_mcs_mask: info.ht_mcs_mask,
                ht_cap_info: info.ht_cap_info,
                ht_ampdu_params: info.ht_ampdu_params,
                ht_40mhz: info.ht_40mhz,
                ht_sec_offset: info.ht_sec_offset,
                ht_sgi_20: info.ht_sgi_20,
                ht_sgi_40: info.ht_sgi_40,
                mdid: None,
                has_h2e: false,
            };
            self.insert_scan_candidate(candidate);
            return;
        }
        if !info.has_ccmp || !(info.has_psk || info.has_sae || info.has_owe || info.has_eap) {
            return;
        }

        // Enforce RSN (reject legacy WPA1 downgrade), cap RSN IE to
        // 128 bytes, reject malformed RSN IEs without fallthrough, and require
        // CCMP pairwise + CCMP group + PSK/SAE/OWE AKM.
        let Some(rie) = info.rsn_ie else {
            return;
        };
        if rie.len() > 128 {
            return;
        }
        let Ok(data) = parse_rsn_ie(rie) else {
            return;
        };
        let is_suite_b = (data.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0;
        let cipher_ok = if is_suite_b {
            (data.pairwise_cipher & WPA_CIPHER_GCMP_256) != 0
                && data.group_cipher == WPA_CIPHER_GCMP_256
                && data.mgmt_group_cipher == WPA_CIPHER_AES_GMAC_256
        } else {
            (data.pairwise_cipher & WPA_CIPHER_CCMP) != 0 && data.group_cipher == WPA_CIPHER_CCMP
        };
        if !cipher_ok
            || (data.key_mgmt
                & (WPA_KEY_MGMT_PSK
                    | WPA_KEY_MGMT_FT_PSK
                    | WPA_KEY_MGMT_PSK_SHA256
                    | WPA_KEY_MGMT_SAE
                    | WPA_KEY_MGMT_FT_SAE
                    | WPA_KEY_MGMT_OWE
                    | WPA_KEY_MGMT_IEEE8021X
                    | WPA_KEY_MGMT_IEEE8021X_SHA256
                    | WPA_KEY_MGMT_IEEE8021X_SUITE_B_192))
                == 0
            || !self
                .config
                .auth_threshold
                .allows_rsn(data.key_mgmt, data.pairwise_cipher)
        {
            return;
        }

        let ap_mfpr = (data.capabilities & 0x0040) != 0;
        let ap_mfpc = (data.capabilities & 0x0080) != 0;
        let (_, sta_rsn_caps) = self.pmf_params_for_akm(data.key_mgmt);
        let sta_mfpr = (sta_rsn_caps & 0x0040) != 0;
        let sta_mfpc = (sta_rsn_caps & 0x0080) != 0;
        if ((ap_mfpr || sta_mfpr) && !ap_mfpc) || (ap_mfpr && !sta_mfpc) {
            return;
        }

        let proto = WPA_PROTO_RSN;
        let group_cipher = data.group_cipher;
        let mut ap_ie_buf = [0u8; 128];
        ap_ie_buf[..rie.len()].copy_from_slice(rie);
        let ap_ie_len = rie.len();

        let mut score: i32 = i32::from(info.rssi);
        if self.config.target_bssid == Some(info.bssid) {
            score = score.saturating_add(1000);
        }
        score = score.saturating_add(500);
        let fail_count = self.bssid_failure_count(info.bssid);
        if fail_count > 0 {
            let penalty = i32::from(fail_count).saturating_mul(FAILED_BSSID_PENALTY);
            score = score.saturating_sub(penalty);
        }

        let candidate = ScanCandidate {
            bssid: info.bssid,
            channel,
            rssi: info.rssi,
            privacy: info.privacy,
            has_ccmp: info.has_ccmp,
            has_psk: info.has_psk,
            group_cipher,
            proto,
            ap_ie: ap_ie_buf,
            ap_ie_len,
            score,
            supported_rates_mask: info.supported_rates_mask,
            ht_capable: info.ht_capable,
            ht_mcs_mask: info.ht_mcs_mask,
            ht_cap_info: info.ht_cap_info,
            ht_ampdu_params: info.ht_ampdu_params,
            ht_sgi_20: info.ht_sgi_20,
            ht_40mhz: info.ht_40mhz,
            ht_sgi_40: info.ht_sgi_40,
            ht_sec_offset: info.ht_sec_offset,
            mdid: info.mdid,
            has_h2e: info.has_h2e,
        };

        self.insert_scan_candidate(candidate);
    }

    fn insert_scan_candidate(&mut self, candidate: ScanCandidate) {
        let mut existing_idx = None;
        let mut i = 0;
        while i < self.candidate_count {
            if self.candidates[i].bssid == candidate.bssid {
                existing_idx = Some(i);
                break;
            }
            i += 1;
        }

        if let Some(idx) = existing_idx {
            self.add_scan_sample(idx, candidate);
        } else if self.candidate_count < MAX_SCAN_CANDIDATES {
            self.set_scan_candidate(self.candidate_count, candidate);
            self.candidate_count += 1;
        } else {
            let mut min_idx = 0;
            let mut min_score = self.candidates[0].score;
            let mut j = 1;
            while j < self.candidate_count {
                if self.candidates[j].score < min_score {
                    min_score = self.candidates[j].score;
                    min_idx = j;
                }
                j += 1;
            }
            if candidate.score > min_score {
                self.set_scan_candidate(min_idx, candidate);
            }
        }
    }

    /// Stores `candidate` as the first sample of slot `idx`.
    fn set_scan_candidate(&mut self, idx: usize, candidate: ScanCandidate) {
        self.candidates[idx] = candidate;
        self.candidate_rssi_sum[idx] = i32::from(candidate.rssi);
        self.candidate_samples[idx] = 1;
    }

    /// Adds one more sample of the AP in slot `idx`. The RSSI and the score of
    /// the slot then follow the average of all samples.
    fn add_scan_sample(&mut self, idx: usize, mut candidate: ScanCandidate) {
        if self.candidate_samples[idx] == u8::MAX {
            return;
        }
        self.candidate_samples[idx] += 1;
        self.candidate_rssi_sum[idx] += i32::from(candidate.rssi);
        let avg = self.candidate_rssi_sum[idx] / i32::from(self.candidate_samples[idx]);
        let bonus = candidate.score.saturating_sub(i32::from(candidate.rssi));
        candidate.rssi = i8::try_from(avg).unwrap_or(candidate.rssi);
        candidate.score = bonus.saturating_add(avg);
        self.candidates[idx] = candidate;
    }

    // DEVIATION R4-2: Linear 802.11 data decapsulation, replay check, and controlled-port handler exceeds 60 lines (~210 lines). Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in sta_fsm.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R8-8: Pre-existing #[cfg(feature = "wapi")] branch gates optional WAI ethertype handling inside handle_data_frame. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-6: Trait object sink (&mut dyn StaTxSink) preserves one-way acyclic hardware/mock TX sink interface. Approved by Jose Molina on 2026-12-14.
    fn handle_data_frame(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        hw_ccmp_decrypted: bool,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        eth_out: &mut [u8],
    ) -> Result<Option<usize>, StaError> {
        if self.state != StaState::FourWayWait && self.state != StaState::Connected {
            return Ok(None);
        }
        let bssid = match self.selected_candidate.as_ref() {
            Some(c) => c.bssid,
            None => return Ok(None),
        };
        if parsed.addr2 != bssid {
            return Ok(None);
        }
        if parsed.subtype != 0x00 && parsed.subtype != 0x08 {
            return Err(StaError::Frame(FrameError::UnsupportedSubtype));
        }

        #[cfg(feature = "wapi")]
        if self.active_key_mgmt == WPA_KEY_MGMT_WAPI {
            return self.handle_wapi_data_frame(raw_mpdu, parsed, bssid, now_ms, sink, eth_out);
        }

        // Select the GTK slot matching the wire CCMP Key ID (supports GTK
        // rekey overlap); `rx_80211_data_to_eth` re-verifies the key_id
        // returned by `ccmp_decrypt_mpdu` after MIC authentication.
        let is_group = (parsed.addr1[0] & 0x01) != 0;
        if parsed.is_protected && self.ptk_gcmp256.is_some() && !hw_ccmp_decrypted {
            return self.handle_rx_gcmp256_data_frame(raw_mpdu, bssid, now_ms, sink, eth_out);
        }
        let gtk_arg = if parsed.is_protected && is_group {
            if parsed.payload.len() < 8 {
                return Err(StaError::Frame(FrameError::MalformedHeader));
            }
            let wire_key_id = (parsed.payload[3] >> 6) & 0x03;
            self.gtk[usize::from(wire_key_id)]
                .as_ref()
                .map(|k| (wire_key_id, k.expanded()))
        } else {
            match self.active_gtk_id {
                Some(id) => self.gtk[usize::from(id & 0x03)]
                    .as_ref()
                    .map(|k| (id & 0x03, k.expanded())),
                None => None,
            }
        };

        let has_ptk = self.has_ptk();
        let ctx = RxDataContextWithKeys {
            ptk: self.ptk.as_ref().map(|k| k.expanded()),
            gtk: gtk_arg,
            expected_bssid: &bssid,
            sta_mac: &self.sta_mac,
            bss_protected: self.active_key_mgmt != WPA_KEY_MGMT_NONE,
            hw_ccmp_decrypted,
        };
        let decap = rx_80211_data_decapsulate_with_keys(raw_mpdu, &mut self.tx_buf, &ctx)?;

        let ccmp_meta = match &decap {
            RxDecapSlice::Ethernet { ccmp, .. } | RxDecapSlice::Eapol { ccmp, .. } => *ccmp,
        };

        if let Some(meta) = ccmp_meta {
            if is_group {
                let idx = usize::from(meta.key_id & 0x03);
                if meta.pn <= self.gtk_rx_pn[idx] {
                    return Err(StaError::ReplayDetected);
                }
                self.gtk_rx_pn[idx] = meta.pn;
            } else {
                match meta.qos_tid {
                    Some(tid) => {
                        let idx = usize::from(tid & 0x0F);
                        if !self.unicast_rx_replay_qos[idx].check_and_accept(meta.pn) {
                            return Err(StaError::ReplayDetected);
                        }
                        self.unicast_rx_pn_qos[idx] = self.unicast_rx_replay_qos[idx].max_pn();
                    }
                    None => {
                        if meta.pn <= self.unicast_rx_pn_non_qos {
                            return Err(StaError::ReplayDetected);
                        }
                        self.unicast_rx_pn_non_qos = meta.pn;
                    }
                }
            }
        }

        match decap {
            RxDecapSlice::Eapol {
                from_scratch,
                start,
                len,
                ccmp,
            } => {
                let rx = EapolRxRef {
                    bssid,
                    parsed,
                    raw_mpdu,
                    from_scratch,
                    start,
                    len,
                    ccmp,
                };
                self.handle_rx_eapol(rx, now_ms, sink)?;
                Ok(None)
            }
            RxDecapSlice::Ethernet {
                da,
                sa,
                ethertype,
                body,
                ccmp,
            } => {
                #[cfg(feature = "wapi")]
                if ethertype == WAI_ETHERTYPE {
                    return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
                }
                // IEEE 802.1X controlled-port invariant: drop Ethernet data
                // unless Connected with active PTK and verified CCMP.
                if self.state != StaState::Connected
                    || (self.active_key_mgmt != WPA_KEY_MGMT_NONE
                        && (!parsed.is_protected || ccmp.is_none() || !has_ptk))
                {
                    return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
                }
                self.last_tx_or_rx_ms = now_ms;
                self.last_beacon_ms = now_ms.max(1);
                self.consecutive_keepalive_failures = 0;
                let total_eth_len = 14usize
                    .checked_add(body.len())
                    .ok_or(StaError::Frame(FrameError::BufferTooSmall))?;
                if eth_out.len() < total_eth_len {
                    return Err(StaError::Frame(FrameError::BufferTooSmall));
                }
                eth_out[0..6].copy_from_slice(&da);
                eth_out[6..12].copy_from_slice(&sa);
                eth_out[12..14].copy_from_slice(&ethertype);
                eth_out[14..total_eth_len].copy_from_slice(body);
                let qos_tid = ccmp.and_then(|c| c.qos_tid);
                let now_tsf_us = if self.ps.mode() == PowerSaveMode::None {
                    0
                } else {
                    sink.read_tsf_us()
                };
                let ps_action = self
                    .ps
                    .on_rx_data(is_group, parsed.more_data, now_ms, now_tsf_us);
                self.execute_sleep_action(ps_action, now_ms, sink)?;
                if !is_group {
                    if let Some(tid) = qos_tid {
                        if self.rx_ba.is_active() && tid == self.rx_ba.tid() {
                            return match self.rx_ba.insert_or_deliver(
                                tid,
                                parsed.seq_ctrl >> 4,
                                &eth_out[..total_eth_len],
                                now_ms,
                            ) {
                                BaInsertResult::DeliverNow => Ok(Some(total_eth_len)),
                                BaInsertResult::Buffered | BaInsertResult::DropDuplicate => {
                                    Ok(None)
                                }
                            };
                        }
                    }
                }
                Ok(Some(total_eth_len))
            }
        }
    }

    #[cfg(feature = "wapi")]
    fn handle_wapi_data_frame(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        bssid: [u8; 6],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        eth_out: &mut [u8],
    ) -> Result<Option<usize>, StaError> {
        if raw_mpdu.len() < 24 {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let fc = u16::from_le_bytes([raw_mpdu[0], raw_mpdu[1]]);
        if (fc & 0x0003) != 0 || (fc & 0x0300) != 0x0200 {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        if (fc & 0x0400) != 0 || (raw_mpdu[22] & 0x0F) != 0 {
            return Err(StaError::Frame(FrameError::UnsupportedSubtype));
        }
        let is_qos = parsed.subtype == 0x08;
        let has_htc = is_qos && (fc & 0x8000) != 0;
        let hdr_len = 24 + if is_qos { 2 } else { 0 } + if has_htc { 4 } else { 0 };
        if raw_mpdu.len() < hdr_len {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        if is_qos && (raw_mpdu[24] & 0x80) != 0 {
            return Err(StaError::Frame(FrameError::UnsupportedSubtype));
        }
        let is_group = (parsed.addr1[0] & 0x01) != 0;
        if !is_group && parsed.addr1 != self.sta_mac {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }

        if !parsed.is_protected {
            let payload = &raw_mpdu[hdr_len..];
            let is_wai = payload.len() >= 8
                && payload[0..6] == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]
                && payload[6..8] == WAI_ETHERTYPE;
            if is_wai && !is_group && parsed.addr1 == self.sta_mac && self.wapi_usk.is_none() {
                self.handle_rx_wai(parsed.addr1, bssid, &payload[8..], now_ms, sink)?;
                return Ok(None);
            }
            return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
        }

        if self.state != StaState::Connected {
            return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
        }
        let (key_idx_expected, decrypt_res) = {
            let key = if is_group {
                self.wapi_msk
                    .as_ref()
                    .ok_or(StaError::Frame(FrameError::MissingKey))?
            } else {
                self.wapi_usk
                    .as_ref()
                    .ok_or(StaError::Frame(FrameError::MissingKey))?
            };
            let mut aad = [0u8; 30];
            aad[..hdr_len].copy_from_slice(&raw_mpdu[..hdr_len]);
            aad[1] &= !0x08;
            (
                key.key_idx & 0x01,
                wpi_sms4_decrypt(
                    &key.enc_key,
                    &key.mic_key,
                    &raw_mpdu[hdr_len..],
                    &aad[..hdr_len],
                    &mut self.tx_buf,
                ),
            )
        };
        let (key_idx, pn, plain_len) = match decrypt_res {
            Ok(v) => v,
            Err(_) => {
                let clear_len = raw_mpdu.len().min(self.tx_buf.len());
                volatile_zeroize(&mut self.tx_buf[..clear_len]);
                return Err(StaError::Frame(FrameError::CryptoError));
            }
        };
        if key_idx != key_idx_expected {
            let clear_len = (plain_len + 16).min(self.tx_buf.len());
            volatile_zeroize(&mut self.tx_buf[..clear_len]);
            return Err(StaError::Frame(FrameError::KeyIdMismatch));
        }
        let pn128 = u128::from_le_bytes(pn);
        if pn128 == 0 {
            let clear_len = (plain_len + 16).min(self.tx_buf.len());
            volatile_zeroize(&mut self.tx_buf[..clear_len]);
            return Err(StaError::Frame(FrameError::InvalidPacketNumber));
        }
        if is_group {
            if pn128 <= self.wapi_msk_rx_pn {
                let clear_len = (plain_len + 16).min(self.tx_buf.len());
                volatile_zeroize(&mut self.tx_buf[..clear_len]);
                return Err(StaError::ReplayDetected);
            }
            self.wapi_msk_rx_pn = pn128;
        } else {
            if pn128 <= self.wapi_usk_rx_pn {
                let clear_len = (plain_len + 16).min(self.tx_buf.len());
                volatile_zeroize(&mut self.tx_buf[..clear_len]);
                return Err(StaError::ReplayDetected);
            }
            self.wapi_usk_rx_pn = pn128;
        }
        if plain_len < 8 || self.tx_buf[0..6] != [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
            let clear_len = (plain_len + 16).min(self.tx_buf.len());
            volatile_zeroize(&mut self.tx_buf[..clear_len]);
            return Err(StaError::Frame(FrameError::InvalidPayload));
        }
        let ethertype = [self.tx_buf[6], self.tx_buf[7]];
        if ethertype == WAI_ETHERTYPE {
            if is_group || parsed.addr1 != self.sta_mac {
                let clear_len = (plain_len + 16).min(self.tx_buf.len());
                volatile_zeroize(&mut self.tx_buf[..clear_len]);
                return Err(StaError::Frame(FrameError::MalformedHeader));
            }
            let mut wai_buf = [0u8; 512];
            let wai_len = plain_len - 8;
            if wai_len > wai_buf.len() {
                let clear_len = (plain_len + 16).min(self.tx_buf.len());
                volatile_zeroize(&mut self.tx_buf[..clear_len]);
                return Err(StaError::BufferTooSmall);
            }
            wai_buf[..wai_len].copy_from_slice(&self.tx_buf[8..plain_len]);
            let clear_len = (plain_len + 16).min(self.tx_buf.len());
            volatile_zeroize(&mut self.tx_buf[..clear_len]);
            let res = self.handle_rx_wai(parsed.addr1, bssid, &wai_buf[..wai_len], now_ms, sink);
            volatile_zeroize(&mut wai_buf[..wai_len]);
            res?;
            return Ok(None);
        }

        let body_len = plain_len - 8;
        let total_eth_len = 14usize
            .checked_add(body_len)
            .ok_or(StaError::Frame(FrameError::BufferTooSmall))?;
        if eth_out.len() < total_eth_len {
            let clear_len = (plain_len + 16).min(self.tx_buf.len());
            volatile_zeroize(&mut self.tx_buf[..clear_len]);
            return Err(StaError::Frame(FrameError::BufferTooSmall));
        }
        eth_out[0..6].copy_from_slice(&raw_mpdu[4..10]);
        eth_out[6..12].copy_from_slice(&raw_mpdu[16..22]);
        eth_out[12..14].copy_from_slice(&ethertype);
        eth_out[14..total_eth_len].copy_from_slice(&self.tx_buf[8..plain_len]);
        let clear_len = (plain_len + 16).min(self.tx_buf.len());
        volatile_zeroize(&mut self.tx_buf[..clear_len]);

        self.last_tx_or_rx_ms = now_ms;
        self.last_beacon_ms = now_ms.max(1);
        self.consecutive_keepalive_failures = 0;
        Ok(Some(total_eth_len))
    }

    #[cfg(feature = "wapi")]
    fn handle_rx_wai(
        &mut self,
        addr1: [u8; 6],
        bssid: [u8; 6],
        body: &[u8],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        if (addr1[0] & 0x01) != 0
            || addr1 != self.sta_mac
            || self.active_key_mgmt != WPA_KEY_MGMT_WAPI
        {
            return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
        }
        if self.wapi_sm.is_none() {
            return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
        }
        let mut sta_nonce = [0u8; 32];
        for chunk in sta_nonce.as_chunks_mut::<4>().0 {
            let r = match sink.hw_random_u32() {
                Ok(v) => v,
                Err(e) => {
                    volatile_zeroize(&mut sta_nonce);
                    return Err(e);
                }
            };
            chunk.copy_from_slice(&r.to_le_bytes());
        }
        let mut wai_out = [0u8; 256];
        let (wai_res, synced_msk) = {
            let Some(ref mut wapi) = self.wapi_sm else {
                volatile_zeroize(&mut sta_nonce);
                return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
            };
            let res = wapi.on_rx_wai(body, &sta_nonce, &mut wai_out);
            (res, wapi.multicast_key())
        };
        volatile_zeroize(&mut sta_nonce);
        if let Some(mut new_msk) = synced_msk {
            if self.wapi_msk.as_ref() != Some(&new_msk) {
                if let Some(ref mut old_msk) = self.wapi_msk {
                    old_msk.zeroize();
                }
                self.wapi_msk = Some(new_msk);
                self.gtk_rx_pn.fill(0);
                self.wapi_msk_rx_pn = 0;
            }
            new_msk.zeroize();
        }
        if let Ok(act) = wai_res {
            match act {
                WaiAction::Ignore => {}
                WaiAction::SendWai(n) => {
                    let seq = self.next_seq();
                    let mpdu_res = eth_parts_to_80211_data_tid_with_key(
                        &mut self.tx_buf,
                        EthTxHeader {
                            da: bssid,
                            sa: self.sta_mac,
                            ethertype: WAI_ETHERTYPE,
                        },
                        &wai_out[..n],
                        bssid,
                        seq,
                        0,
                        None,
                    );
                    volatile_zeroize(&mut wai_out);
                    let mut mpdu_len = mpdu_res?;
                    if self.wapi_usk.is_some() {
                        let pn = self.allocate_ptk_tx_pn(now_ms, sink)?;
                        let usk = self.wapi_usk.as_ref().ok_or(StaError::NotConnected)?;
                        let hdr_len = if ((self.tx_buf[0] >> 4) & 0x0F) == 0x08 {
                            26
                        } else {
                            24
                        };
                        self.tx_buf[1] |= 0x40;
                        let mut aad = [0u8; 26];
                        aad[..hdr_len].copy_from_slice(&self.tx_buf[..hdr_len]);
                        aad[1] &= !0x08;
                        let mut pn16 = [0u8; 16];
                        pn16[..8].copy_from_slice(&pn.to_le_bytes());
                        let plain_len = mpdu_len - hdr_len;
                        let mut plain_buf = [0u8; 512];
                        if plain_len > plain_buf.len() {
                            volatile_zeroize(&mut self.tx_buf[..mpdu_len]);
                            return Err(StaError::BufferTooSmall);
                        }
                        plain_buf[..plain_len].copy_from_slice(&self.tx_buf[hdr_len..mpdu_len]);
                        let enc_res = wpi_sms4_encrypt(
                            &usk.enc_key,
                            &usk.mic_key,
                            usk.key_idx,
                            &pn16,
                            &aad[..hdr_len],
                            &plain_buf[..plain_len],
                            &mut self.tx_buf[hdr_len..],
                        );
                        volatile_zeroize(&mut plain_buf[..plain_len]);
                        mpdu_len = match enc_res {
                            Ok(elen) => hdr_len + elen,
                            Err(_) => {
                                volatile_zeroize(&mut self.tx_buf[..mpdu_len]);
                                return Err(StaError::BufferTooSmall);
                            }
                        };
                    }
                    sink.send_mpdu(
                        &self.tx_buf[..mpdu_len],
                        self.rate_ctrl.mgmt_rate(),
                        true,
                        now_ms,
                    )?;
                    return Ok(());
                }
                WaiAction::KeysInstalled { mut usk, mut msk } => {
                    let usk_changed = self.wapi_usk.as_ref() != Some(&usk);
                    let msk_changed = msk.is_some() && self.wapi_msk != msk;
                    if let Some(ref mut old_usk) = self.wapi_usk {
                        old_usk.zeroize();
                    }
                    self.wapi_usk = Some(usk);
                    usk.zeroize();
                    if usk_changed {
                        self.ptk_tx_pn = 0;
                        self.unicast_rx_pn_qos.fill(0);
                        self.unicast_rx_replay_qos.fill(CcmpReplayWindow64::new());
                        self.unicast_rx_pn_non_qos = 0;
                        self.wapi_usk_rx_pn = 0;
                        self.rx_ba.reset();
                        self.tx_ba.stop();
                        self.frag_reasm.on_rekey();
                    }
                    if let Some(mut new_msk) = msk {
                        if let Some(ref mut old_msk) = self.wapi_msk {
                            old_msk.zeroize();
                        }
                        self.wapi_msk = Some(new_msk);
                        new_msk.zeroize();
                        if msk_changed {
                            self.gtk_rx_pn.fill(0);
                            self.wapi_msk_rx_pn = 0;
                        }
                    }
                    if let Some(ref mut m) = msk {
                        m.zeroize();
                    }
                    if self.wapi_usk.is_some()
                        && self.active_key_mgmt == WPA_KEY_MGMT_WAPI
                        && addr1 == self.sta_mac
                    {
                        self.state = StaState::Connected;
                        self.backoff_ms = 0;
                    }
                }
            }
        }
        volatile_zeroize(&mut wai_out);
        Ok(())
    }

    /// Processes a received EAPOL handshake frame out-of-line so the fast
    /// Ethernet RX path does not reserve `snonce` / `RxEapolAction` stack space.
    #[inline(never)]
    fn handle_rx_eapol(
        &mut self,
        rx: EapolRxRef<'_>,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        let EapolRxRef {
            bssid,
            parsed,
            raw_mpdu,
            from_scratch,
            start: eapol_start,
            len: eapol_len,
            ccmp,
        } = rx;
        // EAPOL must be unicast to sta_mac; once PTK is active or
        // Connected, EAPOL MUST be CCMP-protected (CVE-2020-26140).
        if parsed.addr1 != self.sta_mac {
            if from_scratch {
                volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
            }
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let wps_unencrypted_ok = {
            #[cfg(feature = "wps-dpp")]
            {
                self.wps_enrollee.is_some()
                    && !self.has_ptk()
                    && self.active_key_mgmt == WPA_KEY_MGMT_NONE
            }
            #[cfg(not(feature = "wps-dpp"))]
            {
                false
            }
        };
        if !wps_unencrypted_ok
            && (self.state == StaState::Connected || self.has_ptk())
            && (!parsed.is_protected || ccmp.is_none())
        {
            if from_scratch {
                volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
            }
            return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
        }

        #[cfg(feature = "enterprise-eap")]
        if matches!(
            self.active_key_mgmt,
            WPA_KEY_MGMT_IEEE8021X
                | WPA_KEY_MGMT_IEEE8021X_SHA256
                | WPA_KEY_MGMT_IEEE8021X_SUITE_B_192
        ) && !self.eap_authenticated
        {
            if let Some(ref mut eap) = self.eap_client {
                let eapol_payload = if from_scratch {
                    &self.tx_buf[eapol_start..eapol_start + eapol_len]
                } else {
                    &raw_mpdu[eapol_start..eapol_start + eapol_len]
                };
                // EAPOL-Key (type 3) only starts once MSK is derived; route type 0 (EAP-Packet) to EapClient.
                if eapol_payload.get(1).copied() == Some(0) {
                    let resp_opt = match eap.handle_eapol(eapol_payload) {
                        Ok(r) => r,
                        Err(_) => {
                            if from_scratch {
                                volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
                            }
                            self.wpa.clear_pmk();
                            let _ = self.handle_disconnection(now_ms, sink);
                            return Err(StaError::InvalidConfig);
                        }
                    };
                    if eap.is_succeeded() {
                        if let Some(msk) = eap.msk() {
                            if self.active_key_mgmt == WPA_KEY_MGMT_IEEE8021X_SUITE_B_192 {
                                let mut pmk48 = [0u8; 48];
                                pmk48.copy_from_slice(&msk[..48]);
                                self.wpa.set_pmk_48(&pmk48);
                                volatile_zeroize(&mut pmk48);
                            } else {
                                let mut pmk = [0u8; 32];
                                pmk.copy_from_slice(&msk[..32]);
                                self.wpa.set_pmk(&pmk);
                                volatile_zeroize(&mut pmk);
                            }
                            self.eap_authenticated = true;
                        }
                    }
                    if from_scratch {
                        volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
                    }
                    if let Some(resp) = resp_opt {
                        let seq = self.next_seq();
                        let mpdu_len = eth_parts_to_80211_data_tid_with_key(
                            &mut self.tx_buf,
                            EthTxHeader {
                                da: bssid,
                                sa: self.sta_mac,
                                ethertype: [0x88, 0x8E],
                            },
                            &resp,
                            bssid,
                            seq,
                            0,
                            None,
                        )?;
                        sink.send_mpdu(
                            &self.tx_buf[..mpdu_len],
                            self.rate_ctrl.mgmt_rate(),
                            true,
                            now_ms,
                        )?;
                    }
                    return Ok(());
                }
            }
            if from_scratch {
                volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
            }
            return Ok(());
        }

        #[cfg(feature = "wps-dpp")]
        if let Some(ref mut wps) = self.wps_enrollee {
            let eapol_payload = if from_scratch {
                &self.tx_buf[eapol_start..eapol_start + eapol_len]
            } else {
                &raw_mpdu[eapol_start..eapol_start + eapol_len]
            };
            // EAP-Packet (type 0) -> EAP-Request (code 1) carrying WSC TLV payload after 4B EAP + 1B type (+ 9B expanded header if type==254).
            if eapol_payload.len() >= 9 && eapol_payload[1] == 0 && eapol_payload[4] == 1 {
                let eap_id = eapol_payload[5];
                let wsc_offset = if eapol_payload[8] == 254 {
                    if eapol_payload.len() < 18 {
                        if from_scratch {
                            volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
                        }
                        return Err(StaError::Frame(FrameError::MalformedHeader));
                    }
                    18
                } else {
                    9
                };
                let mut wsc_out = [0u8; 512];
                let step_res = if eapol_payload[8] == 1 {
                    // EAP-Request/Identity -> send WSC M1
                    wps.build_m1(&mut wsc_out)
                        .map(WpsStep::SendMessage)
                        .map_err(|_| StaError::InvalidConfig)
                } else {
                    wps.handle_message(&eapol_payload[wsc_offset..], &mut wsc_out)
                        .map_err(|_| StaError::InvalidConfig)
                };
                let step = match step_res {
                    Ok(s) => s,
                    Err(e) => {
                        volatile_zeroize(&mut wsc_out);
                        if from_scratch {
                            volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
                        }
                        return Err(e);
                    }
                };
                let tx_len = match step {
                    WpsStep::SendMessage(n) => n,
                    WpsStep::Done {
                        tx_len,
                        mut credential,
                    } => {
                        if let Some(ref mut old_cred) = self.wps_credential {
                            old_cred.zeroize();
                        }
                        self.wps_credential = Some(credential);
                        credential.zeroize();
                        tx_len
                    }
                };
                if from_scratch {
                    volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
                }
                if tx_len > wsc_out.len() {
                    volatile_zeroize(&mut wsc_out);
                    return Err(StaError::BufferTooSmall);
                }
                let eap_total = 14 + tx_len;
                let mut eapol_frame = [0u8; 530];
                eapol_frame[0] = 1; // EAPOL v1
                eapol_frame[1] = 0; // EAP-Packet
                eapol_frame[2..4].copy_from_slice(&(eap_total as u16).to_be_bytes());
                eapol_frame[4] = 2; // EAP-Response
                eapol_frame[5] = eap_id;
                eapol_frame[6..8].copy_from_slice(&(eap_total as u16).to_be_bytes());
                eapol_frame[8] = 254; // Expanded
                eapol_frame[9..12].copy_from_slice(&[0x00, 0x37, 0x2A]);
                eapol_frame[12..16].copy_from_slice(&1u32.to_be_bytes());
                eapol_frame[16..18].copy_from_slice(&[0x04, 0x00]); // WSC_MSG
                eapol_frame[18..18 + tx_len].copy_from_slice(&wsc_out[..tx_len]);
                volatile_zeroize(&mut wsc_out);
                let seq = self.next_seq();
                let mpdu_res = eth_parts_to_80211_data_tid_with_key(
                    &mut self.tx_buf,
                    EthTxHeader {
                        da: bssid,
                        sa: self.sta_mac,
                        ethertype: [0x88, 0x8E],
                    },
                    &eapol_frame[..4 + eap_total],
                    bssid,
                    seq,
                    0,
                    None,
                );
                volatile_zeroize(&mut eapol_frame);
                let mpdu_len = mpdu_res?;
                sink.send_mpdu(
                    &self.tx_buf[..mpdu_len],
                    self.rate_ctrl.mgmt_rate(),
                    true,
                    now_ms,
                )?;
                return Ok(());
            }
        }

        let mut snonce = [0u8; 32];
        let mut offset = 0;
        while offset < 32 {
            let r = match sink.hw_random_u32() {
                Ok(val) => val,
                Err(e) => {
                    volatile_zeroize(&mut snonce);
                    if from_scratch {
                        volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
                    }
                    return Err(e);
                }
            };
            let bytes = r.to_le_bytes();
            let rem = 32 - offset;
            let to_copy = if rem < 4 { rem } else { 4 };
            snonce[offset..offset + to_copy].copy_from_slice(&bytes[..to_copy]);
            offset += to_copy;
        }

        let act_res = {
            let eapol_payload = if from_scratch {
                &self.tx_buf[eapol_start..eapol_start + eapol_len]
            } else {
                &raw_mpdu[eapol_start..eapol_start + eapol_len]
            };
            self.wpa.on_rx_eapol(&bssid, eapol_payload, &snonce)
        };
        volatile_zeroize(&mut snonce);
        if from_scratch {
            volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
        }
        let act = act_res?;
        match act {
            RxEapolAction::Ignore => {}
            RxEapolAction::SendFrame(txf) => {
                if txf.len > txf.data.len() {
                    return Err(StaError::BufferTooSmall);
                }

                let seq = self.next_seq();
                let tx_pn = if self.has_ptk() {
                    Some(self.allocate_ptk_tx_pn(now_ms, sink)?)
                } else {
                    None
                };
                let mpdu_len = if let (Some(ref tk), Some(pn)) = (&self.ptk_gcmp256, tx_pn) {
                    let mut eth_scratch = [0u8; 400];
                    let eth_len = 14 + txf.len;
                    if eth_len > eth_scratch.len() {
                        return Err(StaError::BufferTooSmall);
                    }
                    eth_scratch[..6].copy_from_slice(&bssid);
                    eth_scratch[6..12].copy_from_slice(&self.sta_mac);
                    eth_scratch[12..14].copy_from_slice(&[0x88, 0x8E]);
                    eth_scratch[14..eth_len].copy_from_slice(&txf.data[..txf.len]);
                    let res = Self::encode_gcmp256_eth_mpdu_into(
                        tk,
                        &self.sta_mac,
                        (bssid, pn, seq),
                        0,
                        &eth_scratch[..eth_len],
                        &mut self.tx_buf,
                    );
                    volatile_zeroize(&mut eth_scratch[..eth_len]);
                    res?
                } else {
                    let tx_key = match (&self.ptk, tx_pn) {
                        (Some(ref tk), Some(pn)) => Some((tk.expanded(), 0u8, pn)),
                        _ => None,
                    };
                    eth_parts_to_80211_data_tid_with_key(
                        &mut self.tx_buf,
                        EthTxHeader {
                            da: bssid,
                            sa: self.sta_mac,
                            ethertype: [0x88, 0x8E],
                        },
                        &txf.data[..txf.len],
                        bssid,
                        seq,
                        0,
                        tx_key,
                    )?
                };
                let send_res = sink.send_mpdu(
                    &self.tx_buf[..mpdu_len],
                    self.rate_ctrl.mgmt_rate(),
                    true,
                    now_ms,
                );
                let tx_failed = send_res.is_err();
                let done_act = self.wpa.on_eapol_tx_complete(tx_failed);
                self.handle_tx_done_action(done_act, now_ms, sink)?;
                send_res?;
            }
            RxEapolAction::Deauth(reason) => {
                let seq = self.next_seq();
                let len = build_deauth(&mut self.tx_buf, bssid, self.sta_mac, reason as u16, seq)?;
                let _ = sink.send_mpdu(
                    &self.tx_buf[..len],
                    self.rate_ctrl.mgmt_rate(),
                    false,
                    now_ms,
                );
                self.handle_disconnection(now_ms, sink)?;
            }
        }
        Ok(())
    }

    // DEVIATION R4-2: Atomic PTK/GTK/IGTK installation and zeroization handler exceeds 60 lines (~112 lines) to keep key lifecycle and rollback in one linear match arm. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in sta_fsm.rs is below 2.0 and S-5 forbids modifying untouched functions; cipher, key-length, IGTK, and PTK preconditions return Err before Connected. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R9-6: Trait object sink (&mut dyn StaTxSink) matches state-machine sink interface with a strictly one-way acyclic call graph. Approved by Jose Molina on 2026-12-14.
    fn handle_tx_done_action(
        &mut self,
        action: TxDoneAction,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        match action {
            TxDoneAction::None | TxDoneAction::TxFailed => Ok(()),
            TxDoneAction::InstallAndComplete(install) => {
                // Reject unsupported key algorithms instead of silently
                // skipping installation and entering an unkeyed Connected state.
                if install.install_ptk
                    && !((install.ptk_alg == WIFI_WPA_ALG_CCMP && install.ptk_key_len >= 16)
                        || (install.ptk_alg == WIFI_WPA_ALG_GCMP_256 && install.ptk_key_len == 32))
                {
                    // Secondary disconnect cleanup failure must not mask the primary handshake error.
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::Handshake(HandshakeError::BadParam));
                }
                if install.gtk_len > 0
                    && !((install.gtk_alg == WIFI_WPA_ALG_CCMP && install.gtk_len >= 16)
                        || (install.gtk_alg == WIFI_WPA_ALG_GCMP_256 && install.gtk_len == 32))
                {
                    // Secondary disconnect cleanup failure must not mask the primary handshake error.
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::Handshake(HandshakeError::BadParam));
                }

                if install.install_ptk {
                    if install.ptk_alg == WIFI_WPA_ALG_GCMP_256 {
                        let mut tk = [0u8; 32];
                        tk.copy_from_slice(&install.ptk_key[..32]);
                        let same_ptk = self
                            .ptk_gcmp256
                            .as_ref()
                            .is_some_and(|existing| ct_eq(existing, &tk));
                        if !same_ptk {
                            self.ptk = None;
                            self.ptk_gcmp256 = Some(tk);
                            self.ptk_tx_pn = 0;
                            self.unicast_rx_pn_qos.fill(0);
                            self.unicast_rx_replay_qos.fill(CcmpReplayWindow64::new());
                            self.unicast_rx_pn_non_qos = 0;
                            self.mgmt_rx_pn = 0;
                            self.rx_ba.reset();
                            let _ = sink.on_disable_rx_ba(0);
                            self.tx_ba.stop();
                            self.frag_reasm.on_rekey();
                        }
                        volatile_zeroize(&mut tk);
                    } else {
                        let mut tk = [0u8; 16];
                        tk.copy_from_slice(&install.ptk_key[..16]);
                        // KRACK guard (CVE-2017-13077): never reinstall hardware key or reset
                        // TX/RX PNs when reinstalling an identical PTK.
                        let same_ptk = match self.ptk {
                            Some(ref existing) => existing.ct_eq_raw(&tk),
                            None => false,
                        };
                        if !same_ptk {
                            let install_res = if let Some(bssid) =
                                self.selected_candidate.as_ref().map(|c| c.bssid)
                            {
                                sink.on_install_ccmp_key(STA_PTK_KEY_SLOT, 0, bssid, &tk)
                            } else {
                                Ok(())
                            };
                            if let Err(err) = install_res {
                                volatile_zeroize(&mut tk);
                                // Secondary disconnect cleanup failure must not mask the primary key install error.
                                let _ = self.handle_disconnection(now_ms, sink);
                                return Err(err);
                            }
                            self.ptk_gcmp256 = None;
                            self.ptk = Some(InstalledCipherKey::new(&tk));
                            self.ptk_tx_pn = 0;
                            self.unicast_rx_pn_qos.fill(0);
                            self.unicast_rx_replay_qos.fill(CcmpReplayWindow64::new());
                            self.unicast_rx_pn_non_qos = 0;
                            self.mgmt_rx_pn = 0;
                            self.rx_ba.reset();
                            // Hardware RX BA slot 0 teardown error does not abort PTK installation.
                            let _ = sink.on_disable_rx_ba(0);
                            self.tx_ba.stop();
                            self.frag_reasm.on_rekey();
                        }
                        volatile_zeroize(&mut tk);
                    }
                }

                if install.gtk_len >= 16 {
                    let idx = usize::from(install.gtk_idx & 0x03);
                    if install.gtk_alg == WIFI_WPA_ALG_GCMP_256 {
                        let mut gtk_key = [0u8; 32];
                        gtk_key.copy_from_slice(&install.gtk[..32]);
                        let same_gtk = self.gtk_gcmp256[idx]
                            .as_ref()
                            .is_some_and(|existing| ct_eq(existing, &gtk_key));
                        if !same_gtk {
                            self.gtk[idx] = None;
                            self.gtk_gcmp256[idx] = Some(gtk_key);
                            self.gtk_rx_pn[idx] = rsc_to_pn(install.gtk_rsc);
                            self.frag_reasm.on_rekey();
                        }
                        self.active_gtk_id = Some(install.gtk_idx & 0x03);
                        volatile_zeroize(&mut gtk_key);
                    } else {
                        let mut gtk_key = [0u8; 16];
                        gtk_key.copy_from_slice(&install.gtk[..16]);
                        let gtk_kid = install.gtk_idx & 0x03;
                        let gtk_slot = if (gtk_kid & 1) == 1 { 0 } else { 1 };
                        // KRACK guard (CVE-2017-13078): never reinstall hardware key or reset
                        // GTK RX PN on identical GTK reinstall; seed new GTK PN from Key RSC.
                        let same_gtk = match self.gtk[idx] {
                            Some(ref existing) => existing.ct_eq_raw(&gtk_key),
                            None => false,
                        };
                        if !same_gtk {
                            let install_res = if let Some(bssid) =
                                self.selected_candidate.as_ref().map(|c| c.bssid)
                            {
                                sink.on_install_ccmp_key(gtk_slot, gtk_kid, bssid, &gtk_key)
                            } else {
                                Ok(())
                            };
                            if let Err(err) = install_res {
                                volatile_zeroize(&mut gtk_key);
                                // Secondary disconnect cleanup failure must not mask the primary key install error.
                                let _ = self.handle_disconnection(now_ms, sink);
                                return Err(err);
                            }
                            self.gtk_gcmp256[idx] = None;
                            self.gtk[idx] = Some(InstalledCipherKey::new(&gtk_key));
                            self.gtk_rx_pn[idx] = rsc_to_pn(install.gtk_rsc);
                            self.frag_reasm.on_rekey();
                        }
                        self.active_gtk_id = Some(gtk_kid);
                        volatile_zeroize(&mut gtk_key);
                    }
                }

                if install.has_igtk {
                    let (bip_cipher, igtk_len) = if install.igtk_len == 32
                        || self.active_key_mgmt == WPA_KEY_MGMT_IEEE8021X_SUITE_B_192
                    {
                        if install.igtk_len != 32 {
                            let _ = self.handle_disconnection(now_ms, sink);
                            return Err(StaError::Handshake(HandshakeError::BadParam));
                        }
                        (BipCipher::Gmac256, 32usize)
                    } else {
                        if install.igtk_len != 16 {
                            let _ = self.handle_disconnection(now_ms, sink);
                            return Err(StaError::Handshake(HandshakeError::BadParam));
                        }
                        (BipCipher::Cmac128, 16usize)
                    };
                    let same_igtk = self.igtk.as_ref().is_some_and(|existing| {
                        existing.matches_key(install.igtk_idx, &install.igtk[..igtk_len])
                    });
                    if !same_igtk {
                        let ipn = (install.igtk_pn[0] as u64)
                            | ((install.igtk_pn[1] as u64) << 8)
                            | ((install.igtk_pn[2] as u64) << 16)
                            | ((install.igtk_pn[3] as u64) << 24)
                            | ((install.igtk_pn[4] as u64) << 32)
                            | ((install.igtk_pn[5] as u64) << 40);
                        match IgtkState::new(
                            install.igtk_idx,
                            &install.igtk[..igtk_len],
                            bip_cipher,
                            ipn,
                        ) {
                            Ok(igtk_state) => self.igtk = Some(igtk_state),
                            Err(_) => {
                                // Secondary disconnect cleanup failure must not mask the primary handshake error.
                                let _ = self.handle_disconnection(now_ms, sink);
                                return Err(StaError::Handshake(HandshakeError::BadParam));
                            }
                        }
                    }
                }

                if install.notify_auth_done {
                    if !self.has_ptk() {
                        // Secondary disconnect cleanup failure must not mask the primary handshake error.
                        let _ = self.handle_disconnection(now_ms, sink);
                        return Err(StaError::Handshake(HandshakeError::BadParam));
                    }
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        self.clear_bssid_failure(bssid);
                    }
                    self.wpa.on_connected();
                    self.state = StaState::Connected;
                    self.last_beacon_ms = now_ms.max(1);
                    self.ps.note_activity(now_ms);
                    self.consecutive_keepalive_failures = 0;
                    self.last_connected_channel = self.selected_candidate.map(|c| c.channel);
                    self.backoff_ms = INITIAL_BACKOFF_MS;
                }
                Ok(())
            }
        }
    }

    fn handle_disconnection(
        &mut self,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        let was_connected = self.state == StaState::Connected;
        if matches!(
            self.state,
            StaState::AuthWait
                | StaState::SaeCommitWait
                | StaState::SaeConfirmWait
                | StaState::AssocWait
                | StaState::FourWayWait
        ) {
            if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                self.record_bssid_failure(bssid);
            }
        }
        self.selected_candidate = None;
        self.reset_crypto_and_keys();
        let _ = sink.on_clear_crypto_keys();
        self.wpa.on_disconnected();
        self.rate_ctrl.set_ht_capable(false, 0);
        self.last_beacon_ms = 0;
        self.last_ack_ms = 0;
        self.last_beacon_probe_ms = 0;
        self.consecutive_keepalive_failures = 0;
        self.state = StaState::Disconnected;
        if was_connected && self.backoff_ms == 0 {
            // Fast 50 ms initial reconnect after an unexpected live link drop
            // (10x faster than RECONNECT_BACKOFF_STEP_MS while giving the AP a
            // brief teardown window and keeping `Disconnected` observable).
            const FIRST_DROP_RECONNECT_MS: u64 = 50;
            self.reconnect_due_ms = now_ms.saturating_add(FIRST_DROP_RECONNECT_MS);
            self.backoff_ms = RECONNECT_BACKOFF_STEP_MS;
        } else {
            let delay = if self.backoff_ms == 0 {
                RECONNECT_BACKOFF_STEP_MS
            } else {
                self.backoff_ms
            };
            self.reconnect_due_ms = now_ms.saturating_add(delay);
            self.backoff_ms = Self::next_backoff_ms(delay);
        }
        Ok(())
    }

    fn record_bssid_failure(&mut self, bssid: [u8; 6]) {
        let mut i = 0;
        while i < self.failed_bssid_len {
            if self.failed_bssids[i] == bssid {
                self.failed_bssid_counts[i] = self.failed_bssid_counts[i].saturating_add(1).min(16);
                return;
            }
            i += 1;
        }
        if self.failed_bssid_len < MAX_FAILED_BSSIDS {
            self.failed_bssids[self.failed_bssid_len] = bssid;
            self.failed_bssid_counts[self.failed_bssid_len] = 1;
            self.failed_bssid_len += 1;
        } else {
            // Evict the entry with the smallest failure count.
            let mut min_idx = 0;
            let mut min_cnt = self.failed_bssid_counts[0];
            let mut j = 1;
            while j < MAX_FAILED_BSSIDS {
                if self.failed_bssid_counts[j] < min_cnt {
                    min_cnt = self.failed_bssid_counts[j];
                    min_idx = j;
                }
                j += 1;
            }
            self.failed_bssids[min_idx] = bssid;
            self.failed_bssid_counts[min_idx] = 1;
        }
    }

    fn clear_bssid_failure(&mut self, bssid: [u8; 6]) {
        let mut i = 0;
        while i < self.failed_bssid_len {
            if self.failed_bssids[i] == bssid {
                let last = self.failed_bssid_len - 1;
                self.failed_bssids[i] = self.failed_bssids[last];
                self.failed_bssid_counts[i] = self.failed_bssid_counts[last];
                self.failed_bssids[last] = [0u8; 6];
                self.failed_bssid_counts[last] = 0;
                self.failed_bssid_len = last;
                return;
            }
            i += 1;
        }
    }

    fn bssid_failure_count(&self, bssid: [u8; 6]) -> u8 {
        let mut i = 0;
        while i < self.failed_bssid_len {
            if self.failed_bssids[i] == bssid {
                return self.failed_bssid_counts[i];
            }
            i += 1;
        }
        0
    }

    fn hw_random_bytes_32(sink: &mut dyn StaTxSink) -> Result<[u8; 32], StaError> {
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 8 {
            match sink.hw_random_u32() {
                Ok(word) => {
                    let off = i * 4;
                    out[off..off + 4].copy_from_slice(&word.to_le_bytes());
                }
                Err(e) => {
                    volatile_zeroize(&mut out);
                    return Err(e);
                }
            }
            i += 1;
        }
        Ok(out)
    }

    fn reset_crypto_and_keys(&mut self) {
        self.sae = None;
        self.owe = None;
        self.sae_commit_cached = None;
        self.wpa.clear_pmk();
        if let Some(ref mut pending_ptk) = self.ft_pending_ptk {
            pending_ptk.zeroize();
        }
        self.ft_pending_ptk = None;
        volatile_zeroize(&mut self.ft_anonce);
        volatile_zeroize(&mut self.ft_snonce);
        self.ft_target_bssid = None;
        self.ft_target_channel = 0;
        self.ft_ctx.zeroize();
        self.ft_ctx = FtKeyContext::empty();
        self.ft_mdid = None;
        self.ptk = None;
        self.clear_gcmp256_keys();
        self.ptk_tx_pn = 0;
        self.unicast_rx_pn_qos.fill(0);
        self.unicast_rx_replay_qos.fill(CcmpReplayWindow64::new());
        self.unicast_rx_pn_non_qos = 0;
        self.rx_ba.reset();
        self.tx_ba.stop();
        self.addba_backoff_until_ms = 0;
        self.addba_backoff_ms = 0;
        for slot in &mut self.gtk {
            *slot = None;
        }
        self.gtk_rx_pn.fill(0);
        self.active_gtk_id = None;
        self.igtk = None;
        self.mgmt_rx_pn = 0;
        self.aid = 0;
        #[cfg(feature = "enterprise-eap")]
        {
            self.eap_authenticated = false;
            if let Some(ref mut eap) = self.eap_client {
                eap.reset();
            }
        }
        #[cfg(feature = "wps-dpp")]
        {
            self.wps_enrollee = None;
            if let Some(ref mut cred) = self.wps_credential {
                cred.zeroize();
            }
            self.wps_credential = None;
            self.dpp_enrollee = None;
            if let Some(ref mut cfg) = self.dpp_config {
                cfg.zeroize();
            }
            self.dpp_config = None;
        }
        #[cfg(feature = "wapi")]
        {
            self.wapi_sm = None;
            if let Some(ref mut usk) = self.wapi_usk {
                usk.zeroize();
            }
            self.wapi_usk = None;
            if let Some(ref mut msk) = self.wapi_msk {
                msk.zeroize();
            }
            self.wapi_msk = None;
            self.wapi_usk_rx_pn = 0;
            self.wapi_msk_rx_pn = 0;
        }
    }

    fn pmf_params_for_akm(&self, akm: u32) -> (u32, u16) {
        if akm == WPA_KEY_MGMT_IEEE8021X_SUITE_B_192 {
            return (WPA_CIPHER_AES_GMAC_256, PmfConfig::Required.rsn_caps());
        }
        let eff = if (akm
            & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE | WPA_KEY_MGMT_OWE | WPA_KEY_MGMT_SAE_PK))
            != 0
        {
            PmfConfig::Required
        } else {
            self.config.pmf
        };
        match eff {
            PmfConfig::Disabled => (0, 0),
            PmfConfig::Capable | PmfConfig::Required => (WPA_CIPHER_AES_128_CMAC, eff.rsn_caps()),
        }
    }

    fn handle_rx_gcmp256_data_frame(
        &mut self,
        raw_mpdu: &[u8],
        bssid: [u8; 6],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
        eth_out: &mut [u8],
    ) -> Result<Option<usize>, StaError> {
        let parsed = parse_80211_header(raw_mpdu)?;
        if !parsed.from_ds || parsed.to_ds || parsed.addr2 != bssid {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let is_group = (parsed.addr1[0] & 0x01) != 0;
        if !is_group && parsed.addr1 != self.sta_mac {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let qos_tid = if (parsed.subtype & 0x08) != 0 && raw_mpdu.len() >= 26 {
            Some(raw_mpdu[24] & 0x0F)
        } else {
            None
        };
        let payload = parsed.payload;
        if payload.len() < GCMP_HDR_LEN + GCMP_MIC_LEN {
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let wire_key_id = (payload[3] >> 6) & 0x03;
        let key = if is_group {
            self.gtk_gcmp256[usize::from(wire_key_id)]
                .as_ref()
                .ok_or(StaError::Frame(FrameError::MissingKey))?
        } else {
            self.ptk_gcmp256
                .as_ref()
                .ok_or(StaError::Frame(FrameError::MissingKey))?
        };
        let mut plain = [0u8; 1600];
        let (plain_len, pn, key_id) = gcmp_decrypt_mpdu(key, raw_mpdu, &mut plain)
            .map_err(|_| StaError::Frame(FrameError::InvalidCrcOrMic))?;
        if is_group {
            let idx = usize::from(key_id & 0x03);
            if pn <= self.gtk_rx_pn[idx] {
                volatile_zeroize(&mut plain[..plain_len]);
                return Err(StaError::ReplayDetected);
            }
            self.gtk_rx_pn[idx] = pn;
        } else {
            match qos_tid {
                Some(tid) => {
                    let idx = usize::from(tid & 0x0F);
                    if !self.unicast_rx_replay_qos[idx].check_and_accept(pn) {
                        volatile_zeroize(&mut plain[..plain_len]);
                        return Err(StaError::ReplayDetected);
                    }
                    self.unicast_rx_pn_qos[idx] = self.unicast_rx_replay_qos[idx].max_pn();
                }
                None => {
                    if pn <= self.unicast_rx_pn_non_qos {
                        volatile_zeroize(&mut plain[..plain_len]);
                        return Err(StaError::ReplayDetected);
                    }
                    self.unicast_rx_pn_non_qos = pn;
                }
            }
        }
        if plain_len < 8 || plain[..6] != [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
            volatile_zeroize(&mut plain[..plain_len]);
            return Err(StaError::Frame(FrameError::MalformedHeader));
        }
        let ethertype = [plain[6], plain[7]];
        let body_len = plain_len - 8;
        if ethertype == [0x88, 0x8E] {
            if parsed.addr1 != self.sta_mac {
                volatile_zeroize(&mut plain[..plain_len]);
                return Err(StaError::Frame(FrameError::MalformedHeader));
            }
            if 8 + body_len > self.tx_buf.len() {
                volatile_zeroize(&mut plain[..plain_len]);
                return Err(StaError::BufferTooSmall);
            }
            self.tx_buf[..body_len].copy_from_slice(&plain[8..plain_len]);
            volatile_zeroize(&mut plain[..plain_len]);
            let rx = EapolRxRef {
                bssid,
                parsed: &parsed,
                raw_mpdu,
                from_scratch: true,
                start: 0,
                len: body_len,
                ccmp: Some(CcmpRxMeta {
                    pn,
                    key_id,
                    qos_tid,
                }),
            };
            self.handle_rx_eapol(rx, now_ms, sink)?;
            return Ok(None);
        }
        if self.state != StaState::Connected {
            volatile_zeroize(&mut plain[..plain_len]);
            return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
        }
        let eth_total = 14 + body_len;
        if eth_total > eth_out.len() {
            volatile_zeroize(&mut plain[..plain_len]);
            return Err(StaError::BufferTooSmall);
        }
        eth_out[0..6].copy_from_slice(&parsed.addr1);
        eth_out[6..12].copy_from_slice(&parsed.addr3);
        eth_out[12..14].copy_from_slice(&ethertype);
        eth_out[14..eth_total].copy_from_slice(&plain[8..plain_len]);
        volatile_zeroize(&mut plain[..plain_len]);
        self.last_tx_or_rx_ms = now_ms;
        self.last_beacon_ms = now_ms.max(1);
        self.consecutive_keepalive_failures = 0;
        Ok(Some(eth_total))
    }

    fn handle_connected_action_body(
        &mut self,
        addr2: [u8; 6],
        body: &[u8],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        if let Ok((dialog_token, tid_param_set, _, start_seq)) = parse_addba_req_body(body) {
            if let Some(cand) = self.selected_candidate {
                if addr2 == cand.bssid {
                    let tid = ((tid_param_set >> 2) & 0x0F) as u8;
                    let req_win = ((tid_param_set >> 6) & 0x03FF).clamp(1, STA_BA_WIN as u16) as u8;
                    let seq = self.next_seq();
                    let can_accept_tid =
                        cand.ht_capable && (!self.rx_ba.is_active() || self.rx_ba.tid() == tid);
                    let mut accepted_ba = false;
                    let len = if can_accept_tid
                        && sink
                            .on_enable_rx_ba(0, cand.bssid, tid, start_seq, req_win)
                            .is_ok()
                    {
                        accepted_ba = true;
                        build_addba_resp(
                            &mut self.tx_buf,
                            cand.bssid,
                            self.sta_mac,
                            dialog_token,
                            tid_param_set,
                            0,
                            u16::from(req_win),
                            seq,
                        )?
                    } else {
                        build_addba_decline(
                            &mut self.tx_buf,
                            cand.bssid,
                            self.sta_mac,
                            dialog_token,
                            tid_param_set,
                            seq,
                        )?
                    };
                    if self.send_action_mpdu(len, now_ms, sink).is_ok() {
                        if accepted_ba {
                            self.rx_ba.start(tid, start_seq, req_win);
                        }
                    } else if accepted_ba {
                        // Rollback result does not change recovery when ADDBA Response TX slot is busy.
                        let _ = sink.on_disable_rx_ba(0);
                    }
                }
            }
        } else if let Some(csa) = parse_csa_action(body).or_else(|| {
            if body.len() >= 2 && body[0] == 9 && body[1] == 4 {
                crate::roam_11kvr::parse_ext_csa_ie(&body[2..])
            } else {
                None
            }
        }) {
            if let Some(cand) = self.selected_candidate {
                if addr2 == cand.bssid {
                    self.pending_ap_csa = Some((csa.new_channel, csa.count));
                    if let Some(new_ch) = self.csa_state.arm(csa) {
                        self.current_channel = new_ch;
                        self.last_connected_channel = Some(new_ch);
                        sink.on_channel_switch(new_ch)?;
                    }
                }
            }
        } else if let Some((_, count)) = self
            .selected_candidate
            .filter(|cand| addr2 == cand.bssid)
            .and_then(|_| parse_neighbor_report_resp(body, &mut self.neighbors))
        {
            self.neighbor_count = count;
        } else if let Some(btm) = parse_btm_req(body) {
            if let Some(cand) = self.selected_candidate {
                if addr2 == cand.bssid {
                    let btm_target = (btm.candidate_count > 0).then(|| btm.candidates[0]);
                    let seq = self.next_seq();
                    let resp_len = build_btm_resp(
                        &mut self.tx_buf,
                        cand.bssid,
                        self.sta_mac,
                        btm.dialog_token,
                        if btm_target.is_some() { 0 } else { 1 },
                        0,
                        btm_target.map(|t| t.bssid),
                        seq,
                    )?;
                    // Best-effort 802.11v BTM Response TX before roaming to the target AP.
                    let _ = self.send_action_mpdu(resp_len, now_ms, sink);
                    if let Some(t) = btm_target {
                        if t.channel >= 1
                            && t.channel <= self.country.max_channel()
                            && self.ft_ctx.has_r0
                        {
                            if let Some((mdid, ft_capab)) = self.ft_mdid {
                                let mut r0kh = [0u8; 48];
                                let r0_len = self.ft_ctx.r0kh_id_len;
                                r0kh[..r0_len].copy_from_slice(&self.ft_ctx.r0kh_id[..r0_len]);
                                let mut snonce = [0u8; 32];
                                for chunk in snonce.as_chunks_mut::<4>().0 {
                                    chunk.copy_from_slice(&sink.hw_random_u32()?.to_le_bytes());
                                }
                                self.ft_snonce = snonce;
                                let (mgmt_group_supp, rsn_caps) =
                                    self.pmf_params_for_akm(self.active_key_mgmt);
                                let mut rsn_buf = [0u8; 32];
                                let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
                                    WPA_PROTO_RSN,
                                    WPA_CIPHER_CCMP,
                                    WPA_CIPHER_CCMP,
                                    self.active_key_mgmt,
                                    rsn_caps,
                                    mgmt_group_supp,
                                    &mut rsn_buf,
                                )
                                .unwrap_or(0);
                                let auth_seq = self.next_seq();
                                let auth_len = build_ft_auth_req(
                                    &mut self.tx_buf,
                                    t.bssid,
                                    self.sta_mac,
                                    auth_seq,
                                    &rsn_buf[..rsn_len],
                                    mdid,
                                    ft_capab,
                                    &self.ft_snonce,
                                    &r0kh[..r0_len],
                                )?;
                                sink.on_channel_switch(t.channel)?;
                                if let Err(err) = sink.send_mpdu(
                                    &self.tx_buf[..auth_len],
                                    self.rate_ctrl.mgmt_rate(),
                                    true,
                                    now_ms,
                                ) {
                                    let _ = sink.on_channel_switch(self.current_channel);
                                    return Err(err);
                                }
                                self.ft_target_bssid = Some(t.bssid);
                                self.ft_target_channel = t.channel;
                                self.state = StaState::FtAuthWait;
                                self.state_entered_ms = now_ms;
                                self.last_mgmt_tx_ms = now_ms;
                            }
                        }
                    }
                }
            }
        } else if let Ok((dialog_token, status, ba_param_set, _timeout)) =
            parse_addba_resp_body(body)
        {
            if self.state == StaState::Connected {
                if let Some(cand) = self.selected_candidate {
                    let resp_tid = ((ba_param_set >> 2) & 0x0F) as u8;
                    if addr2 == cand.bssid
                        && self.tx_ba.is_pending()
                        && dialog_token == self.tx_ba.dialog_token()
                        && (status != 0 || resp_tid == self.tx_ba.tid())
                    {
                        self.last_addba_resp_status = Some(status);
                        if self.tx_ba.on_addba_resp(dialog_token, status, ba_param_set) {
                            self.addba_backoff_ms = 0;
                            self.addba_backoff_until_ms = 0;
                        } else if status != 0 {
                            const ADDBA_BACKOFF_MIN_MS: u64 = 1_000;
                            const ADDBA_BACKOFF_MAX_MS: u64 = 60_000;
                            let next = if self.addba_backoff_ms == 0 {
                                ADDBA_BACKOFF_MIN_MS
                            } else {
                                self.addba_backoff_ms
                                    .saturating_mul(2)
                                    .min(ADDBA_BACKOFF_MAX_MS)
                            };
                            self.addba_backoff_ms = next;
                            self.addba_backoff_until_ms = now_ms.saturating_add(next);
                        }
                    }
                }
            }
        } else if let Ok((tid, initiator, _reason)) = parse_delba_body(body) {
            if let Some(cand) = self.selected_candidate {
                if addr2 == cand.bssid {
                    if initiator && self.rx_ba.is_active() && tid == self.rx_ba.tid() {
                        self.rx_ba.stop();
                        // Hardware RX BA slot 0 teardown error does not block software reorder flush.
                        let _ = sink.on_disable_rx_ba(0);
                    } else if !initiator
                        && (self.tx_ba.is_active() || self.tx_ba.is_pending())
                        && tid == self.tx_ba.tid()
                    {
                        const ADDBA_BACKOFF_MIN_MS: u64 = 1_000;
                        const ADDBA_BACKOFF_MAX_MS: u64 = 60_000;
                        self.tx_ba.stop();
                        let next = if self.addba_backoff_ms == 0 {
                            ADDBA_BACKOFF_MIN_MS
                        } else {
                            self.addba_backoff_ms
                                .saturating_mul(2)
                                .min(ADDBA_BACKOFF_MAX_MS)
                        };
                        self.addba_backoff_ms = next;
                        self.addba_backoff_until_ms = now_ms.saturating_add(next);
                    }
                }
            }
        }
        Ok(())
    }

    fn send_action_mpdu(
        &mut self,
        plain_len: usize,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        if plain_len > 24
            && self.pmf_active()
            && is_robust_mgmt_action_category(Some(self.tx_buf[24]))
        {
            if !self.has_ptk() {
                return Err(StaError::NotConnected);
            }
            let mut plain = [0u8; 512];
            if plain_len > plain.len() {
                return Err(StaError::Frame(FrameError::BufferTooSmall));
            }
            plain[..plain_len].copy_from_slice(&self.tx_buf[..plain_len]);
            let pn_res = self.allocate_ptk_tx_pn(now_ms, sink);
            let enc_res = pn_res.and_then(|pn| {
                let mut hdr = [0u8; 24];
                hdr.copy_from_slice(&plain[..24]);
                hdr[1] |= 0x40;
                if let Some(ref tk) = self.ptk_gcmp256 {
                    gcmp_encrypt_mpdu(tk, 0, pn, &hdr, &plain[24..plain_len], &mut self.tx_buf)
                        .map_err(|_| StaError::Frame(FrameError::BufferTooSmall))
                } else if let Some(ref ptk) = self.ptk {
                    let mut ptk_bytes = *ptk.as_bytes();
                    let r = encrypt_protected_mgmt_ccmp(
                        &ptk_bytes,
                        pn,
                        &hdr,
                        &plain[24..plain_len],
                        &mut self.tx_buf,
                    )
                    .map_err(StaError::Frame);
                    volatile_zeroize(&mut ptk_bytes);
                    r
                } else {
                    Err(StaError::NotConnected)
                }
            });
            volatile_zeroize(&mut plain[..plain_len]);
            let enc_len = enc_res?;
            return sink.send_mpdu(
                &self.tx_buf[..enc_len],
                self.rate_ctrl.mgmt_rate(),
                true,
                now_ms,
            );
        }
        sink.send_mpdu(
            &self.tx_buf[..plain_len],
            self.rate_ctrl.mgmt_rate(),
            true,
            now_ms,
        )
    }

    fn send_protected_sa_query_resp(
        &mut self,
        bssid: [u8; 6],
        tx_id: [u8; 2],
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        if !self.has_ptk() {
            return Ok(());
        }
        let pn = self.ptk_tx_pn.saturating_add(1);
        if pn > MAX_CCMP_PN {
            return Err(StaError::InvalidConfig);
        }
        self.ptk_tx_pn = pn;
        let seq = self.next_seq();
        let mut plain = [0u8; 32];
        let enc_res = build_sa_query_resp(&mut plain, bssid, self.sta_mac, bssid, tx_id, seq)
            .and_then(|plen| {
                let mut hdr = [0u8; 24];
                hdr.copy_from_slice(&plain[..24]);
                if let Some(ref tk) = self.ptk_gcmp256 {
                    gcmp_encrypt_mpdu(tk, 0, pn, &hdr, &plain[24..plen], &mut self.tx_buf)
                        .map_err(|_| FrameError::BufferTooSmall)
                } else if let Some(ref ptk) = self.ptk {
                    let mut ptk_bytes = *ptk.as_bytes();
                    let r = encrypt_protected_mgmt_ccmp(
                        &ptk_bytes,
                        pn,
                        &hdr,
                        &plain[24..plen],
                        &mut self.tx_buf,
                    );
                    volatile_zeroize(&mut ptk_bytes);
                    r
                } else {
                    Err(FrameError::MissingKey)
                }
            });
        volatile_zeroize(&mut plain);
        let enc_len = enc_res?;
        sink.send_mpdu(
            &self.tx_buf[..enc_len],
            self.rate_ctrl.mgmt_rate(),
            true,
            now_ms,
        )
    }

    pub(crate) fn next_seq(&mut self) -> u16 {
        let s = self.seq_num;
        self.seq_num = (self.seq_num + 1) & 0x0FFF;
        s
    }

    pub(crate) fn next_tid_seq(&mut self, tid: u8) -> u16 {
        let idx = usize::from(tid & 0x07);
        let s = self.tid_seq_num[idx];
        self.tid_seq_num[idx] = (s + 1) & 0x0FFF;
        s
    }

    #[cfg(test)]
    pub(crate) fn force_open_connected_for_test(&mut self, bssid: [u8; 6]) {
        self.state = StaState::Connected;
        self.ptk = Some(InstalledCipherKey::new(&[0xBB; 16]));
        self.gtk[1] = Some(InstalledCipherKey::new(&[0xAA; 16]));
        self.active_gtk_id = Some(1);
        self.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 1,
            rssi: -40,
            privacy: false,
            has_ccmp: false,
            has_psk: false,
            group_cipher: 0,
            proto: 0,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 100,
            supported_rates_mask: 0x00FF,
            ht_capable: false,
            ht_mcs_mask: 0,
            ht_cap_info: 0,
            ht_ampdu_params: 0,
            ht_sgi_20: false,
            ht_40mhz: false,
            ht_sgi_40: false,
            ht_sec_offset: HtSecondaryOffset::None,
            mdid: None,
            has_h2e: false,
        });
    }

    fn ensure_cached_pmk(&mut self) -> Result<(), StaError> {
        let ssid = self.config.ssid_bytes();
        let pass = self.config.passphrase_bytes();
        if self.pmk_cached
            && self.pmk_cache_ssid_len == ssid.len()
            && &self.pmk_cache_ssid[..self.pmk_cache_ssid_len] == ssid
            && self.pmk_cache_passphrase_len == pass.len()
            && ct_eq(
                &self.pmk_cache_passphrase[..self.pmk_cache_passphrase_len],
                pass,
            )
        {
            return Ok(());
        }

        let mut pmk = [0u8; 32];
        let mut hex_buf = [0u8; 64];
        if decode_hex_pmk(pass, &mut pmk) {
            encode_hex_pmk(&pmk, &mut hex_buf);
        } else if (8..=63).contains(&pass.len()) {
            if pbkdf2_hmac_sha1(pass, ssid, WPA2_PBKDF2_ITERS, &mut pmk).is_err() {
                volatile_zeroize(&mut pmk);
                return Err(StaError::Handshake(HandshakeError::BadParam));
            }
            encode_hex_pmk(&pmk, &mut hex_buf);
        } else {
            return Err(StaError::InvalidConfig);
        }

        volatile_zeroize(&mut self.cached_pmk);
        volatile_zeroize(&mut self.cached_pmk_hex);
        volatile_zeroize(&mut self.pmk_cache_passphrase);
        self.pmk_cache_ssid.fill(0);

        self.cached_pmk = pmk;
        self.cached_pmk_hex = hex_buf;
        volatile_zeroize(&mut pmk);
        volatile_zeroize(&mut hex_buf);

        self.pmk_cache_ssid[..ssid.len()].copy_from_slice(ssid);
        self.pmk_cache_ssid_len = ssid.len();
        self.pmk_cache_passphrase[..pass.len()].copy_from_slice(pass);
        self.pmk_cache_passphrase_len = pass.len();
        self.pmk_cached = true;
        Ok(())
    }
}

fn decode_hex_pmk(hex: &[u8], out: &mut [u8; 32]) -> bool {
    if hex.len() != 64 {
        return false;
    }
    let mut i = 0;
    while i < 32 {
        let Some(hi) = hex_nibble(hex[i * 2]) else {
            volatile_zeroize(out);
            return false;
        };
        let Some(lo) = hex_nibble(hex[i * 2 + 1]) else {
            volatile_zeroize(out);
            return false;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    true
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn is_robust_mgmt_action_category(category: Option<u8>) -> bool {
    matches!(
        category,
        Some(
            0 | 1 | 2 | 3 | 5 | 6 | ACTION_CAT_SA_QUERY | 9 | 10 | 13 | 14 | 18 | 19 | 23
                ..=26 | 31 | 126
        )
    )
}

fn is_unprotected_disallowed_action_when_pmf_active(body: &[u8]) -> bool {
    is_robust_mgmt_action_category(body.first().copied())
        || (body.len() >= 2 && body[0] == 4 && matches!(body[1], 0..=4 | 7 | 10..=14))
}
fn encode_hex_pmk(pmk: &[u8; 32], out: &mut [u8; 64]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0;
    while i < 32 {
        let b = pmk[i];
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0F) as usize];
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp32_cam_wpa2::crypto::ccm::{ccmp_decrypt_mpdu, ccmp_encrypt_mpdu};
    use esp32_cam_wpa2::handshake::PendingKeyInstall;
    use esp32_cam_wpa2::ie::gen_wpa_ie;
    use esp32_cam_wpa2::ie::WPA_CIPHER_TKIP;
    use esp32_cam_wpa2::ie::WPA_PROTO_WPA;

    struct MockSink {
        sent_frames: usize,
        last_channel: u8,
        switched_channels: usize,
        last_rate: WifiPhyRate,
        associated_bssid: Option<[u8; 6]>,
        random_counter: u32,
        fail_rng: Option<LmacError>,
    }

    impl MockSink {
        fn new() -> Self {
            Self {
                sent_frames: 0,
                last_channel: 1,
                switched_channels: 0,
                last_rate: WifiPhyRate::Rate1mL,
                associated_bssid: None,
                random_counter: 0x1234_5678,
                fail_rng: None,
            }
        }
    }

    impl StaTxSink for MockSink {
        fn send_mpdu(
            &mut self,
            _mpdu: &[u8],
            rate: WifiPhyRate,
            _wait_ack: bool,
            _now_ms: u64,
        ) -> Result<(), StaError> {
            self.sent_frames += 1;
            self.last_rate = rate;
            Ok(())
        }

        fn on_channel_switch(&mut self, channel: u8) -> Result<(), StaError> {
            self.last_channel = channel;
            self.switched_channels += 1;
            Ok(())
        }

        fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
            Ok(())
        }

        fn on_associated_bssid(&mut self, bssid: [u8; 6]) -> Result<(), StaError> {
            self.associated_bssid = Some(bssid);
            Ok(())
        }

        fn hw_random_u32(&mut self) -> Result<u32, StaError> {
            if let Some(err) = self.fail_rng {
                return Err(StaError::Hardware(err));
            }
            self.random_counter = self.random_counter.wrapping_add(1);
            Ok(self.random_counter)
        }
    }

    #[test]
    fn test_sta_connect_config_validation() {
        let ok = StaConnectConfig::from_slices(b"MySsid", b"secret123", None, -80);
        assert!(ok.is_ok());
        if let Ok(cfg) = ok {
            assert_eq!(cfg.ssid_bytes(), b"MySsid");
            assert_eq!(cfg.passphrase_bytes(), b"secret123");
            assert_eq!(cfg.min_rssi, -80);
        }

        let empty_ssid = StaConnectConfig::from_slices(b"", b"secret123", None, -80);
        assert_eq!(empty_ssid, Err(StaError::InvalidConfig));

        let overlong_ssid = [b'A'; 33];
        assert_eq!(
            StaConnectConfig::from_slices(&overlong_ssid, b"pass", None, -80),
            Err(StaError::InvalidConfig)
        );

        let overlong_pass = [b'B'; 65];
        assert_eq!(
            StaConnectConfig::from_slices(b"Ssid", &overlong_pass, None, -80),
            Err(StaError::InvalidConfig)
        );
    }

    #[test]
    fn test_scan_candidate_scoring() {
        let bssid_a = [0x11; 6];
        let bssid_b = [0x22; 6];
        let cand_wpa = ScanCandidate {
            bssid: bssid_a,
            channel: 1,
            rssi: -60,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_WPA,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: -60,
            ..EMPTY_CANDIDATE
        };
        let cand_rsn = ScanCandidate {
            bssid: bssid_b,
            channel: 6,
            rssi: -60,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: -60 + 500,
            ..EMPTY_CANDIDATE
        };
        assert!(cand_rsn.score > cand_wpa.score);
    }

    #[test]
    fn test_addba_decline_generation() {
        let sta_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();

        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 1,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        let mut addba_req = [0u8; 33];
        addba_req[0] = 0xD0;
        addba_req[1] = 0x00;
        addba_req[4..10].copy_from_slice(&sta_mac);
        addba_req[10..16].copy_from_slice(&bssid);
        addba_req[16..22].copy_from_slice(&bssid);
        addba_req[24] = 3;
        addba_req[25] = 0;
        addba_req[26] = 0x05;
        addba_req[27..29].copy_from_slice(&0x1000u16.to_le_bytes());

        let res = fsm.handle_rx_mpdu(&addba_req, -50, 1000, &mut sink, |_| {});
        assert!(res.is_ok());
        assert_eq!(sink.sent_frames, 1);

        // Broadcast ADDBA Request and ADDBA while Disconnected must be ignored.
        addba_req[4..10].fill(0xFF);
        let _ = fsm.handle_rx_mpdu(&addba_req, -50, 1001, &mut sink, |_| {});
        assert_eq!(sink.sent_frames, 1);
        addba_req[4..10].copy_from_slice(&sta_mac);
        fsm.state = StaState::Disconnected;
        let _ = fsm.handle_rx_mpdu(&addba_req, -50, 1002, &mut sink, |_| {});
        assert_eq!(sink.sent_frames, 1);
    }

    #[test]
    fn test_krack_guard_and_gtk_rsc_init() {
        let sta_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.state = StaState::FourWayWait;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        let mut install = PendingKeyInstall::empty();
        install.install_ptk = true;
        install.ptk_alg = WIFI_WPA_ALG_CCMP;
        install.ptk_key[..16].copy_from_slice(&[0xAAu8; 16]);
        install.ptk_key_len = 16;
        install.gtk[..16].copy_from_slice(&[0xBBu8; 16]);
        install.gtk_len = 16;
        install.gtk_alg = WIFI_WPA_ALG_CCMP;
        install.gtk_idx = 1;
        install.gtk_rsc = [0x2A, 0x00, 0x00, 0x00, 0x00, 0x00]; // PN 42
        install.notify_auth_done = true;

        let act = TxDoneAction::InstallAndComplete(install.clone());
        assert!(fsm.handle_tx_done_action(act, 100, &mut sink).is_ok());
        assert_eq!(fsm.state(), StaState::Connected);
        assert_eq!(fsm.gtk_rx_pn[1], 42);

        // Advance TX/RX PNs, then reinstall identical PTK/GTK (KRACK):
        // PNs must not reset.
        fsm.ptk_tx_pn = 55;
        fsm.unicast_rx_pn_non_qos = 19;
        fsm.unicast_rx_pn_qos[3] = 77;
        fsm.gtk_rx_pn[1] = 100;
        assert!(fsm
            .handle_tx_done_action(TxDoneAction::InstallAndComplete(install), 200, &mut sink)
            .is_ok());
        assert_eq!(fsm.ptk_tx_pn, 55);
        assert_eq!(fsm.unicast_rx_pn_non_qos, 19);
        assert_eq!(fsm.unicast_rx_pn_qos[3], 77);
        assert_eq!(fsm.gtk_rx_pn[1], 100);
    }

    #[test]
    fn test_per_tid_replay_gtk_id_lookup_and_tx_pn_exhaustion() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let sa = [0x02, 0xCC, 0xDD, 0xEE, 0xFF, 0x01];
        let tk = [0x33u8; 16];
        let gtk1 = [0x44u8; 16];
        let gtk2 = [0x55u8; 16];

        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });
        fsm.ptk = Some(InstalledCipherKey::new(&tk));
        fsm.gtk[1] = Some(InstalledCipherKey::new(&gtk1));
        fsm.gtk[2] = Some(InstalledCipherKey::new(&gtk2));
        fsm.active_gtk_id = Some(2);

        let pt = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0xDE, 0xAD];
        let mut enc = [0u8; 128];

        // QoS Data TID 1 with PN 10, then QoS Data TID 2 with PN 5
        // (must succeed because TIDs maintain independent replay windows).
        let mut qos_hdr = [0u8; 26];
        qos_hdr[0] = 0x88;
        qos_hdr[1] = 0x42;
        qos_hdr[4..10].copy_from_slice(&sta_mac);
        qos_hdr[10..16].copy_from_slice(&bssid);
        qos_hdr[16..22].copy_from_slice(&sa);
        qos_hdr[24] = 1; // TID 1
        let n1 = ccmp_encrypt_mpdu(&tk, 0, 10, &qos_hdr, &pt, &mut enc).expect("enc tid1");
        let mut rx_cnt = 0;
        assert!(fsm
            .handle_rx_mpdu(&enc[..n1], -50, 100, &mut sink, |_| rx_cnt += 1)
            .is_ok());
        assert_eq!(rx_cnt, 1);

        qos_hdr[24] = 2; // TID 2 with lower PN 5
        let n2 = ccmp_encrypt_mpdu(&tk, 0, 5, &qos_hdr, &pt, &mut enc).expect("enc tid2");
        assert!(fsm
            .handle_rx_mpdu(&enc[..n2], -50, 101, &mut sink, |_| rx_cnt += 1)
            .is_ok());
        assert_eq!(rx_cnt, 2);

        // Replay TID 2 PN 5 must fail.
        assert_eq!(
            fsm.handle_rx_mpdu(&enc[..n2], -50, 102, &mut sink, |_| rx_cnt += 1),
            Err(StaError::ReplayDetected)
        );

        // GTK lookup by wire key_id 1 even while active_gtk_id == Some(2).
        let mut grp_hdr = [0u8; 24];
        grp_hdr[0] = 0x08;
        grp_hdr[1] = 0x42;
        grp_hdr[4..10].fill(0xFF);
        grp_hdr[10..16].copy_from_slice(&bssid);
        grp_hdr[16..22].copy_from_slice(&sa);
        let ng = ccmp_encrypt_mpdu(&gtk1, 1, 7, &grp_hdr, &pt, &mut enc).expect("enc gtk1");
        assert!(fsm
            .handle_rx_mpdu(&enc[..ng], -50, 103, &mut sink, |_| rx_cnt += 1)
            .is_ok());
        assert_eq!(rx_cnt, 3);

        // 48-bit TX PN exhaustion forces disconnection and rejects TX.
        fsm.ptk_tx_pn = MAX_CCMP_PN;
        let eth = [0u8; 24];
        assert_eq!(
            fsm.transmit_eth(&eth, 200, &mut sink),
            Err(StaError::Frame(FrameError::InvalidPacketNumber))
        );
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert!(fsm.bssid().is_none());
    }

    #[test]
    fn test_deauth_clears_candidate_and_ignores_when_disconnected() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        // Malformed Deauth (Protected bit set without decryption) must be ignored.
        let mut bad_deauth = [0u8; 26];
        bad_deauth[0] = 0xC0;
        bad_deauth[1] = 0x40;
        bad_deauth[4..10].copy_from_slice(&sta_mac);
        bad_deauth[10..16].copy_from_slice(&bssid);
        bad_deauth[16..22].copy_from_slice(&bssid);
        assert!(fsm
            .handle_rx_mpdu(&bad_deauth, -50, 1000, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.state(), StaState::Connected);

        // Valid Deauth disconnects and clears selected_candidate.
        bad_deauth[1] = 0x00;
        assert!(fsm
            .handle_rx_mpdu(&bad_deauth, -50, 1000, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert!(fsm.selected_candidate.is_none());
        let saved_due = fsm.reconnect_due_ms;
        let saved_backoff = fsm.backoff_ms;

        // Subsequent spoofed Deauth while Disconnected must not extend backoff.
        assert!(fsm
            .handle_rx_mpdu(&bad_deauth, -50, 1400, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.reconnect_due_ms, saved_due);
        assert_eq!(fsm.backoff_ms, saved_backoff);
    }

    #[test]
    fn test_first_disconnect_from_connected_schedules_immediate_reconnect() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.state = StaState::Connected;
        fsm.backoff_ms = INITIAL_BACKOFF_MS;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 11,
            rssi: -65,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        let mut deauth = [0u8; 26];
        deauth[0] = 0xC0;
        deauth[4..10].copy_from_slice(&sta_mac);
        deauth[10..16].copy_from_slice(&bssid);
        deauth[16..22].copy_from_slice(&bssid);
        fsm.handle_rx_mpdu(&deauth, -65, 2_000, &mut sink, |_| {})
            .expect("deauth");
        assert_eq!(fsm.state(), StaState::Disconnected);
        // Fast 50 ms initial reconnect on first unexpected drop from Connected.
        assert_eq!(fsm.reconnect_due_ms, 2_050);
        assert_eq!(fsm.backoff_ms, RECONNECT_BACKOFF_STEP_MS);

        // Subsequent failure during handshake applies exponential backoff.
        fsm.state = StaState::AuthWait;
        fsm.handle_disconnection(2_100, &mut sink)
            .expect("second disconnect");
        assert_eq!(fsm.reconnect_due_ms, 2_100 + RECONNECT_BACKOFF_STEP_MS);
        assert_eq!(fsm.backoff_ms, RECONNECT_BACKOFF_STEP_MS * 2);
    }

    #[test]
    fn test_deauth_disassoc_non_pmf_requires_matching_or_group_addr1() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let other_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        let cand = ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        };

        // 1. Unicast Deauth addressed to another STA must be ignored.
        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(cand);
        let mut frame = [0u8; 26];
        frame[0] = 0xC0; // Deauth
        frame[4..10].copy_from_slice(&other_mac);
        frame[10..16].copy_from_slice(&bssid);
        frame[16..22].copy_from_slice(&bssid);
        assert!(fsm
            .handle_rx_mpdu(&frame, -50, 1000, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.state(), StaState::Connected);

        // 2. Unicast Disassoc addressed to another STA in pre-connected state must be ignored.
        fsm.state = StaState::AssocWait;
        frame[0] = 0xA0; // Disassoc
        assert!(fsm
            .handle_rx_mpdu(&frame, -50, 1100, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.state(), StaState::AssocWait);

        // 3. Broadcast Deauth/Disassoc disconnects.
        frame[4..10].copy_from_slice(&[0xFF; 6]);
        assert!(fsm
            .handle_rx_mpdu(&frame, -50, 1200, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.state(), StaState::Disconnected);

        // 4. Unicast Deauth addressed to our STA disconnects.
        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(cand);
        frame[0] = 0xC0;
        frame[4..10].copy_from_slice(&sta_mac);
        assert!(fsm
            .handle_rx_mpdu(&frame, -50, 1300, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.state(), StaState::Disconnected);
    }

    #[test]
    fn test_reject_wpa1_and_tkip_group_and_penalize_failed_bssid() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid_evil = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let bssid_good = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        #[cfg(miri)]
        let pass: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        #[cfg(not(miri))]
        let pass: &[u8] = b"supersecret";
        let cfg = StaConnectConfig::from_slices(b"CorpNet", pass, None, -90).expect("valid cfg");
        fsm.start_connect(cfg, 0, &mut sink).expect("scan start");

        let make_bcn = |bssid: [u8; 6], ie: &[u8]| -> ([u8; 128], usize) {
            let mut b = [0u8; 128];
            b[0] = 0x80;
            b[4..10].fill(0xFF);
            b[10..16].copy_from_slice(&bssid);
            b[16..22].copy_from_slice(&bssid);
            b[34] = 0x11;
            let mut p = 36;
            b[p] = 0;
            b[p + 1] = 7;
            b[p + 2..p + 9].copy_from_slice(b"CorpNet");
            p += 9;
            b[p..p + 3].copy_from_slice(&[3, 1, 6]);
            p += 3;
            b[p..p + ie.len()].copy_from_slice(ie);
            p += ie.len();
            (b, p)
        };

        // WPA1 IE must be rejected.
        let mut wpa1_ie = [0u8; 32];
        let wpa1_len = gen_wpa_ie(
            WPA_PROTO_WPA,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut wpa1_ie,
        )
        .expect("wpa1 ie");
        let (b1, l1) = make_bcn(bssid_evil, &wpa1_ie[..wpa1_len]);
        fsm.record_scan_beacon(&b1[..l1], -40);
        assert_eq!(fsm.scan_candidates().len(), 0);

        // RSN with TKIP group cipher must be rejected.
        let mut tkip_rsn = [0u8; 32];
        let tkip_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_TKIP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut tkip_rsn,
        )
        .expect("tkip rsn");
        let (b2, l2) = make_bcn(bssid_evil, &tkip_rsn[..tkip_len]);
        fsm.record_scan_beacon(&b2[..l2], -40);
        assert_eq!(fsm.scan_candidates().len(), 0);

        // Valid RSN CCMP/CCMP: failed BSSID gets penalized below good BSSID.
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
        .expect("rsn");
        fsm.record_bssid_failure(bssid_evil);
        let (be, le) = make_bcn(bssid_evil, &rsn[..rsn_len]);
        let (bg, lg) = make_bcn(bssid_good, &rsn[..rsn_len]);
        fsm.record_scan_beacon(&be[..le], -45);
        fsm.record_scan_beacon(&bg[..lg], -60);
        assert_eq!(fsm.scan_candidates().len(), 2);
        assert!(fsm.scan_candidates()[1].score > fsm.scan_candidates()[0].score);
    }

    /// Beacon of `bssid` on `channel` for the RSN network "CorpNet".
    fn corpnet_beacon(bssid: [u8; 6], channel: u8) -> ([u8; 128], usize) {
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
        .expect("rsn");
        let mut b = [0u8; 128];
        b[0] = 0x80;
        b[4..10].fill(0xFF);
        b[10..16].copy_from_slice(&bssid);
        b[16..22].copy_from_slice(&bssid);
        b[34] = 0x11;
        b[36] = 0;
        b[37] = 7;
        b[38..45].copy_from_slice(b"CorpNet");
        b[45..48].copy_from_slice(&[3, 1, channel]);
        b[48..48 + rsn_len].copy_from_slice(&rsn[..rsn_len]);
        (b, 48 + rsn_len)
    }

    fn scanning_corpnet(sink: &mut MockSink) -> StaMacCore {
        let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        // 64 hex digits are a PMK: the test needs no slow PBKDF2.
        let psk = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cfg = StaConnectConfig::from_slices(b"CorpNet", psk, None, -90).expect("cfg");
        fsm.start_connect(cfg, 0, sink).expect("scan start");
        fsm
    }

    /// Ticks the scan to its end. Each visit of a channel in `aps` receives
    /// one beacon with the next RSSI of that AP. Returns the end time.
    fn run_scan(
        fsm: &mut StaMacCore,
        sink: &mut MockSink,
        aps: &[([u8; 6], u8, &[i8])],
        visits: &mut [usize],
    ) -> u64 {
        let mut t = 0;
        let mut switches = usize::MAX;
        while fsm.state() == StaState::Scanning {
            if switches != sink.switched_channels {
                switches = sink.switched_channels;
                for (i, (bssid, ch, rssi)) in aps.iter().enumerate() {
                    if *ch == fsm.current_scan_channel {
                        let (b, len) = corpnet_beacon(*bssid, *ch);
                        fsm.record_scan_beacon(&b[..len], rssi[visits[i] % rssi.len()]);
                        visits[i] += 1;
                    }
                }
            }
            t += 5;
            assert!(t < 5_000, "scan must end");
            fsm.poll_tick(t, sink).expect("tick");
        }
        t
    }

    #[test]
    fn test_scan_repeats_close_candidates_and_ranks_by_average() {
        // One lucky sample (-69) of a -75 dBm AP must not win against a
        // -64 dBm AP with one unlucky sample (-70), as seen on silicon.
        let weak = [0x02, 0xAA, 0, 0, 0, 1];
        let good = [0x02, 0xAA, 0, 0, 0, 6];
        let far = [0x02, 0xAA, 0, 0, 0, 11];
        let mut sink = MockSink::new();
        let mut fsm = scanning_corpnet(&mut sink);
        let mut visits = [0; 3];
        let t = run_scan(
            &mut fsm,
            &mut sink,
            &[
                (weak, 1, &[-69, -78, -78]),
                (good, 6, &[-70, -61, -61]),
                (far, 11, &[-88]),
            ],
            &mut visits,
        );
        assert_eq!(visits, [3, 3, 1], "only the close candidates repeat");
        // Two more visits of two channels after the 13-channel sweep.
        assert!(t <= 17 * (SCAN_CHANNEL_DWELL_MS + 5), "scan took {t} ms");
        assert_eq!(fsm.selected_candidate.map(|c| c.bssid), Some(good));
        assert_eq!(fsm.scan_candidates()[0].rssi, -75);
        assert_eq!(fsm.scan_candidates()[1].rssi, -64);
        assert_eq!(fsm.scan_candidate_samples(0), 3);
        assert_eq!(fsm.scan_candidate_samples(2), 1);
        assert_eq!(fsm.scan_candidate_samples(99), 0);
    }

    #[test]
    fn test_scan_with_one_clear_winner_does_not_repeat() {
        let near = [0x02, 0xAA, 0, 0, 0, 1];
        let far = [0x02, 0xAA, 0, 0, 0, 6];
        let mut sink = MockSink::new();
        let mut fsm = scanning_corpnet(&mut sink);
        let mut visits = [0; 2];
        let t = run_scan(
            &mut fsm,
            &mut sink,
            &[(near, 1, &[-50]), (far, 6, &[-80])],
            &mut visits,
        );
        assert_eq!(visits, [1, 1]);
        assert!(t <= 13 * (SCAN_CHANNEL_DWELL_MS + 5));
        assert_eq!(fsm.selected_candidate.map(|c| c.bssid), Some(near));
    }

    #[test]
    fn test_scan_does_not_repeat_for_a_failed_ap() {
        let bad = [0x02, 0xAA, 0, 0, 0, 1];
        let good = [0x02, 0xAA, 0, 0, 0, 6];
        let mut sink = MockSink::new();
        let mut fsm = scanning_corpnet(&mut sink);
        fsm.record_bssid_failure(bad);
        let mut visits = [0; 2];
        let t = run_scan(
            &mut fsm,
            &mut sink,
            &[(bad, 1, &[-60]), (good, 6, &[-62])],
            &mut visits,
        );
        assert_eq!(visits, [1, 1]);
        assert!(t <= 13 * (SCAN_CHANNEL_DWELL_MS + 5));
        assert_eq!(fsm.selected_candidate.map(|c| c.bssid), Some(good));
    }

    #[test]
    fn test_second_scan_starts_with_fresh_samples() {
        let ap = [0x02, 0xAA, 0, 0, 0, 1];
        let mut sink = MockSink::new();
        let mut fsm = scanning_corpnet(&mut sink);
        let (b, len) = corpnet_beacon(ap, 1);
        fsm.record_scan_beacon(&b[..len], -40);
        fsm.start_scan(100, &mut sink).expect("rescan");
        assert!(fsm.scan_candidates().is_empty());
        fsm.record_scan_beacon(&b[..len], -80);
        assert_eq!(fsm.scan_candidates()[0].rssi, -80);
        assert_eq!(fsm.scan_candidate_samples(0), 1);
    }

    #[test]
    fn test_backoff_and_reconnect() {
        let sta_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();

        let cfg = StaConnectConfig::from_slices(b"Target", b"Pass", None, -90);
        assert!(cfg.is_ok());
        if let Ok(c) = cfg {
            let res = fsm.start_connect(c, 1000, &mut sink);
            assert!(res.is_ok());
            assert_eq!(fsm.state(), StaState::Scanning);
        }

        // Channel dwell ticks up to channel 13
        let mut time = 1000;
        for _ in 1..13 {
            time += 115;
            let _ = fsm.poll_tick(time, &mut sink);
        }
        assert_eq!(fsm.current_scan_channel, 13);

        // Sweep finish with 0 candidates triggers Disconnected + backoff
        time += 115;
        let sweep_res = fsm.poll_tick(time, &mut sink);
        assert_eq!(sweep_res, Err(StaError::NoSuitableAp));
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert_eq!(fsm.backoff_ms, 500);
    }

    #[test]
    fn test_reset_with_mac() {
        let sta_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut fsm = StaMacCore::new(sta_mac);
        let new_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        fsm.reset_with_mac(new_mac);
        assert_eq!(fsm.sta_mac(), new_mac);
        assert_eq!(fsm.state(), StaState::Idle);
    }

    #[test]
    fn test_m1_aborts_on_rng_failure_without_sending_m2() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        sink.fail_rng = Some(LmacError::RngHealthCheckFailed);

        let mut rsn_ie = [0u8; 32];
        let rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut rsn_ie,
        )
        .expect("rsn ie");
        let hex_psk = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let _ = fsm
            .wpa
            .start_connect(
                sta_mac,
                bssid,
                b"RngNet",
                hex_psk,
                &rsn_ie[..rsn_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                0,
                0,
            )
            .expect("wpa start");
        fsm.state = StaState::FourWayWait;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        // Construct valid FromDS EAPOL-Key M1 frame.
        let mut mpdu = [0u8; 32 + 99];
        mpdu[0] = 0x08;
        mpdu[1] = 0x02;
        mpdu[4..10].copy_from_slice(&sta_mac);
        mpdu[10..16].copy_from_slice(&bssid);
        mpdu[16..22].copy_from_slice(&bssid);
        mpdu[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        let eapol = &mut mpdu[32..];
        eapol[0] = 0x02;
        eapol[1] = 0x03;
        eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
        eapol[4] = 0x02;
        eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
        eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
        eapol[16] = 1;
        eapol[17..49].fill(0xAB);

        // M-015: RNG failure MUST abort M1 and never transmit M2 with zero SNonce.
        let res = fsm.handle_rx_mpdu(&mpdu, -50, 1000, &mut sink, |_| {});
        assert_eq!(
            res,
            Err(StaError::Hardware(LmacError::RngHealthCheckFailed))
        );
        assert_eq!(sink.sent_frames, 0);
        assert_eq!(fsm.state(), StaState::FourWayWait);
    }

    #[test]
    fn test_transmit_eth_rate6m_with_rate1ml_retry_preserves_valid_ccmp() {
        struct RetryRecordingSink {
            calls: [(WifiPhyRate, usize, [u8; 128]); 4],
            call_count: usize,
            errs: [Option<StaError>; 4],
        }

        impl RetryRecordingSink {
            fn new(errs: [Option<StaError>; 4]) -> Self {
                Self {
                    calls: [(WifiPhyRate::Rate1mL, 0, [0u8; 128]); 4],
                    call_count: 0,
                    errs,
                }
            }
        }

        impl StaTxSink for RetryRecordingSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let idx = self.call_count;
                self.call_count += 1;
                if idx < self.calls.len() {
                    let copy_len = mpdu.len().min(self.calls[idx].2.len());
                    self.calls[idx].0 = rate;
                    self.calls[idx].1 = copy_len;
                    self.calls[idx].2[..copy_len].copy_from_slice(&mpdu[..copy_len]);
                    if let Some(err) = self.errs[idx].take() {
                        return Err(err);
                    }
                }
                Ok(())
            }

            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }

            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }

            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }

            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let tk = [0x42u8; 16];

        let mut fsm = StaMacCore::new(sta_mac);
        fsm.set_hw_ccmp_tx(false);
        fsm.state = StaState::Connected;
        fsm.ptk = Some(InstalledCipherKey::new(&tk));
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        let mut eth_frame = [0u8; 24];
        eth_frame[0..6].copy_from_slice(&[0xFF; 6]);
        eth_frame[6..12].copy_from_slice(&sta_mac);
        eth_frame[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_frame[14..24].copy_from_slice(b"DHCP-DISCO");

        // Same-rate retry + fallback chain: Rate24m -> Rate24m (retry) -> Rate12m -> Rate6m.
        let mut sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxTimeout)),
            None,
        ]);
        fsm.transmit_eth(&eth_frame, 4_200, &mut sink)
            .expect("Rate24m, same-rate retry, and Rate12m failures should retry at Rate6m");

        assert_eq!(sink.call_count, 4);
        assert_eq!(sink.calls[0].0, WifiPhyRate::Rate24m);
        assert_eq!(sink.calls[1].0, WifiPhyRate::Rate24m);
        assert_eq!(sink.calls[2].0, WifiPhyRate::Rate12m);
        assert_eq!(sink.calls[3].0, WifiPhyRate::Rate6m);
        assert_eq!(fsm.data_tx_counts(), (0, 1));

        let len0 = sink.calls[0].1;
        let len1 = sink.calls[1].1;
        let len2 = sink.calls[2].1;
        let len3 = sink.calls[3].1;
        assert_eq!(len0, len1);
        assert_eq!(len0, len2);
        assert_eq!(len0, len3);
        assert_eq!(sink.calls[0].2[1] & 0x08, 0);
        assert_eq!(sink.calls[1].2[1] & 0x08, 0x08);
        assert_eq!(sink.calls[2].2[1] & 0x08, 0x08);
        assert_eq!(sink.calls[3].2[1] & 0x08, 0x08);
        assert_eq!(sink.calls[0].2[2..len0], sink.calls[1].2[2..len1]);
        assert_eq!(sink.calls[0].2[2..len0], sink.calls[2].2[2..len2]);
        assert_eq!(sink.calls[0].2[2..len0], sink.calls[3].2[2..len3]);
        assert_eq!(fsm.last_tx_or_rx_ms, 4_200);

        let mut plain = [0u8; 128];
        let (pt_len, key_id, pn) = ccmp_decrypt_mpdu(&tk, &sink.calls[2].2[..len2], &mut plain)
            .expect("retried MPDU with Retry bit must preserve valid CCMP MIC");
        assert_eq!(key_id, 0);
        assert_eq!(pn, 1);
        assert_eq!(&plain[6..8], &[0x08, 0x00]);
        assert_eq!(&plain[8..pt_len], b"DHCP-DISCO");

        // Primary Rate24m success increments data_tx_primary_ok.
        let mut ok_sink = RetryRecordingSink::new([None, None, None, None]);
        fsm.transmit_eth(&eth_frame, 4_250, &mut ok_sink)
            .expect("primary Rate24m should succeed");
        assert_eq!(ok_sink.call_count, 1);
        assert_eq!(ok_sink.calls[0].0, WifiPhyRate::Rate24m);
        assert_eq!(fsm.data_tx_counts(), (1, 1));

        // TxDrainFailed on Rate24m must not retry at Rate12m or Rate6m.
        let mut drain_sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxDrainFailed)),
            None,
            None,
            None,
        ]);
        let drain_res = fsm.transmit_eth(&eth_frame, 4_300, &mut drain_sink);
        assert_eq!(drain_res, Err(StaError::Hardware(LmacError::TxDrainFailed)));
        assert_eq!(drain_sink.call_count, 1);
        assert_eq!(drain_sink.calls[0].0, WifiPhyRate::Rate24m);
        assert_eq!(fsm.data_tx_counts(), (1, 1));

        // TxDrainFailed on Rate12m (after same-rate retry at Rate24m) must not retry at Rate6m.
        let mut drain12m_sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxDrainFailed)),
            None,
        ]);
        let drain12m_res = fsm.transmit_eth(&eth_frame, 4_400, &mut drain12m_sink);
        assert_eq!(
            drain12m_res,
            Err(StaError::Hardware(LmacError::TxDrainFailed))
        );
        assert_eq!(drain12m_sink.call_count, 3);
        assert_eq!(drain12m_sink.calls[0].0, WifiPhyRate::Rate24m);
        assert_eq!(drain12m_sink.calls[1].0, WifiPhyRate::Rate24m);
        assert_eq!(drain12m_sink.calls[2].0, WifiPhyRate::Rate12m);
        assert_eq!(fsm.data_tx_counts(), (1, 1));

        // PERF-040: LmacError::TxBusy backpressure on primary or retry attempt must
        // short-circuit immediately without retrying lower rates or penalizing rate_ctrl.
        let mut busy_sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxBusy)),
            None,
            None,
            None,
        ]);
        let rate_before = fsm.rate_controller().current_data_rate();
        let busy_res = fsm.transmit_eth(&eth_frame, 4_500, &mut busy_sink);
        assert_eq!(busy_res, Err(StaError::Hardware(LmacError::TxBusy)));
        assert_eq!(busy_sink.call_count, 1);
        assert_eq!(busy_sink.calls[0].0, rate_before);
        assert_eq!(fsm.data_tx_counts(), (1, 1));
        assert_eq!(fsm.rate_controller().current_data_rate(), rate_before);

        let mut busy_retry_sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxBusy)),
            None,
            None,
        ]);
        let busy_retry_res = fsm.transmit_eth(&eth_frame, 4_600, &mut busy_retry_sink);
        assert_eq!(busy_retry_res, Err(StaError::Hardware(LmacError::TxBusy)));
        assert_eq!(busy_retry_sink.call_count, 2);
        assert_eq!(busy_retry_sink.calls[0].0, rate_before);
        assert_eq!(busy_retry_sink.calls[1].0, rate_before);
        assert_eq!(fsm.data_tx_counts(), (1, 1));
    }

    #[test]
    fn test_precompute_pmk_avoids_recompute_on_start_connect() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut fsm = StaMacCore::new(sta_mac);
        #[cfg(miri)]
        let (pass1, pass2): (&[u8], &[u8]) = (
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            b"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        );
        #[cfg(not(miri))]
        let (pass1, pass2): (&[u8], &[u8]) = (b"supersecret", b"othersecret");
        let cfg = StaConnectConfig::from_slices(b"WarmNet", pass1, None, -90).expect("valid cfg");
        assert!(!fsm.pmk_cached);

        fsm.precompute_pmk(&cfg).expect("precompute_pmk");
        assert!(fsm.pmk_cached);
        let cached_pmk = fsm.cached_pmk;
        let cached_hex = fsm.cached_pmk_hex;
        assert_eq!(fsm.config.ssid_bytes(), cfg.ssid_bytes());
        assert_eq!(fsm.config.passphrase_bytes(), cfg.passphrase_bytes());

        // Mark a BSSID as failed; if `start_connect` saw `creds_changed == true`,
        // it would wipe `pmk_cached` and `failed_bssid_len`.
        fsm.record_bssid_failure([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        assert_eq!(fsm.failed_bssid_len, 1);

        let mut sink = MockSink::new();
        fsm.start_connect(cfg, 1_000, &mut sink)
            .expect("start_connect");
        assert!(fsm.pmk_cached);
        assert_eq!(fsm.cached_pmk, cached_pmk);
        assert_eq!(fsm.cached_pmk_hex, cached_hex);
        assert_eq!(fsm.failed_bssid_len, 1);

        fsm.ensure_cached_pmk().expect("ensure_cached_pmk");
        assert_eq!(fsm.cached_pmk, cached_pmk);

        let cfg2 =
            StaConnectConfig::from_slices(b"OtherNet", pass2, None, -90).expect("valid cfg2");
        fsm.precompute_pmk(&cfg2).expect("precompute_pmk 2");
        assert!(fsm.pmk_cached);
        assert_ne!(fsm.cached_pmk, cached_pmk);
        assert_eq!(fsm.failed_bssid_len, 0);
    }

    #[test]
    fn test_init_in_place_matches_new_and_drops_cleanly() {
        let sta_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut slot = core::mem::MaybeUninit::<StaMacCore>::uninit();
        let fsm = StaMacCore::init_in_place(&mut slot, sta_mac);
        assert_eq!(fsm.sta_mac(), sta_mac);
        assert_eq!(fsm.state(), StaState::Idle);
        assert!(fsm.bssid().is_none());
        assert_eq!(fsm.channel(), 1);
        assert_eq!(fsm.rssi(), -127);
        assert_eq!(fsm.aid(), 0);
        assert_eq!(fsm.data_tx_counts(), (0, 0));
        assert_eq!(fsm.scan_candidates().len(), 0);
        assert_eq!(
            fsm.rate_controller().current_data_rate(),
            WifiPhyRate::Rate24m
        );
        // JUSTIFICATION: Testing `MaybeUninit<StaMacCore>` in-place initialization
        // requires explicitly dropping the initialized slot once verified.
        // SAFETY: `StaMacCore::init_in_place` fully initialized `slot`.
        unsafe {
            slot.assume_init_drop();
        }
    }

    #[test]
    fn test_handle_rx_mpdu_ext_addr1_prefilter() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let other_sta = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        // Short frames (< 10 bytes) are safely ignored.
        assert!(fsm
            .handle_rx_mpdu_ext(&[0x08, 0x42, 0x00, 0x00], -40, true, 10, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.rssi(), -127);

        // Unicast frame for another STA is filtered before RSSI update or data handling.
        let mut foreign = [0u8; 40];
        foreign[0] = 0x08;
        foreign[1] = 0x42;
        foreign[4..10].copy_from_slice(&other_sta);
        foreign[10..16].copy_from_slice(&bssid);
        assert!(fsm
            .handle_rx_mpdu_ext(&foreign, -35, true, 20, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.rssi(), -127);

        // Multicast/broadcast frame passes prefilter and updates RSSI for associated BSSID.
        let mut bcast_bcn = [0u8; 36];
        bcast_bcn[0] = 0x80;
        bcast_bcn[4..10].fill(0xFF);
        bcast_bcn[10..16].copy_from_slice(&bssid);
        bcast_bcn[16..22].copy_from_slice(&bssid);
        assert!(fsm
            .handle_rx_mpdu_ext(&bcast_bcn, -42, false, 30, &mut sink, |_| {})
            .is_ok());
        assert_eq!(fsm.rssi(), -42);
    }

    #[test]
    fn test_handle_rx_mpdu_into_updates_pn_and_timestamp_when_eth_out_empty() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let sa = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x02];
        let tk = [0x44u8; 16];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.state = StaState::Connected;
        fsm.ptk = Some(InstalledCipherKey::new(&tk));
        fsm.last_tx_or_rx_ms = 100;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            score: 0,
            ..EMPTY_CANDIDATE
        });

        let mut hdr = [0u8; 24];
        hdr[0] = 0x08;
        hdr[1] = 0x42; // FromDS=1 | Protected=1
        hdr[4..10].copy_from_slice(&sta_mac);
        hdr[10..16].copy_from_slice(&bssid);
        hdr[16..22].copy_from_slice(&sa);
        hdr[22..24].copy_from_slice(&(7u16 << 4).to_le_bytes());
        let pt = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0xCA, 0xFE];
        let mut enc = [0u8; 64];
        let enc_len = ccmp_encrypt_mpdu(&tk, 0, 7, &hdr, &pt, &mut enc).expect("ccmp");

        let mut empty = [0u8; 0];
        assert_eq!(
            fsm.handle_rx_mpdu_into(&enc[..enc_len], -40, false, 999, &mut sink, &mut empty),
            Err(StaError::Frame(FrameError::BufferTooSmall))
        );
        assert_eq!(fsm.unicast_rx_pn_non_qos, 7);
        assert_eq!(fsm.last_tx_or_rx_ms, 999);

        // Replay of PN=7 with valid buffer must now be rejected.
        let mut eth_out = [0u8; 64];
        assert_eq!(
            fsm.handle_rx_mpdu_into(&enc[..enc_len], -40, false, 1000, &mut sink, &mut eth_out),
            Err(StaError::ReplayDetected)
        );
    }

    #[test]
    fn test_sta_mac_core_transmit_eth_hw_ccmp_mode() {
        struct CryptoCaptureSink {
            calls: [(TxCrypto, WifiPhyRate, u8, usize); 4],
            count: usize,
            fail_first: bool,
        }

        impl StaTxSink for CryptoCaptureSink {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                Ok(())
            }

            fn send_mpdu_with_crypto(
                &mut self,
                mpdu: &[u8],
                rate: WifiPhyRate,
                _wait_ack: bool,
                tx_crypto: TxCrypto,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let fc1 = mpdu.get(1).copied().unwrap_or(0);
                if self.count < self.calls.len() {
                    self.calls[self.count] = (tx_crypto, rate, fc1, mpdu.len());
                }
                self.count += 1;
                if self.fail_first && self.count == 1 {
                    return Err(StaError::Hardware(LmacError::TxTimeout));
                }
                Ok(())
            }

            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        assert!(fsm.hw_ccmp_tx());
        fsm.set_hw_ccmp_tx(false);
        assert!(!fsm.hw_ccmp_tx());
        fsm.state = StaState::Connected;
        fsm.ptk = Some(InstalledCipherKey::new(&[0x55u8; 16]));
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 1,
            rssi: -40,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ..EMPTY_CANDIDATE
        });

        let mut eth = [0u8; 24];
        eth[0..6].copy_from_slice(&bssid);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        eth[14..24].copy_from_slice(b"0123456789");

        let mut sink = CryptoCaptureSink {
            calls: [(TxCrypto::None, WifiPhyRate::Rate1mL, 0, 0); 4],
            count: 0,
            fail_first: true,
        };

        // Default: SoftwareBypass
        fsm.transmit_eth(&eth, 100, &mut sink).expect("sw tx");
        assert_eq!(sink.count, 2);
        assert_eq!(sink.calls[0].0, TxCrypto::SoftwareBypass);
        assert_eq!(sink.calls[1].0, TxCrypto::SoftwareBypass);
        assert_eq!(sink.calls[1].2 & 0x08, 0x08);

        // Enable HW CCMP TX: Hardware { key_slot: 4 } + Retry FC1 |= 0x08 on fallback
        fsm.set_hw_ccmp_tx(true);
        assert!(fsm.hw_ccmp_tx());
        sink.count = 0;
        sink.fail_first = true;
        fsm.transmit_eth(&eth, 200, &mut sink).expect("hw tx");
        assert_eq!(sink.count, 2);
        assert_eq!(
            sink.calls[0],
            (
                TxCrypto::Hardware { key_slot: 4 },
                WifiPhyRate::Rate24m,
                0x41,
                60
            )
        );
        assert_eq!(
            sink.calls[1],
            (
                TxCrypto::Hardware { key_slot: 4 },
                WifiPhyRate::Rate24m,
                0x49,
                60
            )
        );
    }

    #[test]
    fn test_transmit_eth_never_falls_back_below_11mbps() {
        struct FailingRateCaptureSink {
            rates: [WifiPhyRate; 8],
            fc1_bytes: [u8; 8],
            count: usize,
        }

        impl StaTxSink for FailingRateCaptureSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                if self.count < self.rates.len() {
                    self.rates[self.count] = rate;
                    self.fc1_bytes[self.count] = mpdu.get(1).copied().unwrap_or(0);
                }
                self.count += 1;
                Err(StaError::Hardware(LmacError::TxAckFailed(5)))
            }

            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }

            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }

            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }

            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.state = StaState::Connected;
        fsm.ptk = Some(InstalledCipherKey::new(&[0x42u8; 16]));
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ..EMPTY_CANDIDATE
        });

        let mut eth_frame = [0u8; 24];
        eth_frame[0..6].copy_from_slice(&[0xFF; 6]);
        eth_frame[6..12].copy_from_slice(&sta_mac);
        eth_frame[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_frame[14..24].copy_from_slice(b"RATE_FLOOR");

        let mut sink = FailingRateCaptureSink {
            rates: [WifiPhyRate::Rate1mL; 8],
            fc1_bytes: [0; 8],
            count: 0,
        };
        let res = fsm.transmit_eth(&eth_frame, 1_000, &mut sink);
        assert_eq!(res, Err(StaError::Hardware(LmacError::TxAckFailed(5))));
        assert_eq!(sink.count, 6);
        assert_eq!(
            &sink.rates[..sink.count],
            &[
                WifiPhyRate::Rate24m,
                WifiPhyRate::Rate24m,
                WifiPhyRate::Rate12m,
                WifiPhyRate::Rate6m,
                WifiPhyRate::Rate11mL,
                WifiPhyRate::Rate11mS,
            ]
        );
        assert_eq!(sink.fc1_bytes[0] & 0x08, 0);
        for retry_fc1 in &sink.fc1_bytes[1..6] {
            assert_eq!(retry_fc1 & 0x08, 0x08);
        }
        assert_eq!(fsm.data_tx_counts(), (0, 0));
    }

    #[test]
    fn test_gap12_beacon_miss_and_keepalive_failures() {
        struct FailKeepaliveSink {
            err: Option<StaError>,
            sent: usize,
        }
        impl StaTxSink for FailKeepaliveSink {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                self.sent += 1;
                if let Some(e) = self.err {
                    return Err(e);
                }
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        assert_eq!(fsm.beacon_miss_timeout_ms(), DEFAULT_BEACON_MISS_TIMEOUT_MS);
        fsm.set_beacon_miss_timeout_ms(2000);
        assert_eq!(fsm.beacon_miss_timeout_ms(), 2000);

        fsm.state = StaState::Connected;
        fsm.last_beacon_ms = 1000;
        fsm.last_tx_or_rx_ms = 1000;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ..EMPTY_CANDIDATE
        });

        let mut sink = FailKeepaliveSink { err: None, sent: 0 };

        // Beacon from associated BSSID refreshes last_beacon_ms.
        let mut bcn = [0u8; 40];
        bcn[0] = 0x80;
        bcn[4..10].fill(0xFF);
        bcn[10..16].copy_from_slice(&bssid);
        bcn[16..22].copy_from_slice(&bssid);
        fsm.handle_rx_mpdu(&bcn, -50, 1500, &mut sink, |_| {})
            .expect("beacon rx");
        assert_eq!(fsm.last_beacon_ms, 1500);
        let edca = fsm.be_edca();

        // A beacon of another AP does not change the WMM parameters; one of our
        // AP does, and a beacon without the element keeps them.
        let mut tuned = [0u8; 62];
        tuned[..36].copy_from_slice(&bcn[..36]);
        tuned[36..44].copy_from_slice(&[0xDD, 24, 0x00, 0x50, 0xF2, 0x02, 0x01, 0x01]);
        tuned[46..50].copy_from_slice(&[0x05, 0x65, 0, 0]);
        let mut other = tuned;
        other[15] ^= 0xFF;
        other[21] ^= 0xFF;
        let _ = fsm.handle_rx_mpdu(&other, -50, 1500, &mut sink, |_| {});
        assert_eq!(fsm.be_edca(), edca);
        for beacon in [&tuned[..], &bcn[..]] {
            fsm.handle_rx_mpdu(beacon, -50, 1500, &mut sink, |_| {})
                .expect("beacon rx");
            let now = fsm.be_edca();
            assert_eq!((now.aifsn, now.cw_min, now.cw_max), (5, 31, 63));
        }

        // Before 2000 ms elapsed: stays Connected.
        fsm.poll_tick(3499, &mut sink).expect("poll");
        assert_eq!(fsm.state(), StaState::Connected);

        // The AP acknowledges the probes: the link stays up without beacons.
        assert_eq!(sink.sent, 1, "one probe in the last third of the timeout");
        for now in (3500..10_000).step_by(100) {
            fsm.poll_tick(now, &mut sink).expect("poll");
            assert_eq!(fsm.state(), StaState::Connected, "at {now} ms");
        }
        assert!((20..=27).contains(&sink.sent), "{} probes", sink.sent);

        // ACKs without any beacon do not hold the link for ever.
        for now in (10_000..21_500).step_by(100) {
            fsm.poll_tick(now, &mut sink).expect("poll");
        }
        assert_eq!(fsm.state(), StaState::Connected);
        fsm.poll_tick(21_500, &mut sink).expect("poll disconnect");
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert_eq!((fsm.last_ack_ms, fsm.last_beacon_probe_ms), (0, 0));

        // An AP that is gone does not acknowledge: the link ends at the timeout.
        let gone = ScanCandidate {
            bssid,
            ..EMPTY_CANDIDATE
        };
        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(gone);
        fsm.last_beacon_ms = 30_000;
        fsm.record_eth_tx_outcome(true, false, 30_900);
        sink.err = Some(StaError::Hardware(LmacError::TxTimeout));
        sink.sent = 0;
        for now in (30_000..32_000).step_by(50) {
            fsm.poll_tick(now, &mut sink).expect("poll");
            assert_eq!(fsm.state(), StaState::Connected, "at {now} ms");
        }
        assert_eq!(sink.sent, 3);
        fsm.poll_tick(32_000, &mut sink).expect("poll disconnect");
        assert_eq!(fsm.state(), StaState::Disconnected);
        sink.err = None;

        // Keepalive failure threshold (3 consecutive non-TxBusy failures).
        fsm.state = StaState::Connected;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ..EMPTY_CANDIDATE
        });
        fsm.set_beacon_miss_timeout_ms(0);
        fsm.last_tx_or_rx_ms = 10_000;

        sink.err = Some(StaError::Hardware(LmacError::TxBusy));
        fsm.poll_tick(40_000, &mut sink).expect("txbusy");
        assert_eq!(fsm.consecutive_keepalive_failures, 0);
        assert_eq!(fsm.state(), StaState::Connected);

        sink.err = Some(StaError::Hardware(LmacError::TxTimeout));
        fsm.poll_tick(40_000, &mut sink).expect("fail 1");
        assert_eq!(fsm.consecutive_keepalive_failures, 1);
        assert_eq!(fsm.state(), StaState::Connected);

        fsm.poll_tick(70_000, &mut sink).expect("fail 2");
        assert_eq!(fsm.consecutive_keepalive_failures, 2);
        assert_eq!(fsm.state(), StaState::Connected);

        fsm.poll_tick(100_000, &mut sink).expect("fail 3");
        assert_eq!(fsm.state(), StaState::Disconnected);
    }

    #[test]
    fn test_gap13_regulatory_scan_dual_probe_early_exit_and_mgmt_retry() {
        assert_eq!(CountryCode::World.max_channel(), 13);
        assert_eq!(CountryCode::Us.max_channel(), 13);
        assert_eq!(CountryCode::Eu.max_channel(), 13);
        assert_eq!(CountryCode::Jp.max_channel(), 14);
        assert!(!CountryCode::World.is_passive_channel(12));
        assert!(CountryCode::Us.is_passive_channel(12));
        assert!(CountryCode::Us.is_passive_channel(13));
        assert!(!CountryCode::Jp.is_passive_channel(14));

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.set_country(CountryCode::Us);
        assert_eq!(fsm.country(), CountryCode::Us);
        fsm.last_connected_channel = Some(6);

        let mut sink = MockSink::new();
        let cfg = StaConnectConfig::from_slices(b"FastNet", b"secret123", None, -90).expect("cfg");
        fsm.start_connect(cfg, 1000, &mut sink).expect("start");
        // First scanned channel is last_connected_channel (6), 1 probe sent.
        assert_eq!(fsm.current_scan_channel, 6);
        assert_eq!(sink.sent_frames, 1);

        // At +55 ms, second probe is sent on active channel 6.
        fsm.poll_tick(1055, &mut sink).expect("second probe");
        assert_eq!(sink.sent_frames, 2);

        // Advance to channel 12 (passive in US): no probes sent.
        let mut t = 1000u64;
        while fsm.current_scan_channel != 12 {
            t += 110;
            fsm.poll_tick(t, &mut sink).expect("advance");
        }
        let sent_before_passive = sink.sent_frames;
        fsm.poll_tick(t + 55, &mut sink).expect("passive mid dwell");
        assert_eq!(sink.sent_frames, sent_before_passive);

        // Test early scan exit when candidate is found.
        fsm.set_early_scan_exit(true);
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
        .expect("rsn");
        let mut bcn = [0u8; 128];
        bcn[0] = 0x80;
        bcn[4..10].fill(0xFF);
        bcn[10..16].copy_from_slice(&bssid);
        bcn[16..22].copy_from_slice(&bssid);
        bcn[34] = 0x11;
        let mut p = 36;
        bcn[p] = 0;
        bcn[p + 1] = 7;
        bcn[p + 2..p + 9].copy_from_slice(b"FastNet");
        p += 9;
        bcn[p..p + 3].copy_from_slice(&[3, 1, 6]);
        p += 3;
        bcn[p..p + rsn_len].copy_from_slice(&rsn[..rsn_len]);
        p += rsn_len;
        fsm.record_scan_beacon(&bcn[..p], -45);
        fsm.poll_tick(t + 60, &mut sink).expect("early exit");
        assert_eq!(fsm.state(), StaState::AuthWait);

        // AuthWait retransmits at +250 ms.
        let sent_before_retry = sink.sent_frames;
        fsm.poll_tick(t + 60 + 250, &mut sink).expect("auth retry");
        assert_eq!(sink.sent_frames, sent_before_retry + 1);
    }

    #[test]
    fn test_gap02_ap_rate_clamping_and_fallback_outcome() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.state = StaState::Connected;
        fsm.ptk = Some(InstalledCipherKey::new(&[0x42u8; 16]));
        // AP supports only 6 Mbps (bit 4) and 12 Mbps (bit 5).
        let mask_12m = (1 << 4) | (1 << 5);
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -50,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            supported_rates_mask: mask_12m,
            ..EMPTY_CANDIDATE
        });
        assert_eq!(fsm.selected_supported_rates_mask(), mask_12m);

        let mut sink = MockSink::new();
        let mut eth = [0u8; 24];
        eth[0..6].copy_from_slice(&[0xFF; 6]);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        fsm.transmit_eth(&eth, 1000, &mut sink).expect("tx");
        assert_eq!(sink.last_rate, WifiPhyRate::Rate12m);
        assert_eq!(fsm.data_tx_counts(), (1, 0));

        // Fallback success increments data_tx_fallback_ok and records failure on rate_ctrl.
        fsm.record_eth_tx_outcome(true, true, 1010);
        assert_eq!(fsm.data_tx_counts(), (1, 1));
    }

    #[test]
    fn test_gap01_ht_assoc_mcs_and_addba_accept() {
        struct FrameCaptureSink {
            last_len: usize,
            last_buf: [u8; 256],
            sent: usize,
        }
        impl StaTxSink for FrameCaptureSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let n = mpdu.len().min(self.last_buf.len());
                self.last_buf[..n].copy_from_slice(&mpdu[..n]);
                self.last_len = n;
                self.sent += 1;
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = FrameCaptureSink {
            last_len: 0,
            last_buf: [0u8; 256],
            sent: 0,
        };

        // The rate collapsed on the previous AP before the disconnect.
        fsm.rate_ctrl.set_ht_capable(true, 0xFF);
        for _ in 0..100 {
            fsm.rate_ctrl.on_tx_failure();
        }
        assert_eq!(
            fsm.rate_controller().current_data_rate_clamped(0x03FF),
            WifiPhyRate::Mcs0Lgi
        );
        fsm.rate_ctrl.set_ht_capable(false, 0);

        fsm.state = StaState::AssocWait;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ht_capable: true,
            ht_mcs_mask: 0xFF,
            ..EMPTY_CANDIDATE
        });

        // AssocResp success enables HT MCS rates on RateController, and the
        // new link starts at the default rate, not at the old AP's rate.
        let mut assoc_resp = [0u8; 30];
        assoc_resp[0] = 0x10; // AssocResp
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[26..28].copy_from_slice(&0u16.to_le_bytes()); // status = 0
        assoc_resp[28..30].copy_from_slice(&0xC005u16.to_le_bytes()); // AID = 5
        fsm.handle_rx_mpdu(&assoc_resp, -45, 100, &mut sink, |_| {})
            .expect("assoc resp");
        assert_eq!(fsm.aid(), 5);
        assert_eq!(fsm.state(), StaState::FourWayWait);
        assert_eq!(
            fsm.rate_controller().current_data_rate_clamped(0x03FF),
            WifiPhyRate::Mcs4Lgi
        );

        // Connected + HT-capable AP accepts ADDBA Request with Status 0.
        fsm.state = StaState::Connected;
        let mut addba_req = [0u8; 33];
        addba_req[0] = 0xD0;
        addba_req[4..10].copy_from_slice(&sta_mac);
        addba_req[10..16].copy_from_slice(&bssid);
        addba_req[16..22].copy_from_slice(&bssid);
        addba_req[24] = 3;
        addba_req[25] = 0;
        addba_req[26] = 0x07;
        addba_req[27..29].copy_from_slice(&0x1000u16.to_le_bytes());
        fsm.handle_rx_mpdu(&addba_req, -45, 200, &mut sink, |_| {})
            .expect("addba");
        assert_eq!(sink.sent, 1);
        assert_eq!(sink.last_len, 33);
        // Status Code at bytes 27..29 == 0 (Accept)
        assert_eq!(
            u16::from_le_bytes([sink.last_buf[27], sink.last_buf[28]]),
            0
        );

        // A new ADDBA Request forgets the refusal of the previous AP.
        fsm.last_addba_resp_status = Some(37);
        fsm.initiate_tx_ba(0, &mut sink, 300).expect("addba req");
        assert_eq!(fsm.tx_ba_diag().1, None);
    }

    /// Captures the last transmitted MPDU for the robust-rates tests.
    struct LastFrameSink {
        len: usize,
        buf: [u8; 256],
    }

    impl StaTxSink for LastFrameSink {
        fn send_mpdu(
            &mut self,
            mpdu: &[u8],
            _rate: WifiPhyRate,
            _wait_ack: bool,
            _now_ms: u64,
        ) -> Result<(), StaError> {
            let n = mpdu.len().min(self.buf.len());
            self.buf[..n].copy_from_slice(&mpdu[..n]);
            self.len = n;
            Ok(())
        }
        fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
            Ok(())
        }
        fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
            Ok(())
        }
        fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
            Ok(())
        }
        fn hw_random_u32(&mut self) -> Result<u32, StaError> {
            Ok(0x1234_5678)
        }
    }

    /// Returns the payload of the first element `tag` in an Association Request.
    fn assoc_req_ie(frame: &[u8], tag: u8) -> Option<&[u8]> {
        let mut pos = 28;
        while pos + 2 <= frame.len() {
            let end = pos + 2 + usize::from(frame[pos + 1]);
            if frame[pos] == tag {
                return frame.get(pos + 2..end);
            }
            pos = end;
        }
        None
    }

    fn ht_ap_candidate(bssid: [u8; 6]) -> ScanCandidate {
        ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            supported_rates_mask: 0x0FFF,
            ht_capable: true,
            ht_mcs_mask: 0xFF,
            ..EMPTY_CANDIDATE
        }
    }

    #[test]
    fn robust_rates_are_off_by_default_and_survive_a_reset() {
        let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(!fsm.robust_rates());
        fsm.set_robust_rates(true);
        fsm.reset_with_mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x56]);
        assert!(fsm.robust_rates());
    }

    #[test]
    fn robust_rates_limit_both_association_request_paths() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut auth_resp = [0u8; 30];
        auth_resp[0] = 0xB0;
        auth_resp[4..10].copy_from_slice(&sta_mac);
        auth_resp[10..16].copy_from_slice(&bssid);
        auth_resp[16..22].copy_from_slice(&bssid);
        auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes());

        for robust in [false, true] {
            let mut fsm = StaMacCore::new(sta_mac);
            fsm.set_robust_rates(robust);
            fsm.selected_candidate = Some(ht_ap_candidate(bssid));
            fsm.state = StaState::AuthWait;
            let mut sink = LastFrameSink {
                len: 0,
                buf: [0u8; 256],
            };
            let ext_rates: &[u8] = if robust {
                &[0x30]
            } else {
                &[0x30, 0x48, 0x60, 0x6C]
            };

            // First request, sent on the authentication response.
            fsm.handle_rx_mpdu(&auth_resp, -45, 1_000, &mut sink, |_| {})
                .expect("auth resp");
            assert_eq!(fsm.state(), StaState::AssocWait);
            let first = &sink.buf[..sink.len];
            assert_eq!(first[0], 0x00);
            assert_eq!(assoc_req_ie(first, 50), Some(ext_rates));
            assert_eq!(assoc_req_ie(first, 45).is_some(), !robust);

            // Repeated request, sent by the timer.
            sink.len = 0;
            fsm.poll_tick(1_000 + MGMT_RETRY_INTERVAL_MS, &mut sink)
                .expect("assoc retry");
            let again = &sink.buf[..sink.len];
            assert_eq!(again[0], 0x00);
            assert_eq!(assoc_req_ie(again, 50), Some(ext_rates));
            assert_eq!(assoc_req_ie(again, 45).is_some(), !robust);
        }
    }

    #[test]
    fn robust_rates_limit_the_transmit_rate() {
        let cand = ht_ap_candidate([0x02, 0x66, 0x77, 0x88, 0x99, 0xAA]);
        let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        fsm.set_robust_rates(true);
        let _ = try_association(&mut fsm, cand, 0, 100);
        let mask = fsm.selected_supported_rates_mask();
        // A long run without loss would climb to 54 Mbit/s without the limit.
        for _ in 0..500 {
            fsm.rate_ctrl.on_tx_success_with_probe(mask);
        }
        assert_eq!(fsm.current_data_rate(), WifiPhyRate::Rate24m);
        // The first step down changes the rate on the air.
        for _ in 0..RateController::FAILURE_STEP_DOWN_THRESHOLD {
            fsm.rate_ctrl.on_tx_failure();
        }
        assert_eq!(fsm.current_data_rate(), WifiPhyRate::Rate12m);
    }

    /// Runs one association attempt up to the Association Response with `status`.
    /// Returns `(number of extended rates, HT announced)` of the request.
    fn try_association(
        fsm: &mut StaMacCore,
        cand: ScanCandidate,
        status: u16,
        now_ms: u64,
    ) -> (usize, bool) {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut sink = LastFrameSink {
            len: 0,
            buf: [0u8; 256],
        };
        let mut rx = [0u8; 30];
        rx[0] = 0xB0;
        rx[4..10].copy_from_slice(&sta_mac);
        rx[10..16].copy_from_slice(&cand.bssid);
        rx[16..22].copy_from_slice(&cand.bssid);
        rx[26..28].copy_from_slice(&2u16.to_le_bytes());
        fsm.selected_candidate = Some(cand);
        fsm.state = StaState::AuthWait;
        fsm.handle_rx_mpdu(&rx, -45, now_ms, &mut sink, |_| {})
            .expect("auth resp");
        let request = &sink.buf[..sink.len];
        let announced = (
            assoc_req_ie(request, 50).expect("rates").len(),
            assoc_req_ie(request, 45).is_some(),
        );
        rx[0] = 0x10;
        rx[26..28].copy_from_slice(&status.to_le_bytes());
        rx[28..30].copy_from_slice(&0xC005u16.to_le_bytes());
        fsm.handle_rx_mpdu(&rx, -45, now_ms + 10, &mut sink, |_| {})
            .expect("assoc resp");
        announced
    }

    /// [`try_association`] results: 24 Mbps only without HT, or all rates with HT.
    const SENT_ROBUST: (usize, bool) = (1, false);
    const SENT_FULL: (usize, bool) = (4, true);

    #[test]
    fn robust_rates_give_way_when_the_ap_requires_faster_rates() {
        let cand = ht_ap_candidate([0x02, 0x66, 0x77, 0x88, 0x99, 0xAA]);
        // 10: capabilities, 18: basic rates, 27: HT required.
        for status in [10, 18, 27] {
            let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
            fsm.set_robust_rates(true);
            assert_eq!(try_association(&mut fsm, cand, status, 1_000), SENT_ROBUST);
            assert_eq!(fsm.state(), StaState::Disconnected);
            assert_eq!(try_association(&mut fsm, cand, 0, 2_000), SENT_FULL);
            assert!(!fsm.robust_rates_active());
            assert!(fsm.current_data_rate().is_ht());
            // Later joins keep the rates that this AP accepts.
            assert_eq!(try_association(&mut fsm, cand, 0, 3_000), SENT_FULL);
            // Setting the mode again starts over.
            fsm.set_robust_rates(true);
            assert_eq!(try_association(&mut fsm, cand, 0, 4_000), SENT_ROBUST);
            assert!(fsm.robust_rates_active());
        }

        // 17: the AP is full. That says nothing about the rates.
        let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        fsm.set_robust_rates(true);
        let _ = try_association(&mut fsm, cand, 17, 1_000);
        let again = try_association(&mut fsm, cand, 0, 2_000);
        assert_eq!(again, SENT_ROBUST);
    }

    #[test]
    fn robust_rates_need_a_usable_slow_rate() {
        let mut cand = ht_ap_candidate([0x02, 0x66, 0x77, 0x88, 0x99, 0xAA]);
        // Only 48 Mbit/s, and {9, 18, 36, 48, 54}: the rate ladder has no step
        // at 9 or 18 Mbit/s.
        for mask in [1 << 8, 0x0F80] {
            let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
            fsm.set_robust_rates(true);
            cand.supported_rates_mask = mask;
            let sent = try_association(&mut fsm, cand, 0, 1_000);
            assert_eq!(sent, SENT_FULL);
            assert_eq!(fsm.selected_supported_rates_mask(), mask);
        }
        // No rate element seen: use the robust set, not the unlimited ladder.
        // 802.11b only: keep the AP's rates.
        for (mask, usable) in [(0, ROBUST_RATES_MASK), (0x000F, 0x000F)] {
            let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
            fsm.set_robust_rates(true);
            cand.supported_rates_mask = mask;
            let _ = try_association(&mut fsm, cand, 0, 1_000);
            assert_eq!(fsm.selected_supported_rates_mask(), usable);
        }
    }

    #[test]
    fn robust_rates_change_only_at_the_next_association() {
        let cand = ht_ap_candidate([0x02, 0x66, 0x77, 0x88, 0x99, 0xAA]);
        let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        fsm.set_robust_rates(true);
        let _ = try_association(&mut fsm, cand, 0, 1_000);
        fsm.set_robust_rates(false);
        assert!(fsm.robust_rates_active());
        assert_eq!(fsm.selected_supported_rates_mask(), ROBUST_RATES_MASK);
        let _ = try_association(&mut fsm, cand, 0, 2_000);
        assert!(!fsm.robust_rates_active());
        assert_eq!(fsm.selected_supported_rates_mask(), 0x0FFF);
    }

    #[test]
    fn test_gap14_power_save_tim_ps_poll() {
        struct PsPollSink {
            last_len: usize,
            last_buf: [u8; 32],
            sent: usize,
        }
        impl StaTxSink for PsPollSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let n = mpdu.len().min(self.last_buf.len());
                self.last_buf[..n].copy_from_slice(&mpdu[..n]);
                self.last_len = n;
                self.sent += 1;
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        assert_eq!(fsm.power_save_mode(), PowerSaveMode::None);
        fsm.set_power_save_mode(PowerSaveMode::Minimum);
        assert_eq!(fsm.power_save_mode(), PowerSaveMode::Minimum);

        fsm.state = StaState::Connected;
        fsm.aid = 16;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ..EMPTY_CANDIDATE
        });

        let mut sink = PsPollSink {
            last_len: 0,
            last_buf: [0u8; 32],
            sent: 0,
        };

        // Beacon with TIM IE (ID=5, len=5, dtim_count=1, dtim_period=3, bitmap_ctrl=2 -> N1=2, PVB=[0x01] -> AID 16 set).
        let mut bcn = [0u8; 43];
        bcn[0] = 0x80;
        bcn[4..10].fill(0xFF);
        bcn[10..16].copy_from_slice(&bssid);
        bcn[16..22].copy_from_slice(&bssid);
        bcn[36..43].copy_from_slice(&[5, 5, 1, 3, 2, 0x01, 0x00]);
        fsm.handle_rx_mpdu(&bcn, -45, 500, &mut sink, |_| {})
            .expect("bcn tim");
        assert_eq!(sink.sent, 1);
        assert_eq!(sink.last_len, 16);
        assert_eq!(sink.last_buf[0], 0xA4);
        assert_eq!(sink.last_buf[1], 0x10);
        assert_eq!(
            u16::from_le_bytes([sink.last_buf[2], sink.last_buf[3]]),
            0xC010
        );
    }

    #[test]
    fn ht40_sgi_minstrel_wmm_sta_per_tid_seq_num() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.force_open_connected_for_test(bssid);

        struct LocalTxSink {
            last_buf: [u8; 256],
        }
        impl StaTxSink for LocalTxSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let n = mpdu.len().min(self.last_buf.len());
                self.last_buf[..n].copy_from_slice(&mpdu[..n]);
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
        }
        let mut sink = LocalTxSink {
            last_buf: [0u8; 256],
        };
        let mut eth_vo = [0u8; 64];
        eth_vo[0..6].copy_from_slice(&[0xFF; 6]);
        eth_vo[6..12].copy_from_slice(&sta_mac);
        eth_vo[12..14].copy_from_slice(&[0x86, 0xDD]);
        eth_vo[14] = 0x6B;
        eth_vo[15] = 0x80; // IPv6 EF => TID 6

        let mut eth_be = [0u8; 64];
        eth_be[0..6].copy_from_slice(&[0xFF; 6]);
        eth_be[6..12].copy_from_slice(&sta_mac);
        eth_be[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_be[14] = 0x45; // IPv4 BE => TID 0

        fsm.transmit_eth(&eth_vo, 100, &mut sink).expect("tx vo 1");
        let seq_vo_0 = u16::from_le_bytes([sink.last_buf[22], sink.last_buf[23]]) >> 4;
        fsm.transmit_eth(&eth_vo, 101, &mut sink).expect("tx vo 2");
        let seq_vo_1 = u16::from_le_bytes([sink.last_buf[22], sink.last_buf[23]]) >> 4;
        fsm.transmit_eth(&eth_be, 102, &mut sink).expect("tx be 1");
        let seq_be_0 = u16::from_le_bytes([sink.last_buf[22], sink.last_buf[23]]) >> 4;

        assert_eq!(seq_vo_0, 0);
        assert_eq!(seq_vo_1, 1);
        assert_eq!(seq_be_0, 0); // Independent per-TID 12-bit seq_num[8]

        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_enterprise_akm_threshold_allows_1_5_12() {
        assert!(StaAuthThreshold::Enterprise.allows_rsn(WPA_KEY_MGMT_IEEE8021X, WPA_CIPHER_CCMP));
        assert!(
            StaAuthThreshold::Enterprise.allows_rsn(WPA_KEY_MGMT_IEEE8021X_SHA256, WPA_CIPHER_CCMP)
        );
        assert!(StaAuthThreshold::Enterprise
            .allows_rsn(WPA_KEY_MGMT_IEEE8021X_SUITE_B_192, WPA_CIPHER_GCMP_256));
        assert!(!StaAuthThreshold::Enterprise
            .allows_rsn(WPA_KEY_MGMT_IEEE8021X_SUITE_B_192, WPA_CIPHER_CCMP));
        assert!(!StaAuthThreshold::Enterprise.allows_rsn(WPA_KEY_MGMT_PSK, WPA_CIPHER_CCMP));
    }

    #[test]
    #[cfg(not(miri))]
    fn test_psk_sha256_akm6_selection_and_trng_failure_propagation() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        assert!(StaAuthThreshold::Wpa2Psk.allows_rsn(WPA_KEY_MGMT_PSK_SHA256, WPA_CIPHER_CCMP));

        // AP advertising pure AKM 6 (WPA_KEY_MGMT_PSK_SHA256) with PMF Capable must be selected.
        let mut rsn = [0u8; 32];
        let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK_SHA256,
            PmfConfig::Capable.rsn_caps(),
            WPA_CIPHER_AES_128_CMAC,
            &mut rsn,
        )
        .expect("rsn akm 6");

        let mut fsm = StaMacCore::new(sta_mac);
        let mut cfg =
            StaConnectConfig::from_slices(b"Sha256Net", b"supersecretpsk", None, -90).expect("cfg");
        cfg.pmf = PmfConfig::Capable;
        let mut sink = MockSink::new();
        fsm.start_connect(cfg, 100, &mut sink).expect("start");
        fsm.set_early_scan_exit(true);

        let mut bcn = [0u8; 128];
        bcn[0] = 0x80;
        bcn[4..10].fill(0xFF);
        bcn[10..16].copy_from_slice(&bssid);
        bcn[16..22].copy_from_slice(&bssid);
        bcn[34] = 0x11;
        let mut p = 36;
        bcn[p] = 0;
        bcn[p + 1] = 9;
        bcn[p + 2..p + 11].copy_from_slice(b"Sha256Net");
        p += 11;
        bcn[p..p + 3].copy_from_slice(&[3, 1, 1]);
        p += 3;
        bcn[p..p + rsn_len].copy_from_slice(&rsn[..rsn_len]);
        p += rsn_len;

        fsm.record_scan_beacon(&bcn[..p], -40);
        assert_eq!(fsm.candidate_count, 1);
        fsm.poll_tick(110, &mut sink).expect("finish scan akm6");
        assert_eq!(fsm.state(), StaState::AuthWait);
        assert_eq!(fsm.active_key_mgmt, WPA_KEY_MGMT_PSK_SHA256);
        assert!(fsm.uses_sha256_kdf());

        // Hardware TRNG failure during SAE Commit must propagate Err without falling back.
        struct BrokenRngSink;
        impl StaTxSink for BrokenRngSink {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Err(StaError::Hardware(LmacError::RngHealthCheckFailed))
            }
        }

        let mut sae_rsn = [0u8; 32];
        let sae_rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_SAE,
            PmfConfig::Required.rsn_caps(),
            WPA_CIPHER_AES_128_CMAC,
            &mut sae_rsn,
        )
        .expect("sae rsn");
        let mut fsm_sae = StaMacCore::new(sta_mac);
        let mut sae_cfg =
            StaConnectConfig::from_slices(b"SaeNet", b"supersecretpsk", None, -90).expect("cfg");
        sae_cfg.auth_threshold = StaAuthThreshold::Wpa3Sae;
        fsm_sae
            .start_connect(sae_cfg, 100, &mut sink)
            .expect("start sae");
        fsm_sae.set_early_scan_exit(true);

        let mut sbcn = [0u8; 128];
        sbcn[0] = 0x80;
        sbcn[4..10].fill(0xFF);
        sbcn[10..16].copy_from_slice(&bssid);
        sbcn[16..22].copy_from_slice(&bssid);
        sbcn[34] = 0x11;
        let mut sp = 36;
        sbcn[sp] = 0;
        sbcn[sp + 1] = 6;
        sbcn[sp + 2..sp + 8].copy_from_slice(b"SaeNet");
        sp += 8;
        sbcn[sp..sp + 3].copy_from_slice(&[3, 1, 1]);
        sp += 3;
        sbcn[sp..sp + sae_rsn_len].copy_from_slice(&sae_rsn[..sae_rsn_len]);
        sp += sae_rsn_len;
        fsm_sae.record_scan_beacon(&sbcn[..sp], -40);

        let mut broken = BrokenRngSink;
        assert_eq!(
            fsm_sae.poll_tick(110, &mut broken),
            Err(StaError::Hardware(LmacError::RngHealthCheckFailed))
        );
        assert_eq!(fsm_sae.state(), StaState::Disconnected);
    }

    #[test]
    fn test_ft_roam_fte_mic_ba_reset_and_mgmt_timeouts() {
        use crate::roam_11kvr::{build_ftie_with_mic, build_mdie, compute_ftie_mic, FtieMicInputs};
        use esp32_cam_wpa2::ft::{derive_pmk_r0, derive_pmk_r1, derive_ptk_ft};

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ap2 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mdid = [0x56, 0x78];
        let r0kh_id = b"R0KH-UNIT";
        let pmk = [0x99u8; 32];

        let mut sink = MockSink::new();
        let mut fsm = StaMacCore::new(sta_mac);

        // 1. FtAuthWait and ReassocWait must time out after MGMT_HANDSHAKE_TIMEOUT_MS.
        fsm.state = StaState::FtAuthWait;
        fsm.state_entered_ms = 1_000;
        fsm.poll_tick(1_000 + MGMT_HANDSHAKE_TIMEOUT_MS - 1, &mut sink)
            .expect("before ft auth timeout");
        assert_eq!(fsm.state(), StaState::FtAuthWait);
        fsm.poll_tick(1_000 + MGMT_HANDSHAKE_TIMEOUT_MS, &mut sink)
            .expect("at ft auth timeout");
        assert_eq!(fsm.state(), StaState::Disconnected);

        fsm.state = StaState::ReassocWait;
        fsm.state_entered_ms = 5_000;
        fsm.poll_tick(5_000 + MGMT_HANDSHAKE_TIMEOUT_MS, &mut sink)
            .expect("at reassoc timeout");
        assert_eq!(fsm.state(), StaState::Disconnected);

        // 2. Bad FTE MIC in ReassocResp must reject and clear pending PTK;
        //    valid FTE MIC must clear old GTK, TX/RX BA, and tid_seq_num.
        let (r0, r0_name) = derive_pmk_r0(&pmk, b"FtUnit", mdid, r0kh_id, sta_mac).expect("r0");
        let (r1, _) = derive_pmk_r1(&r0, &r0_name, ap2, sta_mac).expect("r1");
        let snonce = [0x21u8; 32];
        let anonce = [0x43u8; 32];
        let ptk_ft = derive_ptk_ft(&r1, &snonce, &anonce, ap2, sta_mac).expect("ptk_ft");

        let mut rsn_ie = [0u8; 32];
        let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_FT_PSK,
            0,
            0,
            &mut rsn_ie,
        )
        .expect("rsn ie");

        let build_resp = |corrupt_mic: bool| -> ([u8; 192], usize) {
            let mut resp = [0u8; 192];
            resp[0] = 0x30;
            resp[4..10].copy_from_slice(&sta_mac);
            resp[10..16].copy_from_slice(&ap2);
            resp[16..22].copy_from_slice(&ap2);
            resp[24..26].copy_from_slice(&0x0411u16.to_le_bytes());
            resp[28..30].copy_from_slice(&(3u16 | 0xC000).to_le_bytes());
            let mut off = 30;
            let rsne_off = off;
            resp[off..off + rsn_len].copy_from_slice(&rsn_ie[..rsn_len]);
            off += rsn_len;
            let mdie_off = off;
            off += build_mdie(&mut resp[off..], mdid, 0x01);
            let ftie_off = off;
            off += build_ftie_with_mic(
                &mut resp[off..],
                3u16 << 8,
                &[0u8; 16],
                &anonce,
                &snonce,
                Some(&ap2),
                Some(r0kh_id),
            );
            let mut mic = compute_ftie_mic(
                &ptk_ft.kck,
                &FtieMicInputs {
                    sta_addr: sta_mac,
                    ap_addr: ap2,
                    transaction_seq: 6,
                    rsne: &resp[rsne_off..mdie_off],
                    mdie: &resp[mdie_off..ftie_off],
                    ftie: &resp[ftie_off..off],
                    ric: &[],
                },
            )
            .expect("mic");
            if corrupt_mic {
                mic[0] ^= 0x01;
            }
            resp[ftie_off + 4..ftie_off + 20].copy_from_slice(&mic);
            (resp, off)
        };

        // Case A: corrupted MIC -> Disconnected and pending PTK cleared.
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some((mdid, 0x01));
        fsm.ft_target_bssid = Some(ap2);
        fsm.ft_target_channel = 6;
        fsm.ft_snonce = snonce;
        fsm.ft_anonce = anonce;
        fsm.ft_pending_ptk = Some(ptk_ft.clone());
        fsm.state = StaState::ReassocWait;

        let (bad_resp, bad_len) = build_resp(true);
        fsm.handle_rx_mpdu(&bad_resp[..bad_len], -45, 9_000, &mut sink, |_| {})
            .expect("handle bad reassoc resp");
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert!(fsm.ft_pending_ptk.is_none());
        assert_eq!(fsm.sta_tk_for_test(), None);

        // Case B: valid MIC -> Connected on AP2, old GTK/BA/tid_seq_num cleared.
        fsm.force_open_connected_for_test(ap1);
        if let Some(ref mut cand) = fsm.selected_candidate {
            cand.ht_capable = true;
        }
        fsm.initiate_tx_ba(0, &mut sink, 9_100).expect("tx ba");
        fsm.rx_ba.start(0, 10, 2);
        fsm.tid_seq_num = [7; 8];
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some((mdid, 0x01));
        fsm.ft_target_bssid = Some(ap2);
        fsm.ft_target_channel = 6;
        fsm.ft_snonce = snonce;
        fsm.ft_anonce = anonce;
        fsm.ft_pending_ptk = Some(ptk_ft.clone());
        fsm.state = StaState::ReassocWait;

        let (ok_resp, ok_len) = build_resp(false);
        fsm.handle_rx_mpdu(&ok_resp[..ok_len], -45, 9_200, &mut sink, |_| {})
            .expect("handle valid reassoc resp");
        assert_eq!(fsm.state(), StaState::Connected);
        assert_eq!(fsm.bssid(), Some(ap2));
        assert_eq!(fsm.sta_tk_for_test(), Some(ptk_ft.tk));
        assert_eq!(fsm.active_gtk_id, None);
        assert!(fsm.gtk.iter().all(Option::is_none));
        assert_eq!(fsm.tid_seq_num, [0u16; 8]);
        assert!(!fsm.tx_ba().is_active());
        assert!(fsm.ft_pending_ptk.is_none());
        assert_eq!(fsm.ft_anonce, [0u8; 32]);
        assert_eq!(fsm.ft_snonce, [0u8; 32]);
    }

    #[cfg(all(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
    #[test]
    fn test_sta_fsm_enterprise_wps_dpp_wapi_hooks() {
        let sta_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mut fsm = StaMacCore::new(sta_mac);

        let eap_cfg = EapClientConfig::default();
        fsm.set_eap_config(&eap_cfg);
        assert!(fsm.eap_client.is_some());

        fsm.start_wps(WpsMode::Pbc, &[0x42; 32]).expect("start wps");
        let mut ie_buf = [0u8; 32];
        let ie_len = fsm.build_wps_probe_ie(false, &mut ie_buf).expect("wps ie");
        assert!(ie_len >= 6);
        assert_eq!(ie_buf[0], 0xDD);

        let dpp = DppEnrollee::new(&[0x11; 32], &[0x22; 32]).expect("dpp");
        fsm.set_dpp_enrollee(dpp);
        assert!(fsm.dpp_config().is_none());

        fsm.set_wapi_psk(b"wapi-test-psk", bssid);
        assert!(fsm.wapi_unicast_key().is_none());
    }

    #[test]
    fn test_assoc_resp_sets_best_effort_edca_of_each_ap() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        assert_eq!(fsm.be_edca(), DEFAULT_BE_EDCA);

        let mut assoc_resp = [0u8; 30 + 26];
        assoc_resp[0] = 0x10;
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0401u16.to_le_bytes());
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes());
        assoc_resp[30..].copy_from_slice(&crate::frames_80211::WMM_PARAM_IE);
        assoc_resp[41] = 0x65; // AC_BE: ECWmin 5, ECWmax 6.

        // The first AP tunes the window. The second AP sends no WMM element.
        for (len, expected) in [
            (
                assoc_resp.len(),
                crate::regs::EdcaParams {
                    cw_min: 31,
                    cw_max: 63,
                    ..DEFAULT_BE_EDCA
                },
            ),
            (30, DEFAULT_BE_EDCA),
        ] {
            fsm.active_key_mgmt = WPA_KEY_MGMT_NONE;
            fsm.selected_candidate = Some(ScanCandidate {
                bssid,
                channel: 1,
                ..EMPTY_CANDIDATE
            });
            fsm.state = StaState::AssocWait;
            fsm.handle_rx_mpdu(&assoc_resp[..len], -45, 1_000, &mut sink, |_| {})
                .expect("AssocResp succeeds");
            assert_eq!(fsm.state(), StaState::Connected);
            assert_eq!(fsm.be_edca(), expected);
        }
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_assoc_resp_from_ht40_ap_keeps_rf_bandwidth_on_ht20_primary_channel() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::phy_bridge::phy_switch_channel_20mhz(1);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();

        fsm.config = StaConnectConfig {
            ssid: {
                let mut s = [0u8; 32];
                s[..3].copy_from_slice(b"iot");
                s
            },
            ssid_len: 3,
            passphrase: [0u8; 64],
            passphrase_len: 0,
            target_bssid: None,
            min_rssi: -128,
            pmf: PmfConfig::Disabled,
            auth_threshold: StaAuthThreshold::Open,
        };
        fsm.active_key_mgmt = WPA_KEY_MGMT_NONE;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 1,
            rssi: -45,
            score: 100,
            supported_rates_mask: 0x03FF,
            ht_capable: true,
            ht_mcs_mask: 0xFF,
            ht_sgi_20: true,
            ht_40mhz: true,
            ht_sgi_40: true,
            ht_sec_offset: HtSecondaryOffset::Above,
            ..EMPTY_CANDIDATE
        });
        fsm.state = StaState::AssocWait;

        let mut assoc_resp = [0u8; 30];
        assoc_resp[0..2].copy_from_slice(&[0x10, 0x00]); // AssocResp
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0401u16.to_le_bytes());
        assoc_resp[26..28].copy_from_slice(&0u16.to_le_bytes()); // status = 0
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes()); // AID = 1

        fsm.handle_rx_mpdu(&assoc_resp, -45, 1_000, &mut sink, |_| {})
            .expect("AssocResp succeeds");
        assert_eq!(fsm.state(), StaState::Connected);
        let snap = crate::phy_bridge::host_mock_snapshot();
        assert_eq!(
            snap.bandwidth,
            WifiBandwidth::Ht20,
            "HT20-only STA must stay on 20 MHz primary channel even when AP advertises HT40"
        );
        crate::phy_bridge::host_mock_reset();
    }

    #[test]
    fn test_wpa2_gtk_key_id_3_maps_to_sta_slot_0_and_notes_ps_activity() {
        struct KeyCaptureSink {
            hal:
                crate::lmac_mmio::LmacHal<crate::hal::Esp32Chip, crate::lmac_mmio::MockWifiMmioBus>,
            gtk_slot: Option<u8>,
            gtk_key_idx: Option<u8>,
        }

        impl StaTxSink for KeyCaptureSink {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                Ok(())
            }

            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }

            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }

            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }

            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }

            fn on_install_ccmp_key(
                &mut self,
                slot: u8,
                key_idx: u8,
                bssid: [u8; 6],
                key: &[u8; 16],
            ) -> Result<(), StaError> {
                if slot != STA_PTK_KEY_SLOT {
                    self.gtk_slot = Some(slot);
                    self.gtk_key_idx = Some(key_idx);
                }
                let peer = if slot == STA_PTK_KEY_SLOT {
                    Some(bssid)
                } else {
                    None
                };
                self.hal.install_vif_ccmp_key(
                    crate::lmac_mmio::VifId::Sta,
                    slot,
                    peer,
                    key_idx,
                    key,
                );
                Ok(())
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            score: 100,
            ..EMPTY_CANDIDATE
        });

        let now_ms = 5_000u64;
        let mut expected_ps = fsm.ps;
        expected_ps.note_activity(now_ms);
        assert_ne!(fsm.ps, expected_ps);

        let mut install = PendingKeyInstall::empty();
        install.install_ptk = true;
        install.ptk_alg = WIFI_WPA_ALG_CCMP;
        install.ptk_key[..16].copy_from_slice(&[0xAAu8; 16]);
        install.ptk_key_len = 16;
        install.gtk[..16].copy_from_slice(&[0xBBu8; 16]);
        install.gtk_len = 16;
        install.gtk_alg = WIFI_WPA_ALG_CCMP;
        install.gtk_idx = 3;
        install.gtk_rsc = [0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
        install.notify_auth_done = true;

        let mut sink = KeyCaptureSink {
            hal: crate::lmac_mmio::LmacHal::new(crate::lmac_mmio::MockWifiMmioBus::new()),
            gtk_slot: None,
            gtk_key_idx: None,
        };

        fsm.handle_tx_done_action(TxDoneAction::InstallAndComplete(install), now_ms, &mut sink)
            .expect("WPA2 handshake key install succeeds");

        assert_eq!(fsm.state(), StaState::Connected);
        assert_eq!(sink.gtk_slot, Some(0));
        assert_eq!(sink.gtk_key_idx, Some(3));
        assert_ne!(
            sink.hal.bus().reg(crate::regs::HW_CRYPTO_DISABLE_END) & 1,
            0
        );
        let slot0_word1 = sink.hal.bus().reg(crate::regs::KEY_TABLE_BASE_REG + 4);
        assert_eq!((slot0_word1 >> 30) & 0x03, 3);
        assert_eq!((slot0_word1 >> 24) & 0x03, 0);
        assert_eq!(fsm.ps, expected_ps);
    }

    #[test]
    fn test_broadcast_qos_data_bypasses_rx_ba_reorder_window() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let server_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();

        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 1,
            rssi: -42,
            score: 100,
            ht_capable: true,
            ..EMPTY_CANDIDATE
        });
        fsm.active_key_mgmt = WPA_KEY_MGMT_PSK;
        let mut install = PendingKeyInstall::empty();
        install.install_ptk = true;
        install.ptk_alg = WIFI_WPA_ALG_CCMP;
        install.ptk_key[..16].copy_from_slice(&[0x11u8; 16]);
        install.ptk_key_len = 16;
        install.gtk[..16].copy_from_slice(&[0x22u8; 16]);
        install.gtk_len = 16;
        install.gtk_alg = WIFI_WPA_ALG_CCMP;
        install.gtk_idx = 1;
        install.notify_auth_done = true;
        fsm.handle_tx_done_action(TxDoneAction::InstallAndComplete(install), 1_000, &mut sink)
            .expect("WPA2 key install");

        // Negotiate RX BlockAck on TID 0 with SSN = 5, win = 8.
        fsm.rx_ba.start(0, 5, 8);
        assert!(fsm.rx_ba.is_active());
        assert_eq!(fsm.rx_ba.win_start(), 5);

        let build_hw_ccmp_qos = |da: [u8; 6], seq: u16, pn: u8, key_id: u8, tag: u8| -> [u8; 54] {
            let mut mpdu = [0u8; 54];
            mpdu[0] = 0x88; // QoS Data
            mpdu[1] = 0x42; // FromDS | Protected
            mpdu[4..10].copy_from_slice(&da);
            mpdu[10..16].copy_from_slice(&bssid);
            mpdu[16..22].copy_from_slice(&server_mac);
            mpdu[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
            mpdu[24..26].copy_from_slice(&[0x00, 0x00]); // TID 0
            mpdu[26] = pn;
            mpdu[29] = 0x20 | ((key_id & 0x03) << 6);
            mpdu[34..42].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
            mpdu[42..46].copy_from_slice(&[0x45, 0x00, 0x00, tag]);
            mpdu
        };

        // 1. Broadcast QoS Data (TID 0) with group seq = 4 (< win_start = 5) MUST deliver immediately.
        let bcast_low_seq = build_hw_ccmp_qos([0xFF; 6], 4, 1, 1, 0xA1);
        let mut eth_out = [0u8; 128];
        let len1 = fsm
            .handle_rx_mpdu_into(&bcast_low_seq, -42, true, 1_100, &mut sink, &mut eth_out)
            .expect("broadcast low seq");
        assert!(
            len1.is_some(),
            "broadcast QoS frame behind unicast BA win_start must not drop as duplicate"
        );
        assert_eq!(eth_out[17], 0xA1);
        assert_eq!(fsm.rx_ba.win_start(), 5);

        // 2. Broadcast QoS Data (TID 0) with group seq = 7 (inside unicast BA window) MUST deliver immediately.
        let bcast_in_win = build_hw_ccmp_qos([0xFF; 6], 7, 2, 1, 0xA2);
        let len2 = fsm
            .handle_rx_mpdu_into(&bcast_in_win, -42, true, 1_150, &mut sink, &mut eth_out)
            .expect("broadcast in win");
        assert!(
            len2.is_some(),
            "broadcast QoS frame inside unicast BA window must not stall in reorder buffer"
        );
        assert_eq!(eth_out[17], 0xA2);
        assert_eq!(fsm.rx_ba.win_start(), 5);

        // 3. Unicast QoS Data (TID 0) with seq = 5 advances BA window from 5 -> 6 cleanly.
        let ucast_ssn = build_hw_ccmp_qos(sta_mac, 5, 1, 0, 0xB1);
        let len3 = fsm
            .handle_rx_mpdu_into(&ucast_ssn, -42, true, 1_200, &mut sink, &mut eth_out)
            .expect("unicast ssn");
        assert!(len3.is_some());
        assert_eq!(eth_out[17], 0xB1);
        assert_eq!(fsm.rx_ba.win_start(), 6);
    }

    impl StaMacCore {
        pub(crate) fn set_selected_ht_capable_for_test(&mut self, ht: bool) {
            if let Some(ref mut cand) = self.selected_candidate {
                cand.ht_capable = ht;
                cand.ht_mcs_mask = if ht { 0xFF } else { 0 };
                self.rate_ctrl.set_ht_capable(ht, cand.ht_mcs_mask);
            }
        }
    }

    #[test]
    fn test_second_tid_addba_request_declined_without_clobbering_active_tid0() {
        struct RespCaptureSink {
            last_mpdu: [u8; 64],
            last_len: usize,
        }
        impl StaTxSink for RespCaptureSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let n = mpdu.len().min(self.last_mpdu.len());
                self.last_mpdu[..n].copy_from_slice(&mpdu[..n]);
                self.last_len = n;
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x4242_4242)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = RespCaptureSink {
            last_mpdu: [0u8; 64],
            last_len: 0,
        };
        fsm.force_open_connected_for_test(bssid);
        fsm.set_selected_ht_capable_for_test(true);

        let build_addba = |token: u8, tid: u8, win: u16, ssn: u16, seq: u16| -> [u8; 33] {
            let mut req = [0u8; 33];
            req[0] = 0xD0; // Action
            req[4..10].copy_from_slice(&sta_mac);
            req[10..16].copy_from_slice(&bssid);
            req[16..22].copy_from_slice(&bssid);
            req[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
            req[24] = 3; // BlockAck
            req[25] = 0; // ADDBA Request
            req[26] = token;
            let param = 0x0002 | (u16::from(tid & 0x0F) << 2) | ((win & 0x03FF) << 6);
            req[27..29].copy_from_slice(&param.to_le_bytes());
            req[31..33].copy_from_slice(&(ssn << 4).to_le_bytes());
            req
        };

        let req_tid0 = build_addba(1, 0, 8, 10, 1);
        fsm.handle_rx_mpdu(&req_tid0, -40, 2_000, &mut sink, |_| {})
            .expect("ADDBA TID 0");
        assert!(fsm.rx_ba.is_active());
        assert_eq!(fsm.rx_ba.tid(), 0);
        assert_eq!(fsm.rx_ba.win_start(), 10);
        let (_, status0, _, _) =
            crate::frames_80211::parse_addba_resp(&sink.last_mpdu[..sink.last_len])
                .expect("parse 0");
        assert_eq!(status0, 0);

        let req_tid6 = build_addba(2, 6, 8, 99, 2);
        fsm.handle_rx_mpdu(&req_tid6, -40, 2_050, &mut sink, |_| {})
            .expect("ADDBA TID 6");
        let (_, status6, _, _) =
            crate::frames_80211::parse_addba_resp(&sink.last_mpdu[..sink.last_len])
                .expect("parse 6");
        assert_eq!(
            status6, 37,
            "second concurrent TID ADDBA must be declined while TID 0 session owns single slot"
        );
        assert!(fsm.rx_ba.is_active());
        assert_eq!(fsm.rx_ba.tid(), 0);
        assert_eq!(fsm.rx_ba.win_start(), 10);
    }

    #[test]
    fn test_addba_req_tx_busy_rolls_back_uncommitted_rx_ba() {
        struct BusyToggleBaSink {
            tx_busy: bool,
            hw_ba_enabled: bool,
            disable_calls: usize,
            last_mpdu: [u8; 64],
            last_len: usize,
        }
        impl StaTxSink for BusyToggleBaSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                if self.tx_busy {
                    return Err(StaError::Hardware(crate::lmac_mmio::LmacError::TxBusy));
                }
                let n = mpdu.len().min(self.last_mpdu.len());
                self.last_mpdu[..n].copy_from_slice(&mpdu[..n]);
                self.last_len = n;
                Ok(())
            }
            fn on_enable_rx_ba(
                &mut self,
                _slot: u8,
                _ta: [u8; 6],
                _tid: u8,
                _ssn: u16,
                _win_size: u8,
            ) -> Result<(), StaError> {
                self.hw_ba_enabled = true;
                Ok(())
            }
            fn on_disable_rx_ba(&mut self, _slot: u8) -> Result<(), StaError> {
                self.hw_ba_enabled = false;
                self.disable_calls += 1;
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x4242_4242)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = BusyToggleBaSink {
            tx_busy: true,
            hw_ba_enabled: false,
            disable_calls: 0,
            last_mpdu: [0u8; 64],
            last_len: 0,
        };
        fsm.force_open_connected_for_test(bssid);
        fsm.set_selected_ht_capable_for_test(true);

        let mut req = [0u8; 33];
        req[0] = 0xD0;
        req[4..10].copy_from_slice(&sta_mac);
        req[10..16].copy_from_slice(&bssid);
        req[16..22].copy_from_slice(&bssid);
        req[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());
        req[24] = 3;
        req[25] = 0;
        req[26] = 7;
        let param = 0x0002 | (8u16 << 6);
        req[27..29].copy_from_slice(&param.to_le_bytes());
        req[31..33].copy_from_slice(&(42u16 << 4).to_le_bytes());

        fsm.handle_rx_mpdu(&req, -40, 2_000, &mut sink, |_| {})
            .expect("ADDBA while tx_busy");
        assert!(
            !fsm.rx_ba.is_active(),
            "rx_ba must not commit when ADDBA Response TX fails with TxBusy"
        );
        assert!(
            !sink.hw_ba_enabled && sink.disable_calls == 1,
            "HW RX BA slot must roll back when ADDBA Response cannot be sent"
        );

        sink.tx_busy = false;
        req[22..24].copy_from_slice(&(2u16 << 4).to_le_bytes());
        fsm.handle_rx_mpdu(&req, -40, 2_100, &mut sink, |_| {})
            .expect("ADDBA retry when idle");
        assert!(fsm.rx_ba.is_active());
        assert_eq!(fsm.rx_ba.win_start(), 42);
        assert!(sink.hw_ba_enabled);
        let (_, status, _, _) =
            crate::frames_80211::parse_addba_resp(&sink.last_mpdu[..sink.last_len])
                .expect("parse ADDBA resp");
        assert_eq!(status, 0);
    }

    #[test]
    fn test_ft_r0_uses_active_akm_pmk_and_clears_on_cred_change() {
        use esp32_cam_wpa2::ft::derive_pmk_r0;
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut fsm = StaMacCore::new(sta_mac);
        let cfg = StaConnectConfig::from_slices(b"FtSae", b"pskpass123", None, -128).expect("cfg");
        fsm.apply_connect_config(cfg).expect("apply cfg");

        let mdid = [0x12, 0x34];
        fsm.ft_mdid = Some((mdid, 0x01));

        // Disconnected state must be rejected even with FT AKM.
        let sae_pmk = [0xA5u8; 32];
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_SAE;
        fsm.wpa.set_pmk(&sae_pmk);
        assert_eq!(fsm.set_ft_r0kh_id(b"r0kh1"), Err(StaError::NotConnected));
        assert!(!fsm.ft_ctx.has_r0);

        // Non-FT AKM must be rejected even when Connected.
        fsm.state = StaState::Connected;
        fsm.active_key_mgmt = WPA_KEY_MGMT_PSK;
        assert_eq!(fsm.set_ft_r0kh_id(b"r0kh1"), Err(StaError::InvalidConfig));
        assert!(!fsm.ft_ctx.has_r0);

        // FT-SAE when Connected must derive PMK-R0 from the active SAE PMK, not cached PSK PMK.
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_SAE;
        fsm.set_ft_r0kh_id(b"r0kh1").expect("ft-sae r0kh");
        assert!(fsm.ft_ctx.has_r0);
        let (expected_r0, expected_name) =
            derive_pmk_r0(&sae_pmk, b"FtSae", mdid, b"r0kh1", sta_mac).expect("r0");
        assert_eq!(fsm.ft_ctx.pmk_r0, expected_r0);
        assert_eq!(fsm.ft_ctx.pmk_r0_name, expected_name);

        // Credential change must clear and zeroize ft_ctx and ft_mdid.
        let new_cfg =
            StaConnectConfig::from_slices(b"FtSae", b"newpass456", None, -128).expect("new cfg");
        fsm.apply_connect_config(new_cfg).expect("apply new cfg");
        assert!(!fsm.ft_ctx.has_r0);
        assert_eq!(fsm.ft_ctx.pmk_r0, [0u8; 32]);
        assert!(fsm.ft_mdid.is_none());
    }

    #[test]
    fn test_set_ft_r0kh_id_propagates_errors() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut fsm = StaMacCore::new(sta_mac);

        // 1. Missing MDID returns InvalidConfig when Connected.
        let cfg = StaConnectConfig::from_slices(b"FtMesh", b"pskpass123", None, -128).expect("cfg");
        fsm.apply_connect_config(cfg).expect("apply cfg");
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = None;
        assert_eq!(fsm.set_ft_r0kh_id(b"r0kh1"), Err(StaError::InvalidConfig));

        // 2. FT-SAE without an active SAE PMK returns InvalidConfig.
        fsm.ft_mdid = Some(([0x12, 0x34], 0x01));
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_SAE;
        assert_eq!(fsm.set_ft_r0kh_id(b"r0kh1"), Err(StaError::InvalidConfig));

        // 3. FT-PSK propagates ensure_cached_pmk() error (open/empty passphrase).
        let open_cfg = StaConnectConfig::from_slices(b"FtOpen", b"", None, -128).expect("open cfg");
        fsm.apply_connect_config(open_cfg).expect("apply open cfg");
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some(([0x12, 0x34], 0x01));
        assert_eq!(fsm.set_ft_r0kh_id(b"r0kh1"), Err(StaError::InvalidConfig));

        // 4. Invalid R0KH-ID (empty or > 48 bytes) propagates init_r0() error.
        let valid_cfg =
            StaConnectConfig::from_slices(b"FtMesh", b"pskpass123", None, -128).expect("valid cfg");
        fsm.apply_connect_config(valid_cfg)
            .expect("apply valid cfg");
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some(([0x12, 0x34], 0x01));
        assert_eq!(fsm.set_ft_r0kh_id(b""), Err(StaError::InvalidConfig));
        assert_eq!(
            fsm.set_ft_r0kh_id(&[0x41u8; 49]),
            Err(StaError::InvalidConfig)
        );
        assert!(!fsm.ft_ctx.has_r0);
    }

    #[test]
    fn test_ft_ctx_and_mdid_zeroized_on_disconnect_and_scan() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        let cfg = StaConnectConfig::from_slices(b"FtMesh", b"pskpass123", None, -128).expect("cfg");
        fsm.apply_connect_config(cfg).expect("apply cfg");

        // 1. disconnect() clears and zeroizes ft_ctx and ft_mdid.
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some(([0x11, 0x22], 0x01));
        fsm.set_ft_r0kh_id(b"r0kh1").expect("r0kh1");
        assert!(fsm.ft_ctx.has_r0);
        fsm.disconnect(3, 1_000, &mut sink).expect("disconnect");
        assert!(!fsm.ft_ctx.has_r0);
        assert_eq!(fsm.ft_ctx.pmk_r0, [0u8; 32]);
        assert_eq!(fsm.ft_ctx.pmk_r1, [0u8; 32]);
        assert!(fsm.ft_mdid.is_none());

        // 2. start_scan() clears and zeroizes ft_ctx and ft_mdid.
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some(([0x33, 0x44], 0x01));
        fsm.set_ft_r0kh_id(b"r0kh2").expect("r0kh2");
        assert!(fsm.ft_ctx.has_r0);
        fsm.start_scan(2_000, &mut sink).expect("start_scan");
        assert!(!fsm.ft_ctx.has_r0);
        assert_eq!(fsm.ft_ctx.pmk_r0, [0u8; 32]);
        assert_eq!(fsm.ft_ctx.pmk_r1, [0u8; 32]);
        assert!(fsm.ft_mdid.is_none());
    }

    #[test]
    fn test_ft_reassoc_resp_validates_rsne_and_requires_igtk_with_pmf() {
        use crate::roam_11kvr::{build_ftie_with_mic, build_mdie, compute_ftie_mic, FtieMicInputs};
        use esp32_cam_wpa2::ft::{derive_pmk_r0, derive_pmk_r1, derive_ptk_ft};

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ap2 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mdid = [0xAA, 0xBB];
        let r0kh_id = b"r0kh";
        let pmk = [0x33u8; 32];
        let (r0, r0_name) = derive_pmk_r0(&pmk, b"FtPmf", mdid, r0kh_id, sta_mac).expect("r0");
        let (r1, _) = derive_pmk_r1(&r0, &r0_name, ap2, sta_mac).expect("r1");
        let snonce = [0x21u8; 32];
        let anonce = [0x43u8; 32];
        let ptk_ft = derive_ptk_ft(&r1, &snonce, &anonce, ap2, sta_mac).expect("ptk_ft");

        let build_resp_with_akm =
            |akm: u32, rsn_caps: u16, mgmt_cipher: u32| -> ([u8; 192], usize) {
                let mut rsn_ie = [0u8; 32];
                let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
                    WPA_PROTO_RSN,
                    WPA_CIPHER_CCMP,
                    WPA_CIPHER_CCMP,
                    akm,
                    rsn_caps,
                    mgmt_cipher,
                    &mut rsn_ie,
                )
                .expect("rsn ie");
                let mut resp = [0u8; 192];
                resp[0] = 0x30;
                resp[4..10].copy_from_slice(&sta_mac);
                resp[10..16].copy_from_slice(&ap2);
                resp[16..22].copy_from_slice(&ap2);
                resp[24..26].copy_from_slice(&0x0411u16.to_le_bytes());
                resp[28..30].copy_from_slice(&(3u16 | 0xC000).to_le_bytes());
                let mut off = 30;
                let rsne_off = off;
                resp[off..off + rsn_len].copy_from_slice(&rsn_ie[..rsn_len]);
                off += rsn_len;
                let mdie_off = off;
                off += build_mdie(&mut resp[off..], mdid, 0x01);
                let ftie_off = off;
                off += build_ftie_with_mic(
                    &mut resp[off..],
                    3u16 << 8,
                    &[0u8; 16],
                    &anonce,
                    &snonce,
                    Some(&ap2),
                    Some(r0kh_id),
                );
                let mic = compute_ftie_mic(
                    &ptk_ft.kck,
                    &FtieMicInputs {
                        sta_addr: sta_mac,
                        ap_addr: ap2,
                        transaction_seq: 6,
                        rsne: &resp[rsne_off..mdie_off],
                        mdie: &resp[mdie_off..ftie_off],
                        ftie: &resp[ftie_off..off],
                        ric: &[],
                    },
                )
                .expect("mic");
                resp[ftie_off + 4..ftie_off + 20].copy_from_slice(&mic);
                (resp, off)
            };

        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.config.pmf = PmfConfig::Required;

        // Wrong AKM in RSNE must be rejected even with a valid FTE MIC.
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some((mdid, 0x01));
        fsm.ft_target_bssid = Some(ap2);
        fsm.ft_snonce = snonce;
        fsm.ft_anonce = anonce;
        fsm.ft_pending_ptk = Some(ptk_ft.clone());
        fsm.state = StaState::ReassocWait;
        let (bad_akm, bad_akm_len) = build_resp_with_akm(
            WPA_KEY_MGMT_PSK,
            PmfConfig::Required.rsn_caps(),
            WPA_CIPHER_AES_128_CMAC,
        );
        fsm.handle_rx_mpdu(&bad_akm[..bad_akm_len], -45, 9_000, &mut sink, |_| {})
            .expect("handle bad akm");
        assert_eq!(fsm.state(), StaState::Disconnected);

        // Missing IGTK when PMF is active must be rejected.
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some((mdid, 0x01));
        fsm.ft_target_bssid = Some(ap2);
        fsm.ft_snonce = snonce;
        fsm.ft_anonce = anonce;
        let (no_igtk, no_igtk_len) = build_resp_with_akm(
            WPA_KEY_MGMT_FT_PSK,
            PmfConfig::Required.rsn_caps(),
            WPA_CIPHER_AES_128_CMAC,
        );
        fsm.ft_pending_ptk = Some(ptk_ft);
        fsm.state = StaState::ReassocWait;
        fsm.handle_rx_mpdu(&no_igtk[..no_igtk_len], -45, 9_100, &mut sink, |_| {})
            .expect("handle missing igtk");
        assert_eq!(fsm.state(), StaState::Disconnected);
    }

    fn setup_pmf_connected_sta(
        sta_mac: [u8; 6],
        bssid: [u8; 6],
        ptk_bytes: [u8; 16],
    ) -> StaMacCore {
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.config.pmf = PmfConfig::Required;
        fsm.force_open_connected_for_test(bssid);
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 1,
            rssi: -45,
            score: 100,
            ht_capable: true,
            ..EMPTY_CANDIDATE
        });
        fsm.active_key_mgmt = WPA_KEY_MGMT_PSK_SHA256;
        fsm.wpa
            .on_ft_roam_completed(
                bssid,
                WPA_KEY_MGMT_PSK_SHA256,
                None,
                PmfConfig::Required.rsn_caps(),
                &[0u8; 16],
                &[0u8; 16],
                &ptk_bytes,
                None,
                None,
            )
            .expect("ft roam test setup");
        fsm.ptk = Some(InstalledCipherKey::new(&ptk_bytes));
        assert!(fsm.pmf_active());
        fsm
    }

    fn build_unprotected_action_mpdu(
        da: [u8; 6],
        sa: [u8; 6],
        bssid: [u8; 6],
        body: &[u8],
        out: &mut [u8],
    ) -> usize {
        out[0] = 0xD0;
        out[1] = 0x00;
        out[2..4].copy_from_slice(&[0x00, 0x00]);
        out[4..10].copy_from_slice(&da);
        out[10..16].copy_from_slice(&sa);
        out[16..22].copy_from_slice(&bssid);
        out[22..24].copy_from_slice(&[0x00, 0x00]);
        out[24..24 + body.len()].copy_from_slice(body);
        24 + body.len()
    }

    fn build_protected_action_mpdu(
        da: [u8; 6],
        sa: [u8; 6],
        bssid: [u8; 6],
        ptk: &[u8; 16],
        pn: u64,
        body: &[u8],
        out: &mut [u8],
    ) -> usize {
        let mut hdr = [0u8; 24];
        hdr[0] = 0xD0;
        hdr[1] = 0x40;
        hdr[4..10].copy_from_slice(&da);
        hdr[10..16].copy_from_slice(&sa);
        hdr[16..22].copy_from_slice(&bssid);
        encrypt_protected_mgmt_ccmp(ptk, pn, &hdr, body, out).expect("encrypt action")
    }

    #[test]
    fn test_pmf_drops_unprotected_robust_action_frames() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ptk = [0x55u8; 16];
        let mut fsm = setup_pmf_connected_sta(sta_mac, bssid, ptk);
        let mut sink = MockSink::new();
        let mut buf = [0u8; 128];

        // 1. Unprotected ADDBA Request (Cat 3, Act 0) must be dropped.
        let addba_req = [3, 0, 1, 0x02, 0x04, 0x00, 0x00, 0x10, 0x00];
        let len = build_unprotected_action_mpdu(sta_mac, bssid, bssid, &addba_req, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 1_000, &mut sink, |_| {})
            .expect("unprotected addba req");
        assert!(!fsm.rx_ba.is_active());
        assert_eq!(sink.sent_frames, 0);

        // 2. Unprotected DELBA (Cat 3, Act 2) must not tear down an active RX BA session.
        fsm.rx_ba.start(0, 1, 16);
        let delba = [3, 2, 0x00, 0x08, 0x01, 0x00]; // initiator=1, tid=0
        let len = build_unprotected_action_mpdu(sta_mac, bssid, bssid, &delba, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 1_100, &mut sink, |_| {})
            .expect("unprotected delba");
        assert!(fsm.rx_ba.is_active());

        // 3. Unprotected Spectrum Management CSA (Cat 0, Act 4) must be dropped.
        let csa = [0, 4, 37, 3, 1, 6, 3];
        let len = build_unprotected_action_mpdu(sta_mac, bssid, bssid, &csa, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 1_200, &mut sink, |_| {})
            .expect("unprotected csa");
        assert_eq!(fsm.pending_ap_csa, None);

        // 4. Unprotected Radio Measurement Neighbor Report Resp (Cat 5, Act 5) must be dropped.
        let nr_body = [
            5, 5, 1, 52, 13, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02, 0, 0, 0, 0, 81, 6, 7,
        ];
        let len = build_unprotected_action_mpdu(sta_mac, bssid, bssid, &nr_body, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 1_300, &mut sink, |_| {})
            .expect("unprotected neighbor report");
        assert_eq!(fsm.neighbor_count, 0);

        // 5. Unprotected WNM BTM Request (Cat 10, Act 7) must be dropped.
        let btm = [10, 7, 1, 0x00, 0x00, 0x00, 10];
        let len = build_unprotected_action_mpdu(sta_mac, bssid, bssid, &btm, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 1_400, &mut sink, |_| {})
            .expect("unprotected btm req");
        assert_eq!(sink.sent_frames, 0);

        // 6. Unprotected SA Query Request (Cat 8, Act 0) must be dropped.
        let sa_q = [ACTION_CAT_SA_QUERY, SA_QUERY_ACTION_REQ, 0x12, 0x34];
        let len = build_unprotected_action_mpdu(sta_mac, bssid, bssid, &sa_q, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 1_500, &mut sink, |_| {})
            .expect("unprotected sa query");
        assert_eq!(sink.sent_frames, 0);

        // 7. Unprotected Public Action Extended CSA (Cat 4, Act 4) has a Protected Dual (Cat 9) and must be dropped under PMF.
        let ext_csa = [4, 4, 1, 81, 11, 2];
        let len = build_unprotected_action_mpdu(sta_mac, bssid, bssid, &ext_csa, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 1_600, &mut sink, |_| {})
            .expect("unprotected ext csa");
        assert_eq!(fsm.pending_ap_csa, None);
    }

    #[test]
    fn test_pmf_accepts_protected_robust_action_frames_and_rejects_replay() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ptk = [0x55u8; 16];
        let mut fsm = setup_pmf_connected_sta(sta_mac, bssid, ptk);
        let mut sink = MockSink::new();
        let mut buf = [0u8; 160];

        // 1. Protected ADDBA Request (pn = 1) is decrypted and accepted.
        let addba_req = [3, 0, 1, 0x02, 0x04, 0x00, 0x00, 0x10, 0x00];
        let len = build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 1, &addba_req, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 2_000, &mut sink, |_| {})
            .expect("protected addba req");
        assert!(fsm.rx_ba.is_active());
        assert_eq!(fsm.mgmt_rx_pn, 1);
        assert_eq!(sink.sent_frames, 1);

        // 2. Replayed Protected DELBA (pn = 1 <= mgmt_rx_pn) is rejected.
        let delba = [3, 2, 0x00, 0x08, 0x01, 0x00];
        let len = build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 1, &delba, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 2_100, &mut sink, |_| {})
            .expect("replayed delba");
        assert!(fsm.rx_ba.is_active());
        assert_eq!(fsm.mgmt_rx_pn, 1);

        // 3. Protected CSA Action (pn = 2) is decrypted and accepted.
        let csa = [0, 4, 37, 3, 1, 6, 3];
        let len = build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 2, &csa, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 2_200, &mut sink, |_| {})
            .expect("protected csa");
        assert_eq!(fsm.pending_ap_csa, Some((6, 3)));
        assert_eq!(fsm.mgmt_rx_pn, 2);

        // 4. Protected Neighbor Report Resp (pn = 3) is decrypted and accepted.
        let nr_body = [
            5, 5, 1, 52, 13, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02, 0, 0, 0, 0, 81, 6, 7,
        ];
        let len = build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 3, &nr_body, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 2_300, &mut sink, |_| {})
            .expect("protected neighbor report");
        assert_eq!(fsm.neighbor_count, 1);
        assert_eq!(fsm.mgmt_rx_pn, 3);

        // 5. Protected BTM Request (pn = 4) is decrypted and sends BTM Response.
        let btm = [10, 7, 1, 0x00, 0x00, 0x00, 10];
        let len = build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 4, &btm, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 2_400, &mut sink, |_| {})
            .expect("protected btm req");
        assert_eq!(sink.sent_frames, 2);
        assert_eq!(fsm.mgmt_rx_pn, 4);

        // 6. Protected DELBA with fresh PN (pn = 5) tears down RX BA.
        let len = build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 5, &delba, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 2_500, &mut sink, |_| {})
            .expect("protected delba");
        assert!(!fsm.rx_ba.is_active());
        assert_eq!(fsm.mgmt_rx_pn, 5);

        // 7. Protected Dual Extended CSA (Cat 9, Act 4, pn = 6) is decrypted and accepted.
        let prot_ext_csa = [9, 4, 1, 81, 11, 2];
        let len =
            build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 6, &prot_ext_csa, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 2_600, &mut sink, |_| {})
            .expect("protected ext csa");
        assert_eq!(fsm.pending_ap_csa, Some((11, 2)));
        assert_eq!(fsm.mgmt_rx_pn, 6);
    }

    #[test]
    fn test_logic_021_pmf_encrypts_outgoing_robust_action_frames_and_decrypts_large_mpdu() {
        struct CaptureSink {
            last_mpdu: [u8; 256],
            last_len: usize,
        }
        impl StaTxSink for CaptureSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _is_mgmt: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                self.last_len = mpdu.len();
                self.last_mpdu[..mpdu.len()].copy_from_slice(mpdu);
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x4242_4242)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ptk = [0x55u8; 16];
        let mut fsm = setup_pmf_connected_sta(sta_mac, bssid, ptk);
        fsm.set_selected_ht_capable_for_test(true);
        let mut sink = CaptureSink {
            last_mpdu: [0u8; 256],
            last_len: 0,
        };
        let mut buf = [0u8; 320];
        let mut plain_out = [0u8; 128];

        // 1. Protected ADDBA Request with > 128-byte body decrypts in 512-byte buffer
        //    and produces a CCMP-encrypted ADDBA Response.
        let mut large_addba_req = [0u8; 160];
        large_addba_req[..9].copy_from_slice(&[3, 0, 7, 0x02, 0x04, 0x00, 0x00, 0x10, 0x00]);
        let len =
            build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 1, &large_addba_req, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 3_000, &mut sink, |_| {})
            .expect("large protected addba req");
        assert!(fsm.rx_ba.is_active());
        assert_ne!(sink.last_mpdu[1] & 0x40, 0);
        let (plen, pn) =
            decrypt_protected_mgmt_ccmp(&ptk, &sink.last_mpdu[..sink.last_len], &mut plain_out)
                .expect("decrypt addba resp");
        assert_eq!(pn, 1);
        assert_eq!(
            parse_addba_resp_body(&plain_out[..plen]).expect("parse addba resp body"),
            (7, 0, 0x0202, 0)
        );

        // 2. Protected BTM Request produces a CCMP-encrypted BTM Response.
        let btm = [10, 7, 9, 0x00, 0x00, 0x00, 10];
        let len = build_protected_action_mpdu(sta_mac, bssid, bssid, &ptk, 2, &btm, &mut buf);
        fsm.handle_rx_mpdu(&buf[..len], -45, 3_100, &mut sink, |_| {})
            .expect("protected btm req");
        assert_ne!(sink.last_mpdu[1] & 0x40, 0);
        let (plen, pn) =
            decrypt_protected_mgmt_ccmp(&ptk, &sink.last_mpdu[..sink.last_len], &mut plain_out)
                .expect("decrypt btm resp");
        assert_eq!(pn, 2);
        assert!(plen >= 3);
        assert_eq!(plain_out[0], 10);
        assert_eq!(plain_out[1], 8);
        assert_eq!(plain_out[2], 9);

        // 3. Outgoing ADDBA Request and Neighbor Report Request are CCMP-encrypted under PMF.
        fsm.initiate_tx_ba(0, &mut sink, 3_200)
            .expect("initiate tx ba");
        assert_ne!(sink.last_mpdu[1] & 0x40, 0);
        let (plen, pn) =
            decrypt_protected_mgmt_ccmp(&ptk, &sink.last_mpdu[..sink.last_len], &mut plain_out)
                .expect("decrypt addba req");
        assert_eq!(pn, 3);
        assert!(parse_addba_req_body(&plain_out[..plen]).is_ok());

        fsm.request_neighbor_report(Some(b"TestSSID"), &mut sink, 3_300)
            .expect("request neighbor report");
        assert_ne!(sink.last_mpdu[1] & 0x40, 0);
        let (plen, pn) =
            decrypt_protected_mgmt_ccmp(&ptk, &sink.last_mpdu[..sink.last_len], &mut plain_out)
                .expect("decrypt neighbor report req");
        assert_eq!(pn, 4);
        assert!(plen >= 2);
        assert_eq!(plain_out[0], 5);
        assert_eq!(plain_out[1], 4);
    }

    #[cfg(feature = "wapi")]
    #[test]
    fn test_logic_022_wapi_controlled_port_gating_and_wpi_sms4_datapath() {
        use esp32_cam_wpa2::crypto::hash::{hmac_sha256_vector, sha256_vector};
        use esp32_cam_wpa2::wapi::{
            build_wai_packet, wapi_derive_bk_psk, wapi_kd_hmac_sha256, WaiSubtype,
        };

        struct CaptureSink {
            last_mpdu: [u8; 512],
            last_len: usize,
            tx_count: usize,
        }
        impl StaTxSink for CaptureSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _is_mgmt: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                self.tx_count += 1;
                self.last_len = mpdu.len().min(self.last_mpdu.len());
                self.last_mpdu[..self.last_len].copy_from_slice(&mpdu[..self.last_len]);
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x4242_4242)
            }
        }

        fn build_ap_to_sta_data(
            da: [u8; 6],
            bssid: [u8; 6],
            sa: [u8; 6],
            ethertype: [u8; 2],
            payload: &[u8],
            out: &mut [u8],
        ) -> usize {
            out[0..2].copy_from_slice(&[0x08, 0x02]); // Data, FromDS=1
            out[2..4].copy_from_slice(&[0x00, 0x00]);
            out[4..10].copy_from_slice(&da);
            out[10..16].copy_from_slice(&bssid);
            out[16..22].copy_from_slice(&sa);
            out[22..24].copy_from_slice(&[0x10, 0x00]);
            out[24..30].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
            out[30..32].copy_from_slice(&ethertype);
            out[32..32 + payload.len()].copy_from_slice(payload);
            32 + payload.len()
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let psk = b"wapi-secret-passphrase";
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = CaptureSink {
            last_mpdu: [0u8; 512],
            last_len: 0,
            tx_count: 0,
        };
        let mut cand = EMPTY_CANDIDATE;
        cand.bssid = bssid;
        cand.channel = 1;
        fsm.selected_candidate = Some(cand);

        let bk = wapi_derive_bk_psk(psk);
        let bkid_hash = sha256_vector(&[&bk, &bssid, &sta_mac]);
        let mut req_body = [0u8; 62];
        req_body[1..17].copy_from_slice(&bkid_hash[..16]);
        req_body[17] = 0;
        req_body[18..24].copy_from_slice(&bssid);
        req_body[24..30].copy_from_slice(&sta_mac);
        req_body[30..62].copy_from_slice(&[0xAA; 32]);
        let mut wai_pkt = [0u8; 256];
        let req_len = build_wai_packet(WaiSubtype::UnicastKeyNegReq, 1, &req_body, &mut wai_pkt)
            .expect("build req");

        let mut mpdu = [0u8; 512];
        // 1. WAI frame with non-WAPI AKM (WPA_KEY_MGMT_NONE) must be rejected.
        fsm.state = StaState::FourWayWait;
        fsm.active_key_mgmt = WPA_KEY_MGMT_NONE;
        fsm.wapi_sm = Some(WapiStaStateMachine::from_psk(psk, sta_mac, bssid));
        let len = build_ap_to_sta_data(
            sta_mac,
            bssid,
            bssid,
            WAI_ETHERTYPE,
            &wai_pkt[..req_len],
            &mut mpdu,
        );
        let res = fsm.handle_rx_mpdu(&mpdu[..len], -45, 1_000, &mut sink, |_| {});
        assert!(res.is_err());
        assert_eq!(fsm.state(), StaState::FourWayWait);
        assert!(fsm.wapi_unicast_key().is_none());

        // 2. Broadcast addr1 WAI frame under active WAPI mode must be rejected.
        fsm.set_wapi_psk(psk, bssid);
        assert_eq!(fsm.active_key_mgmt, WPA_KEY_MGMT_WAPI);
        let bcast = [0xFF; 6];
        let len = build_ap_to_sta_data(
            bcast,
            bssid,
            bssid,
            WAI_ETHERTYPE,
            &wai_pkt[..req_len],
            &mut mpdu,
        );
        let res = fsm.handle_rx_mpdu(&mpdu[..len], -45, 1_100, &mut sink, |_| {});
        assert!(res.is_err());
        assert_eq!(fsm.state(), StaState::FourWayWait);

        // 3. Valid unicast WAI handshake installs USK and transitions to Connected.
        let len = build_ap_to_sta_data(
            sta_mac,
            bssid,
            bssid,
            WAI_ETHERTYPE,
            &wai_pkt[..req_len],
            &mut mpdu,
        );
        fsm.handle_rx_mpdu(&mpdu[..len], -45, 1_200, &mut sink, |_| {})
            .expect("wai req");
        assert_eq!(sink.tx_count, 1);

        // Derive STA nonce matching Mock hw_random_u32 (0x4242_4242 LE = 0x42 repeat).
        let sta_nonce = [0x42u8; 32];
        let mut ctx = [0u8; 76];
        ctx[0..6].copy_from_slice(&bssid);
        ctx[6..12].copy_from_slice(&sta_mac);
        ctx[12..44].copy_from_slice(&[0xAA; 32]);
        ctx[44..76].copy_from_slice(&sta_nonce);
        let mut derived = [0u8; 96];
        wapi_kd_hmac_sha256(
            &bk,
            b"pairwise key expansion for unicast and additional keys and nonce",
            &ctx,
            &mut derived,
        );
        let mak = &derived[32..48];
        let mut conf_body = [0u8; 82];
        conf_body[1..17].copy_from_slice(&bkid_hash[..16]);
        conf_body[17] = 0;
        conf_body[18..24].copy_from_slice(&bssid);
        conf_body[24..30].copy_from_slice(&sta_mac);
        conf_body[30..62].copy_from_slice(&sta_nonce);
        let conf_mic = hmac_sha256_vector(mak, &[&conf_body[..62]]);
        conf_body[62..82].copy_from_slice(&conf_mic[..20]);
        let conf_len = build_wai_packet(
            WaiSubtype::UnicastKeyNegConfirm,
            2,
            &conf_body,
            &mut wai_pkt,
        )
        .expect("build conf");
        let len = build_ap_to_sta_data(
            sta_mac,
            bssid,
            bssid,
            WAI_ETHERTYPE,
            &wai_pkt[..conf_len],
            &mut mpdu,
        );
        fsm.handle_rx_mpdu(&mpdu[..len], -45, 1_300, &mut sink, |_| {})
            .expect("wai confirm");
        assert_eq!(fsm.state(), StaState::Connected);
        let usk = fsm.wapi_unicast_key().expect("usk installed");

        // 4. Unencrypted Ethernet data must be rejected under WAPI.
        let unenc_len =
            build_ap_to_sta_data(sta_mac, bssid, bssid, [0x08, 0x00], b"plaintext", &mut mpdu);
        assert_eq!(
            fsm.handle_rx_mpdu(&mpdu[..unenc_len], -45, 1_400, &mut sink, |_| {}),
            Err(StaError::Frame(FrameError::UnencryptedPayloadRejected))
        );

        // 5. Outgoing Ethernet TX is WPI-SMS4 encrypted and decrypts with USK.
        let mut eth_tx = [0u8; 24];
        eth_tx[0..6].copy_from_slice(&bssid);
        eth_tx[6..12].copy_from_slice(&sta_mac);
        eth_tx[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_tx[14..24].copy_from_slice(b"hello-wapi");
        fsm.transmit_eth(&eth_tx, 1_500, &mut sink)
            .expect("wapi tx");
        assert_ne!(sink.last_mpdu[1] & 0x40, 0);
        let mut plain_dec = [0u8; 128];
        let tx_hdr_len = if ((sink.last_mpdu[0] >> 4) & 0x0F) == 0x08 {
            26
        } else {
            24
        };
        let mut tx_aad = [0u8; 26];
        tx_aad[..tx_hdr_len].copy_from_slice(&sink.last_mpdu[..tx_hdr_len]);
        tx_aad[1] &= !0x08;
        let (kidx, _pn, plen) = wpi_sms4_decrypt(
            &usk.enc_key,
            &usk.mic_key,
            &sink.last_mpdu[tx_hdr_len..sink.last_len],
            &tx_aad[..tx_hdr_len],
            &mut plain_dec,
        )
        .expect("decrypt wapi tx");
        assert_eq!(kidx, usk.key_idx & 0x01);
        assert_eq!(&plain_dec[8..plen], b"hello-wapi");

        // 6. Incoming WPI-SMS4 encrypted data MPDU is decrypted and delivered, and replay is rejected.
        let mut rx_mpdu = [0u8; 256];
        rx_mpdu[0..2].copy_from_slice(&[0x08, 0x42]); // Data, FromDS=1, Protected=1
        rx_mpdu[2..4].copy_from_slice(&[0x00, 0x00]);
        rx_mpdu[4..10].copy_from_slice(&sta_mac);
        rx_mpdu[10..16].copy_from_slice(&bssid);
        rx_mpdu[16..22].copy_from_slice(&bssid);
        rx_mpdu[22..24].copy_from_slice(&[0x20, 0x00]);
        let mut rx_plain = [0u8; 18];
        rx_plain[0..6].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        rx_plain[6..8].copy_from_slice(&[0x08, 0x00]);
        rx_plain[8..18].copy_from_slice(b"wapi-rx-ok");
        let mut rx_pn = [0u8; 16];
        rx_pn[0] = 1;
        let (rx_hdr, rx_body) = rx_mpdu.split_at_mut(24);
        let enc_len = wpi_sms4_encrypt(
            &usk.enc_key,
            &usk.mic_key,
            usk.key_idx,
            &rx_pn,
            rx_hdr,
            &rx_plain,
            rx_body,
        )
        .expect("encrypt rx");
        let mut delivered = [0u8; 64];
        let mut delivered_len = 0usize;
        fsm.handle_rx_mpdu(&rx_mpdu[..24 + enc_len], -45, 1_600, &mut sink, |eth| {
            delivered_len = eth.len();
            delivered[..delivered_len].copy_from_slice(eth);
        })
        .expect("wapi rx");
        assert_eq!(&delivered[14..delivered_len], b"wapi-rx-ok");
        assert_eq!(
            fsm.handle_rx_mpdu(&rx_mpdu[..24 + enc_len], -45, 1_610, &mut sink, |_| {}),
            Err(StaError::ReplayDetected)
        );

        // 7. 128-bit PN upper bytes (pn[8..16]) are tracked without truncation.
        let mut rx_pn_high = [0u8; 16];
        rx_pn_high[8] = 1; // 2^64 > 1
        let (rx_hdr, rx_body) = rx_mpdu.split_at_mut(24);
        let enc_len_hi = wpi_sms4_encrypt(
            &usk.enc_key,
            &usk.mic_key,
            usk.key_idx,
            &rx_pn_high,
            rx_hdr,
            &rx_plain,
            rx_body,
        )
        .expect("encrypt rx high pn");
        fsm.handle_rx_mpdu(&rx_mpdu[..24 + enc_len_hi], -45, 1_620, &mut sink, |eth| {
            delivered_len = eth.len();
            delivered[..delivered_len].copy_from_slice(eth);
        })
        .expect("wapi rx 128-bit pn");
        assert_eq!(&delivered[14..delivered_len], b"wapi-rx-ok");

        // 8. Post-USK MulticastKeyNotif arrives WPI-SMS4 protected, syncs wapi_msk,
        //    and transmits a WPI-SMS4 protected MulticastKeyResp.
        let kek: [u8; 16] = derived[48..64].try_into().expect("kek");
        let mut mnotif = [0u8; 84];
        mnotif[1] = 1; // msk_id
        mnotif[3..9].copy_from_slice(&bssid);
        mnotif[9..15].copy_from_slice(&sta_mac);
        let key_ann_id = [0x55u8; 16];
        mnotif[15..31].copy_from_slice(&key_ann_id);
        mnotif[31] = 32;
        let mut enc_nmk = [0x77u8; 32];
        esp32_cam_wpa2::wapi::sms4_ofb_crypt(&kek, &key_ann_id, &mut enc_nmk);
        mnotif[32..64].copy_from_slice(&enc_nmk);
        let m_mic = hmac_sha256_vector(mak, &[&mnotif[..64]]);
        mnotif[64..84].copy_from_slice(&m_mic[..20]);
        let mlen = build_wai_packet(WaiSubtype::MulticastKeyNotif, 3, &mnotif, &mut wai_pkt)
            .expect("build mnotif");
        let mut wai_plain = [0u8; 256];
        wai_plain[0..6].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        wai_plain[6..8].copy_from_slice(&WAI_ETHERTYPE);
        wai_plain[8..8 + mlen].copy_from_slice(&wai_pkt[..mlen]);
        let mut rx_pn_m = [0u8; 16];
        rx_pn_m[8] = 2;
        let (rx_hdr_m, rx_body_m) = rx_mpdu.split_at_mut(24);
        let enc_len_m = wpi_sms4_encrypt(
            &usk.enc_key,
            &usk.mic_key,
            usk.key_idx,
            &rx_pn_m,
            rx_hdr_m,
            &wai_plain[..8 + mlen],
            rx_body_m,
        )
        .expect("encrypt wai mnotif");
        let prev_tx = sink.tx_count;
        fsm.handle_rx_mpdu(&rx_mpdu[..24 + enc_len_m], -45, 1_650, &mut sink, |_| {})
            .expect("rx wai mnotif");
        assert!(fsm.wapi_msk.is_some());
        assert_eq!(sink.tx_count, prev_tx + 1);
        assert_ne!(sink.last_mpdu[1] & 0x40, 0);

        // 9. encode_wapi_eth_mpdu_into error zeroizes out_mpdu.
        let mut small_out = [0u8; 44];
        let err =
            StaMacCore::encode_wapi_eth_mpdu_into(&usk, (bssid, 2, 1), 0, &eth_tx, &mut small_out);
        assert!(err.is_err());
        assert!(small_out.iter().all(|&b| b == 0));

        // 10. set_wapi_psk exits Connected, clears ptk/gtk, and resets PN/replay state.
        fsm.ptk = Some(InstalledCipherKey::new(&[0xAA; 16]));
        fsm.set_wapi_psk(psk, bssid);
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert!(fsm.ptk.is_none());
        assert_eq!(fsm.wapi_usk_rx_pn, 0);
        assert_eq!(fsm.wapi_msk_rx_pn, 0);
        assert_eq!(fsm.ptk_tx_pn, 0);
    }

    #[cfg(all(feature = "wapi", feature = "wps-dpp"))]
    #[test]
    fn test_logic_022_wapi_wps_dpp_zeroization_on_reset_and_overwrites() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut fsm = StaMacCore::new(sta_mac);

        // Populate WAPI, WPS, and DPP state.
        fsm.set_wapi_psk(b"secret-wapi-psk", bssid);
        fsm.wapi_usk = Some(WapiKeyPair {
            enc_key: [0x11; 16],
            mic_key: [0x22; 16],
            key_idx: 0,
        });
        fsm.wapi_msk = Some(WapiKeyPair {
            enc_key: [0x33; 16],
            mic_key: [0x44; 16],
            key_idx: 1,
        });
        fsm.start_wps(WpsMode::Pbc, &[0x55; 32]).expect("start wps");
        fsm.wps_credential = Some(WpsCredential {
            ssid: [b'A'; 32],
            ssid_len: 4,
            network_key: [b'B'; 64],
            network_key_len: 8,
            auth_type: 0x0020,
            enc_type: 0x0008,
        });
        fsm.set_dpp_enrollee(DppEnrollee::new(&[0x11; 32], &[0x22; 32]).expect("dpp"));
        fsm.dpp_config = Some(DppConfigObject {
            ssid: [b'C'; 32],
            ssid_len: 5,
            passphrase: [b'D'; 64],
            passphrase_len: 10,
        });

        // 1. Setter overwrites clear previous secrets.
        fsm.set_wapi_psk(b"new-wapi-psk", bssid);
        assert!(fsm.wapi_usk.is_none());
        assert!(fsm.wapi_msk.is_none());
        fsm.start_wps(WpsMode::Pbc, &[0x66; 32])
            .expect("restart wps");
        assert!(fsm.wps_credential.is_none());
        fsm.set_dpp_enrollee(DppEnrollee::new(&[0x33; 32], &[0x44; 32]).expect("dpp2"));
        assert!(fsm.dpp_config.is_none());

        // 2. reset_crypto_and_keys() clears all WAPI, WPS, and DPP state.
        fsm.wapi_usk = Some(WapiKeyPair {
            enc_key: [0x11; 16],
            mic_key: [0x22; 16],
            key_idx: 0,
        });
        fsm.wapi_msk = Some(WapiKeyPair {
            enc_key: [0x33; 16],
            mic_key: [0x44; 16],
            key_idx: 1,
        });
        fsm.wps_credential = Some(WpsCredential {
            ssid: [b'A'; 32],
            ssid_len: 4,
            network_key: [b'B'; 64],
            network_key_len: 8,
            auth_type: 0x0020,
            enc_type: 0x0008,
        });
        fsm.dpp_config = Some(DppConfigObject {
            ssid: [b'C'; 32],
            ssid_len: 5,
            passphrase: [b'D'; 64],
            passphrase_len: 10,
        });
        fsm.reset_crypto_and_keys();
        assert!(fsm.wapi_sm.is_none());
        assert!(fsm.wapi_usk.is_none());
        assert!(fsm.wapi_msk.is_none());
        assert!(fsm.wps_enrollee.is_none());
        assert!(fsm.wps_credential.is_none());
        assert!(fsm.dpp_enrollee.is_none());
        assert!(fsm.dpp_config.is_none());

        // 3. reset_with_mac() clears all WAPI, WPS, and DPP state and resets active_key_mgmt.
        fsm.set_wapi_psk(b"secret-wapi-psk", bssid);
        fsm.start_wps(WpsMode::Pbc, &[0x77; 32]).expect("wps3");
        fsm.set_dpp_enrollee(DppEnrollee::new(&[0x55; 32], &[0x66; 32]).expect("dpp3"));
        fsm.reset_with_mac([0x02, 0x99, 0x88, 0x77, 0x66, 0x55]);
        assert!(fsm.wapi_sm.is_none());
        assert!(fsm.wapi_usk.is_none());
        assert!(fsm.wapi_msk.is_none());
        assert!(fsm.wps_enrollee.is_none());
        assert!(fsm.wps_credential.is_none());
        assert!(fsm.dpp_enrollee.is_none());
        assert!(fsm.dpp_config.is_none());
        assert_eq!(fsm.active_key_mgmt, WPA_KEY_MGMT_PSK);
    }

    #[test]
    fn test_logic_023_mandatory_pmf_akms_and_scan_beacon_rsn_caps_policy() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.config.pmf = PmfConfig::Disabled;
        fsm.config.ssid = [0u8; 32];
        fsm.config.ssid[..7].copy_from_slice(b"PmfTest");
        fsm.config.ssid_len = 7;

        // 1. Mandatory-PMF AKMs must force PmfConfig::Required even when config.pmf == Disabled.
        for akm in [
            WPA_KEY_MGMT_SAE,
            WPA_KEY_MGMT_FT_SAE,
            WPA_KEY_MGMT_OWE,
            WPA_KEY_MGMT_SAE_PK,
        ] {
            assert_eq!(
                fsm.pmf_params_for_akm(akm),
                (WPA_CIPHER_AES_128_CMAC, PmfConfig::Required.rsn_caps()),
                "AKM {akm:#x} must force PmfConfig::Required"
            );
        }
        assert_eq!(
            fsm.pmf_params_for_akm(WPA_KEY_MGMT_IEEE8021X_SUITE_B_192),
            (WPA_CIPHER_AES_GMAC_256, PmfConfig::Required.rsn_caps()),
            "Suite-B-192 must force BIP-GMAC-256 and PmfConfig::Required"
        );
        assert_eq!(fsm.pmf_params_for_akm(WPA_KEY_MGMT_PSK), (0, 0));

        let build_beacon = |akm: u32, ap_caps: u16, mgmt_cipher: u32| -> ([u8; 128], usize) {
            let mut rsn = [0u8; 64];
            let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                akm,
                ap_caps,
                mgmt_cipher,
                &mut rsn,
            )
            .expect("rsn");
            let mut bcn = [0u8; 128];
            bcn[0] = 0x80;
            bcn[4..10].fill(0xFF);
            bcn[10..16].copy_from_slice(&bssid);
            bcn[16..22].copy_from_slice(&bssid);
            bcn[34] = 0x11;
            let mut p = 36;
            bcn[p] = 0;
            bcn[p + 1] = 7;
            bcn[p + 2..p + 9].copy_from_slice(b"PmfTest");
            p += 9;
            bcn[p..p + 3].copy_from_slice(&[3, 1, 6]);
            p += 3;
            bcn[p..p + rsn_len].copy_from_slice(&rsn[..rsn_len]);
            p += rsn_len;
            (bcn, p)
        };

        // 2. Reject illegal MFPR=1 && MFPC=0 (0x0040).
        fsm.candidate_count = 0;
        let (bcn, len) = build_beacon(WPA_KEY_MGMT_PSK, 0x0040, 0);
        fsm.record_scan_beacon(&bcn[..len], -45);
        assert_eq!(fsm.candidate_count, 0);

        // 3. Reject AP MFPR=1 (0x00C0) when STA disables PMF.
        fsm.config.pmf = PmfConfig::Disabled;
        fsm.candidate_count = 0;
        let (bcn, len) = build_beacon(WPA_KEY_MGMT_PSK, 0x00C0, WPA_CIPHER_AES_128_CMAC);
        fsm.record_scan_beacon(&bcn[..len], -45);
        assert_eq!(fsm.candidate_count, 0);

        // 4. Reject AP MFPC=0 (0x0000) when STA requires PMF (via config or mandatory-PMF AKM).
        fsm.config.pmf = PmfConfig::Required;
        fsm.candidate_count = 0;
        let (bcn, len) = build_beacon(WPA_KEY_MGMT_PSK, 0x0000, 0);
        fsm.record_scan_beacon(&bcn[..len], -45);
        assert_eq!(fsm.candidate_count, 0);

        fsm.config.pmf = PmfConfig::Disabled;
        fsm.candidate_count = 0;
        let (bcn, len) = build_beacon(WPA_KEY_MGMT_FT_SAE, 0x0000, 0);
        fsm.record_scan_beacon(&bcn[..len], -45);
        assert_eq!(fsm.candidate_count, 0);

        fsm.candidate_count = 0;
        let (bcn, len) = build_beacon(WPA_KEY_MGMT_IEEE8021X_SUITE_B_192, 0x0000, 0);
        fsm.record_scan_beacon(&bcn[..len], -45);
        assert_eq!(fsm.candidate_count, 0);

        // 5. Accept valid AP MFPC=1, MFPR=1 when STA requires PMF.
        fsm.candidate_count = 0;
        let (bcn, len) = build_beacon(WPA_KEY_MGMT_FT_SAE, 0x00C0, WPA_CIPHER_AES_128_CMAC);
        fsm.record_scan_beacon(&bcn[..len], -45);
        assert_eq!(fsm.candidate_count, 1);
    }

    #[test]
    fn test_logic_024_pmk_cleared_and_zeroized_on_disconnect_cred_change_and_reset() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        let cfg = StaConnectConfig::from_slices(b"NetA", b"passphrase1", None, -128).expect("cfg");
        fsm.apply_connect_config(cfg.clone()).expect("apply cfg");

        let pmk = [0x3Cu8; 32];

        // 1. disconnect() clears active WPA PMK.
        fsm.force_open_connected_for_test(ap1);
        fsm.wpa.set_pmk(&pmk);
        assert_eq!(fsm.wpa.pmk(), Some(&pmk));
        fsm.disconnect(3, 1_000, &mut sink).expect("disconnect");
        assert!(fsm.wpa.pmk().is_none());

        // 2. apply_connect_config() preserves PMK if credentials are unchanged,
        //    and clears it when credentials change.
        fsm.wpa.set_pmk(&pmk);
        fsm.apply_connect_config(cfg).expect("same cfg");
        assert_eq!(fsm.wpa.pmk(), Some(&pmk));
        let new_cfg =
            StaConnectConfig::from_slices(b"NetA", b"passphrase2", None, -128).expect("new cfg");
        fsm.apply_connect_config(new_cfg).expect("apply new cfg");
        assert!(fsm.wpa.pmk().is_none());

        // 3. reset_crypto_and_keys() clears active WPA PMK.
        fsm.wpa.set_pmk(&pmk);
        fsm.reset_crypto_and_keys();
        assert!(fsm.wpa.pmk().is_none());

        // 4. reset_with_mac() clears active WPA PMK.
        fsm.wpa.set_pmk(&pmk);
        fsm.reset_with_mac([0x02, 0x66, 0x55, 0x44, 0x33, 0x22]);
        assert!(fsm.wpa.pmk().is_none());
    }

    #[test]
    fn test_logic_025_suite_b_192_gcmp256_and_bip_gmac256_install_and_data_roundtrip() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();
        fsm.active_key_mgmt = WPA_KEY_MGMT_IEEE8021X_SUITE_B_192;
        let mut cand = EMPTY_CANDIDATE;
        cand.bssid = bssid;
        cand.channel = 6;
        cand.rssi = -45;
        cand.proto = WPA_PROTO_RSN;
        cand.group_cipher = WPA_CIPHER_GCMP_256;
        fsm.selected_candidate = Some(cand);

        let mut install = esp32_cam_wpa2::handshake::PendingKeyInstall::empty();
        install.install_ptk = true;
        install.ptk_alg = WIFI_WPA_ALG_GCMP_256;
        install.ptk_key_len = 32;
        install.ptk_key = [0x5Au8; 32];
        install.gtk_alg = WIFI_WPA_ALG_GCMP_256;
        install.gtk_len = 32;
        install.gtk_idx = 1;
        install.gtk = [0x6Bu8; 32];
        install.has_igtk = true;
        install.igtk_idx = 4;
        install.igtk_len = 32;
        install.igtk = [0x7Cu8; 32];
        install.igtk_pn = [1, 0, 0, 0, 0, 0];
        install.notify_auth_done = true;

        fsm.handle_tx_done_action(TxDoneAction::InstallAndComplete(install), 100, &mut sink)
            .expect("Suite-B-192 GCMP-256 + BIP-GMAC-256 install");
        assert_eq!(fsm.state, StaState::Connected);
        assert_eq!(fsm.data_tx_crypto(), TxCrypto::SoftwareBypass);
        assert_eq!(fsm.ptk_gcmp256, Some([0x5Au8; 32]));
        assert_eq!(fsm.gtk_gcmp256[1], Some([0x6Bu8; 32]));
        let igtk = fsm.igtk.as_ref().expect("BIP-GMAC-256 IGTK installed");
        assert_eq!(igtk.cipher(), BipCipher::Gmac256);
        assert_eq!(igtk.key_len(), 32);
        assert!(igtk.matches_key(4, &[0x7Cu8; 32]));

        // Verify on_rx_mpdu decrypts FromDS=1 GCMP-256 frame into caller's eth_out buffer.
        let mut ap_hdr = [0u8; 24];
        ap_hdr[0] = 0x08;
        ap_hdr[1] = 0x42; // FromDS=1, Protected=1
        ap_hdr[4..10].copy_from_slice(&sta_mac);
        ap_hdr[10..16].copy_from_slice(&bssid);
        ap_hdr[16..22].copy_from_slice(&bssid);
        let mut ap_plain = [0u8; 26];
        ap_plain[..6].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        ap_plain[6..8].copy_from_slice(&[0x08, 0x00]);
        ap_plain[8..26].copy_from_slice(&[0xCDu8; 18]);
        let mut rx_mpdu = [0u8; 128];
        let rx_len = gcmp_encrypt_mpdu(&[0x5Au8; 32], 0, 1, &ap_hdr, &ap_plain, &mut rx_mpdu)
            .expect("encrypt AP->STA GCMP-256");
        let mut eth_out = [0u8; 128];
        let mut eth_len = 0usize;
        fsm.handle_rx_mpdu(&rx_mpdu[..rx_len], -45, 150, &mut sink, |eth| {
            eth_len = eth.len();
            eth_out[..eth_len].copy_from_slice(eth);
        })
        .expect("handle_rx_mpdu GCMP-256");
        assert_eq!(eth_len, 32);
        assert_eq!(&eth_out[0..6], &sta_mac);
        assert_eq!(&eth_out[6..12], &bssid);
        assert_eq!(&eth_out[12..14], &[0x08, 0x00]);
        assert_eq!(&eth_out[14..32], &[0xCDu8; 18]);

        let mut eth_frame = [0u8; 32];
        eth_frame[0..6].copy_from_slice(&bssid);
        eth_frame[6..12].copy_from_slice(&sta_mac);
        eth_frame[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_frame[14..32].copy_from_slice(&[0xABu8; 18]);

        fsm.transmit_eth(&eth_frame, 200, &mut sink)
            .expect("transmit GCMP-256 data frame");
        assert_eq!(sink.sent_frames, 1);

        let mut enc_buf = [0u8; 1600];
        let enc_len = StaMacCore::encode_gcmp256_eth_mpdu_into(
            &[0x5Au8; 32],
            &sta_mac,
            (bssid, 1, 10),
            0,
            &eth_frame,
            &mut enc_buf,
        )
        .expect("encode GCMP-256");
        let mut dec_plain = [0u8; 1600];
        let (dec_len, pn, _kid) =
            gcmp_decrypt_mpdu(&[0x5Au8; 32], &enc_buf[..enc_len], &mut dec_plain)
                .expect("GCMP-256 decrypt");
        assert_eq!(pn, 1);
        assert_eq!(&dec_plain[..6], &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(&dec_plain[6..8], &[0x08, 0x00]);
        assert_eq!(&dec_plain[8..dec_len], &[0xABu8; 18]);

        fsm.disconnect(3, 300, &mut sink).expect("disconnect");
        assert!(fsm.ptk_gcmp256.is_none());
        assert!(fsm.gtk_gcmp256.iter().all(|s| s.is_none()));
    }

    #[test]
    #[cfg(not(miri))]
    fn test_logic_065_sae_pk_rejected_and_h2e_exact_commit_status() {
        // 1. WPA_KEY_MGMT_SAE_PK is consistently rejected by allows_rsn.
        assert!(!StaAuthThreshold::Wpa3Sae.allows_rsn(WPA_KEY_MGMT_SAE_PK, WPA_CIPHER_CCMP));
        assert!(!StaAuthThreshold::Wpa2Wpa3.allows_rsn(WPA_KEY_MGMT_SAE_PK, WPA_CIPHER_CCMP));
        assert!(!StaAuthThreshold::Open.allows_rsn(WPA_KEY_MGMT_SAE_PK, WPA_CIPHER_CCMP));

        // 2. Per-candidate has_h2e and exact SAE Commit status matching (126 for H2E, 0 for H&P).
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid_h2e = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let bssid_hp = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();

        let mut cfg = StaConnectConfig::from_slices(b"SaeNet", b"correcthorse", None, -90)
            .expect("valid config");
        cfg.auth_threshold = StaAuthThreshold::Wpa3Sae;
        fsm.apply_connect_config(cfg).expect("apply config");

        let mut rsn = [0u8; 64];
        let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_SAE,
            PmfConfig::Required.rsn_caps(),
            WPA_CIPHER_AES_128_CMAC,
            &mut rsn,
        )
        .expect("rsn");
        let mut ap_ie = [0u8; 128];
        ap_ie[..rsn_len].copy_from_slice(&rsn[..rsn_len]);

        // H2E candidate must reject peer SAE Commit with status 0 (H&P).
        let cand_h2e = ScanCandidate {
            bssid: bssid_h2e,
            channel: 6,
            rssi: -45,
            privacy: true,
            has_ccmp: true,
            has_psk: false,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie,
            ap_ie_len: rsn_len,
            score: 500,
            has_h2e: true,
            ..EMPTY_CANDIDATE
        };
        fsm.insert_scan_candidate(cand_h2e);
        fsm.finish_scan_sweep(100, &mut sink)
            .expect("start H2E SAE");
        assert_eq!(fsm.state(), StaState::SaeCommitWait);

        let mut commit_frame = [0u8; 256];
        let dummy_commit = SaeCommit {
            scalar: [0x11; 32],
            element_x: [0x22; 32],
            element_y: [0x33; 32],
        };
        let bad_hp_len = build_sae_commit_frame(
            &mut commit_frame,
            sta_mac,
            bssid_h2e,
            bssid_h2e,
            1,
            0,
            None,
            &dummy_commit,
        )
        .expect("build H&P commit");
        fsm.handle_rx_mpdu(&commit_frame[..bad_hp_len], -45, 110, &mut sink, |_| {})
            .expect("handle mismatched status 0");
        assert_eq!(
            fsm.state(),
            StaState::Disconnected,
            "H2E candidate must reject SAE Commit status 0"
        );

        // H&P candidate must reject peer SAE Commit with status 126 (H2E).
        let cand_hp = ScanCandidate {
            bssid: bssid_hp,
            channel: 6,
            rssi: -45,
            privacy: true,
            has_ccmp: true,
            has_psk: false,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie,
            ap_ie_len: rsn_len,
            score: 500,
            has_h2e: false,
            ..EMPTY_CANDIDATE
        };
        fsm.candidate_count = 0;
        fsm.insert_scan_candidate(cand_hp);
        fsm.finish_scan_sweep(200, &mut sink)
            .expect("start H&P SAE");
        assert_eq!(fsm.state(), StaState::SaeCommitWait);

        let bad_h2e_len = build_sae_commit_frame(
            &mut commit_frame,
            sta_mac,
            bssid_hp,
            bssid_hp,
            2,
            126,
            None,
            &dummy_commit,
        )
        .expect("build H2E commit");
        fsm.handle_rx_mpdu(&commit_frame[..bad_h2e_len], -45, 210, &mut sink, |_| {})
            .expect("handle mismatched status 126");
        assert_eq!(
            fsm.state(),
            StaState::Disconnected,
            "H&P candidate must reject SAE Commit status 126"
        );
    }

    #[cfg(feature = "enterprise-eap")]
    #[test]
    fn test_logic_065_non_enterprise_config_clears_eap_client() {
        let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let eap_cfg = EapClientConfig::default();
        fsm.set_eap_config(&eap_cfg);
        assert!(fsm.eap_client.is_some());

        let psk_cfg =
            StaConnectConfig::from_slices(b"HomeNet", b"passphrase123", None, -90).expect("cfg");
        assert_eq!(psk_cfg.auth_threshold, StaAuthThreshold::Wpa2Psk);
        fsm.apply_connect_config(psk_cfg).expect("apply psk cfg");
        assert!(
            fsm.eap_client.is_none(),
            "switching to non-Enterprise config must clear stale eap_client"
        );
    }

    #[cfg(feature = "wps-dpp")]
    #[test]
    fn test_logic_065_wps_connect_config_explicit_threshold_mapping() {
        let mut fsm = StaMacCore::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);

        // 1. WPA2PSK + AES -> Wpa2Psk.
        fsm.wps_credential = Some(WpsCredential {
            ssid: [b'A'; 32],
            ssid_len: 4,
            network_key: [b'B'; 64],
            network_key_len: 8,
            auth_type: 0x0020,
            enc_type: 0x0008,
        });
        let cfg = fsm.wps_connect_config().expect("wpa2psk config");
        assert_eq!(cfg.auth_threshold, StaAuthThreshold::Wpa2Psk);

        // 2. WPA2PSK + AES with empty key must be rejected instead of defaulting to Open.
        fsm.wps_credential = Some(WpsCredential {
            ssid: [b'A'; 32],
            ssid_len: 4,
            network_key: [0u8; 64],
            network_key_len: 0,
            auth_type: 0x0020,
            enc_type: 0x0008,
        });
        assert!(fsm.wps_connect_config().is_none());

        // 3. Explicit Open (0x0001 / 0x0001) -> Open.
        fsm.wps_credential = Some(WpsCredential {
            ssid: [b'O'; 32],
            ssid_len: 4,
            network_key: [0u8; 64],
            network_key_len: 0,
            auth_type: 0x0001,
            enc_type: 0x0001,
        });
        let open_cfg = fsm.wps_connect_config().expect("open config");
        assert_eq!(open_cfg.auth_threshold, StaAuthThreshold::Open);

        // 4. Unknown/unsupported auth_type/enc_type must return None.
        fsm.wps_credential = Some(WpsCredential {
            ssid: [b'X'; 32],
            ssid_len: 4,
            network_key: [0u8; 64],
            network_key_len: 0,
            auth_type: 0xFFFF,
            enc_type: 0x0001,
        });
        assert!(fsm.wps_connect_config().is_none());
    }

    #[test]
    #[cfg(not(miri))]
    fn test_logic_066_owe_connect_res_error_records_bssid_failure_and_disconnects() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x66];
        let mut fsm = StaMacCore::new(sta_mac);
        let cfg = StaConnectConfig::from_slices(b"OweNet", b"", None, -90).expect("cfg");
        fsm.apply_connect_config(cfg).expect("apply cfg");
        fsm.state = StaState::Scanning;

        let mut rsn = [0u8; 64];
        let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_OWE,
            PmfConfig::Required.rsn_caps(),
            WPA_CIPHER_AES_128_CMAC,
            &mut rsn,
        )
        .expect("rsn");
        let mut bcn = [0u8; 128];
        bcn[0] = 0x80;
        bcn[4..10].fill(0xFF);
        bcn[10..16].copy_from_slice(&bssid);
        bcn[16..22].copy_from_slice(&bssid);
        bcn[34] = 0x11;
        let mut p = 36;
        bcn[p] = 0;
        bcn[p + 1] = 6;
        bcn[p + 2..p + 8].copy_from_slice(b"OweNet");
        p += 8;
        bcn[p..p + 3].copy_from_slice(&[3, 1, 6]);
        p += 3;
        bcn[p..p + rsn_len].copy_from_slice(&rsn[..rsn_len]);
        p += rsn_len;

        fsm.record_scan_beacon(&bcn[..p], -45);
        assert_eq!(fsm.candidate_count, 1);
        // Force `start_connect_with_pmk` to return Err while keeping RSN IE parseable as OWE.
        fsm.candidates[0].proto = 0;

        let mut sink = MockSink::new();
        let err = fsm
            .finish_scan_sweep(1_000, &mut sink)
            .expect_err("OWE setup must fail with invalid proto");
        assert!(matches!(err, StaError::Handshake(_)));
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert_eq!(fsm.failed_bssid_len, 1);
        assert_eq!(fsm.failed_bssids[0], bssid);
    }

    #[test]
    fn test_logic_068_btm_ft_roam_channel_bounds_and_rollback() {
        use esp32_cam_wpa2::ft::derive_pmk_r0;

        struct BtmFtSink {
            channels: [u8; 4],
            channel_count: usize,
            fail_send_after: Option<usize>,
            send_count: usize,
        }
        impl BtmFtSink {
            fn new(fail_send_after: Option<usize>) -> Self {
                Self {
                    channels: [0u8; 4],
                    channel_count: 0,
                    fail_send_after,
                    send_count: 0,
                }
            }
            fn recorded_channels(&self) -> &[u8] {
                &self.channels[..self.channel_count]
            }
        }
        impl StaTxSink for BtmFtSink {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _is_mgmt: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let idx = self.send_count;
                self.send_count += 1;
                if self.fail_send_after == Some(idx) {
                    return Err(StaError::BufferTooSmall);
                }
                Ok(())
            }
            fn on_channel_switch(&mut self, channel: u8) -> Result<(), StaError> {
                if self.channel_count < self.channels.len() {
                    self.channels[self.channel_count] = channel;
                    self.channel_count += 1;
                }
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1357_2468)
            }
        }

        fn build_btm_action_frame(
            sta_mac: [u8; 6],
            bssid: [u8; 6],
            target_bssid: [u8; 6],
            channel: u8,
            dialog_token: u8,
            out: &mut [u8],
        ) -> usize {
            let mut body = [0u8; 22];
            body[0] = 10; // WNM
            body[1] = 7; // BTM Request
            body[2] = dialog_token;
            body[3] = 0x01; // Preferred Candidate List Included
            body[4] = 0;
            body[5] = 0;
            body[6] = 10;
            // Neighbor Report IE (id=52, len=13)
            body[7] = 52;
            body[8] = 13;
            body[9..15].copy_from_slice(&target_bssid);
            // BSSID info (4 bytes) = 0, operating class = 81, channel, phy_type = 7
            body[19] = 81;
            body[20] = channel;
            body[21] = 7;
            let len = 24 + body.len();
            out[..24].fill(0);
            out[0] = 0xD0; // Action frame
            out[4..10].copy_from_slice(&sta_mac);
            out[10..16].copy_from_slice(&bssid);
            out[16..22].copy_from_slice(&bssid);
            out[24..len].copy_from_slice(&body);
            len
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let target_bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mdid = [0x12, 0x34];
        let r0kh_id = b"R0KH-BTM";
        let pmk = [0x77u8; 32];
        let (r0, r0_name) = derive_pmk_r0(&pmk, b"FtBtm", mdid, r0kh_id, sta_mac).expect("r0");

        let setup_ft_sta = || {
            let mut fsm = StaMacCore::new(sta_mac);
            fsm.state = StaState::Connected;
            fsm.country = CountryCode::Us; // max_channel() == 13
            fsm.current_channel = 6;
            fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
            fsm.selected_candidate = Some(ScanCandidate {
                bssid,
                channel: 6,
                rssi: -45,
                proto: WPA_PROTO_RSN,
                group_cipher: WPA_CIPHER_CCMP,
                ht_capable: true,
                ht_mcs_mask: 0xFF,
                ht_sgi_20: true,
                mdid: Some((mdid, 0x01)),
                ..EMPTY_CANDIDATE
            });
            fsm.ft_mdid = Some((mdid, 0x01));
            fsm.ft_ctx.has_r0 = true;
            fsm.ft_ctx.pmk_r0 = r0;
            fsm.ft_ctx.pmk_r0_name = r0_name;
            fsm.ft_ctx.r0kh_id[..r0kh_id.len()].copy_from_slice(r0kh_id);
            fsm.ft_ctx.r0kh_id_len = r0kh_id.len();
            fsm
        };

        let mut frame = [0u8; 64];

        // 1. Channel 0 (< 1) must not switch channel or enter FtAuthWait.
        let mut fsm = setup_ft_sta();
        let mut sink = BtmFtSink::new(None);
        let len = build_btm_action_frame(sta_mac, bssid, target_bssid, 0, 1, &mut frame);
        fsm.handle_rx_mpdu(&frame[..len], -45, 1_000, &mut sink, |_| {})
            .expect("channel 0 btm");
        assert!(sink.recorded_channels().is_empty());
        assert_eq!(fsm.state(), StaState::Connected);
        assert!(fsm.ft_target_bssid.is_none());

        // 2. Channel 14 (> US max_channel 13) must not switch channel or enter FtAuthWait.
        let mut fsm = setup_ft_sta();
        let mut sink = BtmFtSink::new(None);
        let len = build_btm_action_frame(sta_mac, bssid, target_bssid, 14, 2, &mut frame);
        fsm.handle_rx_mpdu(&frame[..len], -45, 1_100, &mut sink, |_| {})
            .expect("channel 14 btm");
        assert!(sink.recorded_channels().is_empty());
        assert_eq!(fsm.state(), StaState::Connected);
        assert!(fsm.ft_target_bssid.is_none());

        // 3. Valid channel (11) with send_mpdu failure on FT Auth Req must restore channel 6.
        let mut fsm = setup_ft_sta();
        // send_count 0 = best-effort BTM Response TX; send_count 1 = FT Auth Req TX.
        let mut sink = BtmFtSink::new(Some(1));
        let len = build_btm_action_frame(sta_mac, bssid, target_bssid, 11, 3, &mut frame);
        let err = fsm
            .handle_rx_mpdu(&frame[..len], -45, 1_200, &mut sink, |_| {})
            .expect_err("ft auth tx failure must propagate");
        assert!(matches!(err, StaError::BufferTooSmall));
        assert_eq!(sink.recorded_channels(), &[11, 6]);
        assert_eq!(fsm.state(), StaState::Connected);
        assert_eq!(fsm.current_channel, 6);
        assert!(fsm.ft_target_bssid.is_none());

        // 4. Valid channel (11) with send_mpdu success switches channel and enters FtAuthWait.
        let mut fsm = setup_ft_sta();
        let mut sink = BtmFtSink::new(None);
        let len = build_btm_action_frame(sta_mac, bssid, target_bssid, 11, 4, &mut frame);
        fsm.handle_rx_mpdu(&frame[..len], -45, 1_300, &mut sink, |_| {})
            .expect("valid btm ft roam");
        assert_eq!(sink.recorded_channels(), &[11]);
        assert_eq!(fsm.state(), StaState::FtAuthWait);
        assert_eq!(fsm.ft_target_bssid, Some(target_bssid));
        assert_eq!(fsm.ft_target_channel, 11);
    }

    #[test]
    fn hw_ccmp_key_install_failure_disconnects_and_rolls_back_key_state() {
        struct FailingKeyInstallSink {
            fail_slot: u8,
            clear_calls: usize,
            disable_rx_ba_calls: usize,
        }

        impl StaTxSink for FailingKeyInstallSink {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
            fn on_install_ccmp_key(
                &mut self,
                slot: u8,
                _key_idx: u8,
                _bssid: [u8; 6],
                _key: &[u8; 16],
            ) -> Result<(), StaError> {
                if slot == self.fail_slot {
                    Err(StaError::BufferTooSmall)
                } else {
                    Ok(())
                }
            }
            fn on_clear_crypto_keys(&mut self) -> Result<(), StaError> {
                self.clear_calls += 1;
                Ok(())
            }
            fn on_disable_rx_ba(&mut self, _tid: u8) -> Result<(), StaError> {
                self.disable_rx_ba_calls += 1;
                Ok(())
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];

        let mut install = PendingKeyInstall::empty();
        install.install_ptk = true;
        install.ptk_alg = WIFI_WPA_ALG_CCMP;
        install.ptk_key[..16].copy_from_slice(&[0xAAu8; 16]);
        install.ptk_key_len = 16;
        install.gtk[..16].copy_from_slice(&[0xBBu8; 16]);
        install.gtk_len = 16;
        install.gtk_alg = WIFI_WPA_ALG_CCMP;
        install.gtk_idx = 3;
        install.gtk_rsc = [0x05, 0x00, 0x00, 0x00, 0x00, 0x00];
        install.notify_auth_done = true;

        // 1. Failure during PTK hardware installation: no partial PTK/PN/BA state committed, disconnected.
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.state = StaState::FourWayWait;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            score: 100,
            ..EMPTY_CANDIDATE
        });
        fsm.ptk_tx_pn = 7;
        let mut sink = FailingKeyInstallSink {
            fail_slot: STA_PTK_KEY_SLOT,
            clear_calls: 0,
            disable_rx_ba_calls: 0,
        };
        let err = fsm
            .handle_tx_done_action(
                TxDoneAction::InstallAndComplete(install.clone()),
                5_000,
                &mut sink,
            )
            .expect_err("PTK hardware key install failure must propagate");
        assert!(matches!(err, StaError::BufferTooSmall));
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert!(fsm.ptk.is_none());
        assert!(fsm.gtk[3].is_none());
        assert!(fsm.active_gtk_id.is_none());
        assert!(fsm.selected_candidate.is_none());
        assert_eq!(fsm.ptk_tx_pn, 0);
        assert_eq!(sink.disable_rx_ba_calls, 0);
        assert_eq!(sink.clear_calls, 1);

        // 2. Failure during GTK hardware installation (slot 0 for gtk_idx 3): disconnects and clears PTK + GTK.
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.state = StaState::FourWayWait;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            score: 100,
            ..EMPTY_CANDIDATE
        });
        let mut sink = FailingKeyInstallSink {
            fail_slot: 0,
            clear_calls: 0,
            disable_rx_ba_calls: 0,
        };
        let err = fsm
            .handle_tx_done_action(TxDoneAction::InstallAndComplete(install), 6_000, &mut sink)
            .expect_err("GTK hardware key install failure must propagate");
        assert!(matches!(err, StaError::BufferTooSmall));
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert!(fsm.ptk.is_none());
        assert!(fsm.gtk[3].is_none());
        assert!(fsm.active_gtk_id.is_none());
        assert!(fsm.selected_candidate.is_none());
        assert_eq!(fsm.gtk_rx_pn[3], 0);
        assert_eq!(sink.clear_calls, 1);
    }

    #[test]
    fn test_handle_tx_done_action_skips_hw_reinstall_on_duplicate_and_resets_mgmt_rx_pn() {
        struct CountingKeyInstallSink {
            install_calls: usize,
        }
        impl StaTxSink for CountingKeyInstallSink {
            fn send_mpdu(
                &mut self,
                _frame: &[u8],
                _rate_code: WifiPhyRate,
                _is_eapol: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1234_5678)
            }
            fn on_install_ccmp_key(
                &mut self,
                _slot: u8,
                _key_idx: u8,
                _bssid: [u8; 6],
                _key: &[u8; 16],
            ) -> Result<(), StaError> {
                self.install_calls += 1;
                Ok(())
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0x66, 0x77, 0x88, 0x99, 0xAA];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.state = StaState::FourWayWait;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            score: 100,
            ..EMPTY_CANDIDATE
        });

        let mut install = PendingKeyInstall::empty();
        install.install_ptk = true;
        install.ptk_alg = WIFI_WPA_ALG_CCMP;
        install.ptk_key[..16].copy_from_slice(&[0xAAu8; 16]);
        install.ptk_key_len = 16;
        install.gtk[..16].copy_from_slice(&[0xBBu8; 16]);
        install.gtk_len = 16;
        install.gtk_alg = WIFI_WPA_ALG_CCMP;
        install.gtk_idx = 1;
        install.gtk_rsc = [0x09, 0x00, 0x00, 0x00, 0x00, 0x00];
        install.notify_auth_done = true;

        let mut sink = CountingKeyInstallSink { install_calls: 0 };
        fsm.mgmt_rx_pn = 42;
        fsm.handle_tx_done_action(
            TxDoneAction::InstallAndComplete(install.clone()),
            1_000,
            &mut sink,
        )
        .expect("initial key install succeeds");
        assert_eq!(sink.install_calls, 2);
        assert_eq!(fsm.mgmt_rx_pn, 0);

        // Duplicate PTK + GTK (KRACK) must skip hardware key reinstall and preserve mgmt_rx_pn.
        fsm.mgmt_rx_pn = 99;
        fsm.handle_tx_done_action(
            TxDoneAction::InstallAndComplete(install.clone()),
            2_000,
            &mut sink,
        )
        .expect("duplicate key install succeeds without hw reinstall");
        assert_eq!(sink.install_calls, 2);
        assert_eq!(fsm.mgmt_rx_pn, 99);

        // New PTK rekey installs new hardware key and resets mgmt_rx_pn to 0.
        install.ptk_key[..16].copy_from_slice(&[0xCCu8; 16]);
        fsm.handle_tx_done_action(TxDoneAction::InstallAndComplete(install), 3_000, &mut sink)
            .expect("new PTK install succeeds");
        assert_eq!(sink.install_calls, 3);
        assert_eq!(fsm.mgmt_rx_pn, 0);
    }

    #[test]
    #[cfg(not(miri))]
    fn test_logic_139_auth_wait_and_sae_commit_wait_tx_failure_disconnects() {
        struct TxFailSink {
            fail_send_after: Option<usize>,
            send_count: usize,
        }
        impl TxFailSink {
            fn new(fail_send_after: Option<usize>) -> Self {
                Self {
                    fail_send_after,
                    send_count: 0,
                }
            }
        }
        impl StaTxSink for TxFailSink {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _is_mgmt: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                let idx = self.send_count;
                self.send_count += 1;
                if self.fail_send_after == Some(idx) {
                    return Err(StaError::BufferTooSmall);
                }
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x2468_1357)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

        // 1. AuthWait: send_mpdu failure during AssocReq TX must disconnect and return primary error.
        let mut fsm = StaMacCore::new(sta_mac);
        let cfg =
            StaConnectConfig::from_slices(b"TestNet", b"testpassword", None, -90).expect("cfg");
        let mut sink = TxFailSink::new(None);
        fsm.start_connect(cfg, 100, &mut sink)
            .expect("start_connect");
        let mut ap_ie = [0u8; 128];
        let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut ap_ie,
        )
        .expect("gen rsn");
        let cand_psk = ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            privacy: true,
            has_ccmp: true,
            has_psk: true,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie,
            ap_ie_len: rsn_len,
            score: 500,
            ..EMPTY_CANDIDATE
        };
        fsm.insert_scan_candidate(cand_psk);
        fsm.finish_scan_sweep(100, &mut sink)
            .expect("start AuthWait");
        assert_eq!(fsm.state(), StaState::AuthWait);

        sink.fail_send_after = Some(sink.send_count);
        let mut auth_resp = [0u8; 64];
        let auth_len =
            crate::frames_80211::build_open_auth_resp(&sta_mac, &bssid, 2, 0, 1, &mut auth_resp)
                .expect("build open auth resp");
        let err = fsm
            .handle_rx_mpdu(&auth_resp[..auth_len], -45, 110, &mut sink, |_| {})
            .expect_err("AuthWait TX failure must return primary error");
        assert_eq!(err, StaError::BufferTooSmall);
        assert_eq!(fsm.state(), StaState::Disconnected);

        // 2. SaeCommitWait (anti-clogging token retry): send_mpdu failure must disconnect.
        let mut fsm = StaMacCore::new(sta_mac);
        let cfg =
            StaConnectConfig::from_slices(b"SaeNet", b"sae-password-123", None, -90).expect("cfg");
        let mut sink = TxFailSink::new(None);
        fsm.start_connect(cfg, 200, &mut sink)
            .expect("start_connect");
        let rsn_sae_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_SAE,
            0,
            0,
            &mut ap_ie,
        )
        .expect("gen sae rsn");
        let cand_sae = ScanCandidate {
            bssid,
            channel: 6,
            rssi: -45,
            privacy: true,
            has_ccmp: true,
            has_psk: false,
            group_cipher: WPA_CIPHER_CCMP,
            proto: WPA_PROTO_RSN,
            ap_ie,
            ap_ie_len: rsn_sae_len,
            score: 500,
            has_h2e: false,
            ..EMPTY_CANDIDATE
        };
        fsm.insert_scan_candidate(cand_sae);
        fsm.finish_scan_sweep(200, &mut sink)
            .expect("start SaeCommitWait");
        assert_eq!(fsm.state(), StaState::SaeCommitWait);

        sink.fail_send_after = Some(sink.send_count);
        let mut token_frame = [0u8; 128];
        let mut pos = 0usize;
        // 802.11 Auth header: FC=0x00B0, dur=0, addr1=sta_mac, addr2=bssid, addr3=bssid, seq=0x0010
        token_frame[0..2].copy_from_slice(&0x00B0u16.to_le_bytes());
        pos += 4;
        token_frame[pos..pos + 6].copy_from_slice(&sta_mac);
        pos += 6;
        token_frame[pos..pos + 6].copy_from_slice(&bssid);
        pos += 6;
        token_frame[pos..pos + 6].copy_from_slice(&bssid);
        pos += 6;
        token_frame[pos..pos + 2].copy_from_slice(&0x0010u16.to_le_bytes());
        pos += 2;
        // Auth body: alg=3 (SAE), seq=1, status=76 (anti-clogging token required), group=19, token=[0xAA; 4]
        token_frame[pos..pos + 2].copy_from_slice(&3u16.to_le_bytes());
        pos += 2;
        token_frame[pos..pos + 2].copy_from_slice(&1u16.to_le_bytes());
        pos += 2;
        token_frame[pos..pos + 2]
            .copy_from_slice(&SAE_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED.to_le_bytes());
        pos += 2;
        token_frame[pos..pos + 2].copy_from_slice(&SAE_GROUP_P256.to_le_bytes());
        pos += 2;
        token_frame[pos..pos + 4].copy_from_slice(&[0xAA; 4]);
        pos += 4;
        let err = fsm
            .handle_rx_mpdu(&token_frame[..pos], -45, 210, &mut sink, |_| {})
            .expect_err("SaeCommitWait anti-clogging TX failure must return primary error");
        assert_eq!(err, StaError::BufferTooSmall);
        assert_eq!(fsm.state(), StaState::Disconnected);

        // 3. SaeCommitWait (SAE confirm TX): send_mpdu failure must disconnect.
        let mut fsm = StaMacCore::new(sta_mac);
        let cfg =
            StaConnectConfig::from_slices(b"SaeNet", b"sae-password-123", None, -90).expect("cfg");
        let mut sink = TxFailSink::new(None);
        fsm.start_connect(cfg, 300, &mut sink)
            .expect("start_connect");
        fsm.insert_scan_candidate(cand_sae);
        fsm.finish_scan_sweep(300, &mut sink)
            .expect("start SaeCommitWait");
        assert_eq!(fsm.state(), StaState::SaeCommitWait);

        sink.fail_send_after = Some(sink.send_count);
        let peer_pwe = derive_pwe_hp(&bssid, &sta_mac, b"sae-password-123").expect("peer pwe");
        let mut peer_sae = SaeState::new(peer_pwe);
        let peer_commit = peer_sae
            .build_commit(&[0x55; 32], &[0x66; 32])
            .expect("peer commit");
        let mut commit_frame = [0u8; 256];
        let commit_len = build_sae_commit_frame(
            &mut commit_frame,
            sta_mac,
            bssid,
            bssid,
            1,
            0,
            None,
            &peer_commit,
        )
        .expect("build peer commit");
        let err = fsm
            .handle_rx_mpdu(&commit_frame[..commit_len], -45, 310, &mut sink, |_| {})
            .expect_err("SaeCommitWait confirm TX failure must return primary error");
        assert_eq!(err, StaError::BufferTooSmall);
        assert_eq!(fsm.state(), StaState::Disconnected);
    }

    #[test]
    fn test_logic_140_ft_reassoc_wait_sink_errors_disconnect() {
        use crate::roam_11kvr::{build_ftie_with_mic, build_mdie, compute_ftie_mic, FtieMicInputs};
        use esp32_cam_wpa2::ft::{derive_pmk_r0, derive_pmk_r1, derive_ptk_ft};

        struct FtSinkErrorMock {
            fail_channel_switch: bool,
            fail_associated_bssid: bool,
        }

        impl StaTxSink for FtSinkErrorMock {
            fn send_mpdu(
                &mut self,
                _mpdu: &[u8],
                _rate: WifiPhyRate,
                _is_mgmt: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                Ok(())
            }
            fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
                if self.fail_channel_switch {
                    Err(StaError::BufferTooSmall)
                } else {
                    Ok(())
                }
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                if self.fail_associated_bssid {
                    Err(StaError::BufferTooSmall)
                } else {
                    Ok(())
                }
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x1357_2468)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap1 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let ap2 = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let mdid = [0xAA, 0xBB];
        let r0kh_id = b"r0kh";
        let pmk = [0x33u8; 32];
        let (r0, r0_name) = derive_pmk_r0(&pmk, b"FtRoam", mdid, r0kh_id, sta_mac).expect("r0");
        let (r1, _) = derive_pmk_r1(&r0, &r0_name, ap2, sta_mac).expect("r1");
        let snonce = [0x21u8; 32];
        let anonce = [0x43u8; 32];
        let ptk_ft = derive_ptk_ft(&r1, &snonce, &anonce, ap2, sta_mac).expect("ptk_ft");

        let mut rsn_ie = [0u8; 32];
        let rsn_len = esp32_cam_wpa2::ie::gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_FT_PSK,
            0,
            0,
            &mut rsn_ie,
        )
        .expect("rsn ie");
        let mut resp = [0u8; 192];
        resp[0] = 0x30;
        resp[4..10].copy_from_slice(&sta_mac);
        resp[10..16].copy_from_slice(&ap2);
        resp[16..22].copy_from_slice(&ap2);
        resp[24..26].copy_from_slice(&0x0411u16.to_le_bytes());
        resp[28..30].copy_from_slice(&(3u16 | 0xC000).to_le_bytes());
        let mut off = 30;
        let rsne_off = off;
        resp[off..off + rsn_len].copy_from_slice(&rsn_ie[..rsn_len]);
        off += rsn_len;
        let mdie_off = off;
        off += build_mdie(&mut resp[off..], mdid, 0x01);
        let ftie_off = off;
        off += build_ftie_with_mic(
            &mut resp[off..],
            3u16 << 8,
            &[0u8; 16],
            &anonce,
            &snonce,
            Some(&ap2),
            Some(r0kh_id),
        );
        let mic = compute_ftie_mic(
            &ptk_ft.kck,
            &FtieMicInputs {
                sta_addr: sta_mac,
                ap_addr: ap2,
                transaction_seq: 6,
                rsne: &resp[rsne_off..mdie_off],
                mdie: &resp[mdie_off..ftie_off],
                ftie: &resp[ftie_off..off],
                ric: &[],
            },
        )
        .expect("mic");
        resp[ftie_off + 4..ftie_off + 20].copy_from_slice(&mic);

        // 1. on_channel_switch failure must disconnect and return primary error.
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some((mdid, 0x01));
        fsm.ft_target_bssid = Some(ap2);
        fsm.ft_target_channel = 6;
        fsm.ft_snonce = snonce;
        fsm.ft_anonce = anonce;
        fsm.ft_pending_ptk = Some(ptk_ft.clone());
        fsm.state = StaState::ReassocWait;
        let mut sink = FtSinkErrorMock {
            fail_channel_switch: true,
            fail_associated_bssid: false,
        };
        let err = fsm
            .handle_rx_mpdu(&resp[..off], -45, 9_000, &mut sink, |_| {})
            .expect_err("channel switch error must propagate");
        assert_eq!(err, StaError::BufferTooSmall);
        assert_eq!(fsm.state(), StaState::Disconnected);

        // 2. on_associated_bssid failure must disconnect and return primary error.
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.force_open_connected_for_test(ap1);
        fsm.active_key_mgmt = WPA_KEY_MGMT_FT_PSK;
        fsm.ft_mdid = Some((mdid, 0x01));
        fsm.ft_target_bssid = Some(ap2);
        fsm.ft_target_channel = 6;
        fsm.ft_snonce = snonce;
        fsm.ft_anonce = anonce;
        fsm.ft_pending_ptk = Some(ptk_ft);
        fsm.state = StaState::ReassocWait;
        let mut sink = FtSinkErrorMock {
            fail_channel_switch: false,
            fail_associated_bssid: true,
        };
        let err = fsm
            .handle_rx_mpdu(&resp[..off], -45, 9_100, &mut sink, |_| {})
            .expect_err("associated bssid error must propagate");
        assert_eq!(err, StaError::BufferTooSmall);
        assert_eq!(fsm.state(), StaState::Disconnected);
    }

    #[test]
    fn test_sta_ampdu_tx_lifecycle_and_single_mpdu_fallback() {
        struct BaCaptureSink {
            sent_frames: usize,
            last_len: usize,
            last_mpdu: [u8; 256],
            last_crypto: Option<TxCrypto>,
        }
        impl StaTxSink for BaCaptureSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                self.sent_frames += 1;
                let n = mpdu.len().min(self.last_mpdu.len());
                self.last_mpdu[..n].copy_from_slice(&mpdu[..n]);
                self.last_len = n;
                self.last_crypto = None;
                Ok(())
            }
            fn send_mpdu_with_crypto(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                tx_crypto: TxCrypto,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                self.sent_frames += 1;
                let n = mpdu.len().min(self.last_mpdu.len());
                self.last_mpdu[..n].copy_from_slice(&mpdu[..n]);
                self.last_len = n;
                self.last_crypto = Some(tx_crypto);
                Ok(())
            }
            fn on_channel_switch(&mut self, _ch: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0xA5A5_5A5A)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = BaCaptureSink {
            sent_frames: 0,
            last_len: 0,
            last_mpdu: [0u8; 256],
            last_crypto: None,
        };
        fsm.force_open_connected_for_test(bssid);
        if let Some(ref mut cand) = fsm.selected_candidate {
            cand.ht_capable = true;
            cand.supported_rates_mask = 0x0FFF;
        }
        fsm.rate_ctrl.set_ht_capable(true, 0xFF);
        fsm.tid_seq_num[0] = 10;
        fsm.seq_num = 10;

        // Default-off opt-in: queue_eth_for_ampdu returns Ok(false) and transmit_eth falls back.
        let mut eth = [0u8; 64];
        eth[0..6].copy_from_slice(&bssid);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        assert!(!fsm.ampdu_tx_enabled());
        assert!(!fsm.can_tx_ampdu(0));
        assert_eq!(fsm.queue_eth_for_ampdu(&eth, 100, &mut sink), Ok(false));
        assert_eq!(fsm.tid_seq_num[0], 10);
        fsm.transmit_eth(&eth, 110, &mut sink)
            .expect("single-MPDU fallback");
        assert_eq!(sink.sent_frames, 1);

        // Opt in and negotiate ADDBA Request -> ADDBA Response on TID 0.
        fsm.set_ampdu_tx_enabled(true);
        fsm.seq_num = 20;
        fsm.tid_seq_num[0] = 20;
        fsm.initiate_tx_ba(0, &mut sink, 200)
            .expect("initiate ADDBA req");
        let (token, ba_param, _timeout, _ssn) =
            parse_addba_req_body(&sink.last_mpdu[24..sink.last_len]).expect("parse ADDBA req");
        assert!(fsm.tx_ba().is_pending());
        assert!(!fsm.tx_ba().is_active());

        let mut addba_resp = [0u8; 64];
        let resp_len = build_addba_resp(
            &mut addba_resp,
            sta_mac,
            bssid,
            token,
            ba_param,
            0,
            STA_BA_WIN as u16,
            1,
        )
        .expect("build ADDBA resp");
        fsm.handle_rx_mpdu(&addba_resp[..resp_len], -45, 210, &mut sink, |_| {})
            .expect("handle ADDBA resp");
        assert!(fsm.tx_ba().is_active());
        assert!(fsm.can_tx_ampdu(0));
        let start_seq = fsm.tx_ba().win_start();
        fsm.tid_seq_num[0] = start_seq;

        // Queue 2 Ethernet frames into the active TX BA session and build A-MPDU.
        assert_eq!(fsm.queue_eth_for_ampdu(&eth, 220, &mut sink), Ok(true));
        assert_eq!(fsm.queue_eth_for_ampdu(&eth, 221, &mut sink), Ok(true));
        assert_eq!(fsm.tx_ba().pending_count(), 2);

        let mut ampdu_out = [0u8; 512];
        let (ampdu_len, subframes) = fsm
            .build_pending_ampdu(&mut ampdu_out)
            .expect("build pending A-MPDU");
        assert_eq!(subframes, 2);
        assert!(ampdu_len > 0);
        assert_eq!(ampdu_out[3], crate::ampdu_tx::AMPDU_DELIMITER_SIGNATURE);

        // Compressed BlockAck acknowledging only bit 0 retires first frame and
        // retries second via send_mpdu_with_crypto with FC Retry bit set.
        let pre_retry_sent = sink.sent_frames;
        let mut ba = [0u8; 28];
        ba[0] = 0x94; // Control | BlockAck
        ba[4..10].copy_from_slice(&sta_mac);
        ba[10..16].copy_from_slice(&bssid);
        ba[16..18].copy_from_slice(&0x0004u16.to_le_bytes()); // Compressed BA, TID 0
        ba[18..20].copy_from_slice(&(start_seq << 4).to_le_bytes());
        ba[20..28].copy_from_slice(&0b01u64.to_le_bytes());
        fsm.handle_rx_mpdu(&ba, -45, 230, &mut sink, |_| {})
            .expect("handle compressed BlockAck");
        assert_eq!(fsm.tx_ba().pending_count(), 1);
        assert_eq!(sink.sent_frames, pre_retry_sent + 1);
        assert_eq!(sink.last_crypto, Some(fsm.data_tx_crypto()));
        assert_ne!(sink.last_mpdu[1] & 0x08, 0);

        // Incoming DELBA (initiator = false) tears down TX BA session.
        let mut delba = [0u8; 32];
        let delba_len =
            build_delba(&mut delba, sta_mac, bssid, bssid, 0, false, 39, 2).expect("build DELBA");
        fsm.handle_rx_mpdu(&delba[..delba_len], -45, 240, &mut sink, |_| {})
            .expect("handle DELBA");
        assert!(!fsm.tx_ba().is_active());
        assert!(!fsm.can_tx_ampdu(0));
        assert_eq!(fsm.queue_eth_for_ampdu(&eth, 250, &mut sink), Ok(false));

        // Outgoing DELBA helper emits initiator=true and clears active session.
        fsm.tx_ba_mut().activate(0, 30, 2);
        fsm.send_delba_tx_ba(37, &mut sink, 260)
            .expect("send DELBA");
        assert!(!fsm.tx_ba().is_active());
        let (d_tid, d_init, d_reason) =
            parse_delba_body(&sink.last_mpdu[24..sink.last_len]).expect("parse outgoing DELBA");
        assert_eq!((d_tid, d_init, d_reason), (0, true, 37));
    }

    #[test]
    fn queue_eth_writer_oversize_returns_writer_uncalled_and_retries_pm0_on_keepalive_err() {
        struct FailOnceNullSink {
            fail_next: bool,
            send_calls: usize,
            last_fc0: u8,
            last_pm_bit: bool,
        }
        impl StaTxSink for FailOnceNullSink {
            fn send_mpdu(
                &mut self,
                mpdu: &[u8],
                _rate: WifiPhyRate,
                _wait_ack: bool,
                _now_ms: u64,
            ) -> Result<(), StaError> {
                self.send_calls += 1;
                self.last_fc0 = mpdu.first().copied().unwrap_or(0);
                self.last_pm_bit = (mpdu.get(1).copied().unwrap_or(0) & 0x10) != 0;
                if self.fail_next {
                    self.fail_next = false;
                    return Err(StaError::BufferTooSmall);
                }
                Ok(())
            }
            fn on_channel_switch(&mut self, _ch: u8) -> Result<(), StaError> {
                Ok(())
            }
            fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
                Ok(())
            }
            fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
                Ok(())
            }
            fn hw_random_u32(&mut self) -> Result<u32, StaError> {
                Ok(0x55AA_AA55)
            }
        }

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut fsm = StaMacCore::new(sta_mac);
        fsm.force_open_connected_for_test(bssid);
        fsm.active_key_mgmt = WPA_KEY_MGMT_PSK;
        fsm.use_hw_ccmp_tx = true;
        if let Some(ref mut cand) = fsm.selected_candidate {
            cand.ht_capable = true;
            cand.supported_rates_mask = 0x0FFF;
        }
        fsm.rate_ctrl.set_ht_capable(true, 0xFF);
        fsm.set_ampdu_tx_enabled(true);
        fsm.tid_seq_num[0] = 10;
        fsm.tx_ba_mut().activate(0, 10, 8);

        let mut eth = [0u8; 64];
        eth[0..6].copy_from_slice(&bssid);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        assert!(fsm.can_queue_eth_inplace_hw_ccmp(eth.len(), 0));

        let mut sink = FailOnceNullSink {
            fail_next: true,
            send_calls: 0,
            last_fc0: 0,
            last_pm_bit: true,
        };
        let mut called = false;
        let oversize_res = fsm.queue_eth_writer_for_ampdu(
            crate::ampdu_tx::TX_BA_MAX_MPDU,
            0,
            100,
            &mut sink,
            |dst| {
                called = true;
                dst.copy_from_slice(&eth);
            },
            |_, _| {},
        );
        assert!(oversize_res.is_err());
        assert!(!called);
        assert_eq!(fsm.tx_ba().pending_count(), 0);

        fsm.ps.restore_pending_pm0_exit();
        let mut mismatched = false;
        let q1 = fsm.queue_eth_writer_for_ampdu(
            eth.len(),
            0,
            110,
            &mut sink,
            |dst| dst.copy_from_slice(&eth),
            |_, _| mismatched = true,
        );
        assert!(!mismatched);
        assert!(matches!(q1, Ok(((), Some(Ok(()))))));
        assert_eq!(sink.send_calls, 1);
        assert_eq!(sink.last_fc0, 0x48);
        assert!(!sink.last_pm_bit);
        assert_eq!(fsm.tx_ba().pending_count(), 1);

        let q2 = fsm.queue_eth_writer_for_ampdu(
            eth.len(),
            0,
            120,
            &mut sink,
            |dst| dst.copy_from_slice(&eth),
            |_, _| mismatched = true,
        );
        assert!(!mismatched);
        assert!(matches!(q2, Ok(((), Some(Ok(()))))));
        assert_eq!(sink.send_calls, 2);
        assert_eq!(sink.last_fc0, 0x48);
        assert!(!sink.last_pm_bit);
        assert_eq!(fsm.tx_ba().pending_count(), 2);

        let q3 = fsm.queue_eth_writer_for_ampdu(
            eth.len(),
            0,
            130,
            &mut sink,
            |dst| dst.copy_from_slice(&eth),
            |_, _| mismatched = true,
        );
        assert!(!mismatched);
        assert!(matches!(q3, Ok(((), Some(Ok(()))))));
        assert_eq!(sink.send_calls, 2);
        assert_eq!(fsm.tx_ba().pending_count(), 3);
    }

    #[test]
    fn assoc_response_with_ap_sgi20_keeps_sta_ht_sgi20_disabled_by_default() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        crate::phy_bridge::host_mock_reset();
        crate::phy_bridge::host_mock_set_phy_enabled(true);
        let _ = crate::phy_bridge::phy_switch_channel_20mhz(1);

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let mut fsm = StaMacCore::new(sta_mac);
        let mut sink = MockSink::new();

        fsm.config = StaConnectConfig {
            ssid: {
                let mut s = [0u8; 32];
                s[..3].copy_from_slice(b"iot");
                s
            },
            ssid_len: 3,
            passphrase: [0u8; 64],
            passphrase_len: 0,
            target_bssid: None,
            min_rssi: -128,
            pmf: PmfConfig::Disabled,
            auth_threshold: StaAuthThreshold::Open,
        };
        fsm.active_key_mgmt = WPA_KEY_MGMT_NONE;
        fsm.selected_candidate = Some(ScanCandidate {
            bssid,
            channel: 1,
            rssi: -45,
            score: 100,
            supported_rates_mask: 0x03FF,
            ht_capable: true,
            ht_mcs_mask: 0xFF,
            ht_sgi_20: true,
            ..EMPTY_CANDIDATE
        });
        fsm.state = StaState::AssocWait;

        let mut assoc_resp = [0u8; 30];
        assoc_resp[0..2].copy_from_slice(&[0x10, 0x00]); // AssocResp
        assoc_resp[4..10].copy_from_slice(&sta_mac);
        assoc_resp[10..16].copy_from_slice(&bssid);
        assoc_resp[16..22].copy_from_slice(&bssid);
        assoc_resp[24..26].copy_from_slice(&0x0401u16.to_le_bytes());
        assoc_resp[26..28].copy_from_slice(&0u16.to_le_bytes()); // status = 0
        assoc_resp[28..30].copy_from_slice(&0xC001u16.to_le_bytes()); // AID = 1

        fsm.handle_rx_mpdu(&assoc_resp, -45, 1_000, &mut sink, |_| {})
            .expect("AssocResp succeeds");
        assert_eq!(fsm.state(), StaState::Connected);
        assert!(!fsm.ht_sgi_20());
        assert!(!fsm.rate_ctrl.ht_sgi_20());
        crate::phy_bridge::host_mock_reset();
    }
}
