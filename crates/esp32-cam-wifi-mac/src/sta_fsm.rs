//! 802.11 Station (STA) MAC Core State Machine.
//!
//! Implements IEEE 802.11 active scanning, open authentication, association,
//! WPA2 4-Way / Group Handshake integration, CCMP encryption/decryption,
//! replay protection, and keepalives in safe, `#![no_std]` Rust.

use crate::frames_80211::build_addba_decline;
use crate::frames_80211::build_assoc_req;
use crate::frames_80211::build_deauth;
use crate::frames_80211::build_null_data_keepalive;
use crate::frames_80211::build_open_auth_req;
use crate::frames_80211::build_probe_req;
use crate::frames_80211::eth_parts_to_80211_data;
use crate::frames_80211::eth_to_80211_data;
use crate::frames_80211::eth_to_80211_data_hw_ccmp;
use crate::frames_80211::parse_80211_header;
use crate::frames_80211::parse_addba_req;
use crate::frames_80211::parse_assoc_resp;
use crate::frames_80211::parse_auth_resp;
use crate::frames_80211::parse_beacon_or_probe_resp;
use crate::frames_80211::parse_deauth_or_disassoc;
use crate::frames_80211::rx_80211_data_decapsulate;
use crate::frames_80211::volatile_zeroize;
use crate::frames_80211::CcmpRxMeta;
use crate::frames_80211::EthTxHeader;
use crate::frames_80211::FrameError;
use crate::frames_80211::FrameType;
use crate::frames_80211::RxDataContext;
use crate::frames_80211::RxDecapSlice;
use crate::frames_80211::MAX_CCMP_PN;
use crate::lmac_mmio::LmacError;
use crate::lmac_mmio::TxCrypto;
use crate::phy_bridge::PhyBridgeError;
use crate::rate_ctrl::RateController;
use crate::rate_ctrl::STA_DATA_FALLBACK_RATES;
use crate::regs::WifiPhyRate;
use core::fmt;
use esp32_cam_wpa2::crypto::hash::ct_eq;
use esp32_cam_wpa2::handshake::HandshakeError;
use esp32_cam_wpa2::handshake::RxEapolAction;
use esp32_cam_wpa2::handshake::TxDoneAction;
use esp32_cam_wpa2::handshake::WpaStaStateMachine;
use esp32_cam_wpa2::handshake::WIFI_WPA_ALG_CCMP;
use esp32_cam_wpa2::ie::parse_rsn_ie;
use esp32_cam_wpa2::ie::WPA_CIPHER_CCMP;
use esp32_cam_wpa2::ie::WPA_KEY_MGMT_PSK;
use esp32_cam_wpa2::ie::WPA_PROTO_RSN;
use esp32_cam_wpa2::kdf::pbkdf2_hmac_sha1;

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
    /// Awaiting 802.11 Association response.
    AssocWait,
    /// Performing WPA/WPA2 4-way handshake.
    FourWayWait,
    /// Associated, authenticated, and passing data traffic.
    Connected,
    /// Disconnected, undergoing exponential backoff before scan retry.
    Disconnected,
}

/// Configuration for connecting to a target Wi-Fi network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        Ok(cfg)
    }

    /// Returns the target SSID slice.
    #[must_use]
    pub fn ssid_bytes(&self) -> &[u8] {
        &self.ssid[..self.ssid_len]
    }

    /// Returns the passphrase slice.
    #[must_use]
    pub fn passphrase_bytes(&self) -> &[u8] {
        &self.passphrase[..self.passphrase_len]
    }
}

impl Default for StaConnectConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Recorded candidate AP discovered during channel scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanCandidate {
    /// BSSID of the candidate AP.
    pub bssid: [u8; 6],
    /// Channel where candidate was observed (1..=13).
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
};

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
}

const MAX_SCAN_CANDIDATES: usize = 8;
const MAX_FAILED_BSSIDS: usize = 8;
const FAILED_BSSID_PENALTY: i32 = 200;
const SCAN_CHANNEL_DWELL_MS: u64 = 90;
const AUTH_TIMEOUT_MS: u64 = 2000;
const ASSOC_TIMEOUT_MS: u64 = 2000;
const FOUR_WAY_TIMEOUT_MS: u64 = 5000;
const KEEPALIVE_INTERVAL_MS: u64 = 30000;
const INITIAL_BACKOFF_MS: u64 = 500;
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
    candidates: [ScanCandidate; MAX_SCAN_CANDIDATES],
    candidate_count: usize,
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
    ptk: Option<[u8; 16]>,
    ptk_tx_pn: u64,
    unicast_rx_pn_qos: [u64; 16],
    unicast_rx_pn_non_qos: u64,
    gtk: [Option<[u8; 16]>; 4],
    gtk_rx_pn: [u64; 4],
    active_gtk_id: Option<u8>,
    tx_buf: [u8; 1600],
    data_tx_primary_ok: u32,
    data_tx_fallback_ok: u32,
    use_hw_ccmp_tx: bool,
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
                candidates: _,
                candidate_count: _,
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
                ptk_tx_pn: _,
                unicast_rx_pn_qos: _,
                unicast_rx_pn_non_qos: _,
                gtk: _,
                gtk_rx_pn: _,
                active_gtk_id: _,
                tx_buf: _,
                data_tx_primary_ok: _,
                data_tx_fallback_ok: _,
                use_hw_ccmp_tx: _,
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
            let cands_ptr = core::ptr::addr_of_mut!((*ptr).candidates).cast::<ScanCandidate>();
            let mut i = 0;
            while i < MAX_SCAN_CANDIDATES {
                cands_ptr.add(i).write(EMPTY_CANDIDATE);
                i += 1;
            }
            core::ptr::addr_of_mut!((*ptr).candidate_count).write(0);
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
            core::ptr::addr_of_mut!((*ptr).ptk_tx_pn).write(0);
            core::ptr::addr_of_mut!((*ptr).unicast_rx_pn_qos).write([0u64; 16]);
            core::ptr::addr_of_mut!((*ptr).unicast_rx_pn_non_qos).write(0);
            core::ptr::addr_of_mut!((*ptr).gtk).write([None; 4]);
            core::ptr::addr_of_mut!((*ptr).gtk_rx_pn).write([0u64; 4]);
            core::ptr::addr_of_mut!((*ptr).active_gtk_id).write(None);
            core::ptr::addr_of_mut!((*ptr).tx_buf)
                .cast::<u8>()
                .write_bytes(0, 1600);
            core::ptr::addr_of_mut!((*ptr).data_tx_primary_ok).write(0);
            core::ptr::addr_of_mut!((*ptr).data_tx_fallback_ok).write(0);
            core::ptr::addr_of_mut!((*ptr).use_hw_ccmp_tx).write(false);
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
            candidates: [EMPTY_CANDIDATE; MAX_SCAN_CANDIDATES],
            candidate_count: 0,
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
            ptk_tx_pn: 0,
            unicast_rx_pn_qos: [0u64; 16],
            unicast_rx_pn_non_qos: 0,
            gtk: [None; 4],
            gtk_rx_pn: [0u64; 4],
            active_gtk_id: None,
            tx_buf: [0u8; 1600],
            data_tx_primary_ok: 0,
            data_tx_fallback_ok: 0,
            use_hw_ccmp_tx: false,
        }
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
        self.current_channel = 1;
        self.seq_num = 0;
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
    }

    /// Returns `(data_tx_primary_ok, data_tx_fallback_ok)` counters.
    #[must_use]
    pub const fn data_tx_counts(&self) -> (u32, u32) {
        (self.data_tx_primary_ok, self.data_tx_fallback_ok)
    }

    /// Enables or disables hardware CCMP encryption for STA data frame TX.
    ///
    /// Defaults to `false` (`TxCrypto::SoftwareBypass`).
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
            self.failed_bssids.fill([0u8; 6]);
            self.failed_bssid_counts.fill(0);
            self.failed_bssid_len = 0;
        }
        self.config = config;
        Ok(())
    }

    /// Precomputes and caches the WPA2 PMK for `config` ahead of
    /// [`Self::start_connect`] so `start_connect` sees unchanged credentials
    /// and a populated PMK cache.
    pub fn precompute_pmk(&mut self, config: &StaConnectConfig) -> Result<(), StaError> {
        self.apply_connect_config(*config)?;
        self.ensure_cached_pmk()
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
        self.state = StaState::Disconnected;
        self.reconnect_due_ms = now_ms.saturating_add(self.backoff_ms);
        Ok(())
    }

    /// Periodic polling tick for channel dwell, timers, keepalives, backoffs.
    pub fn poll_tick(&mut self, now_ms: u64, sink: &mut dyn StaTxSink) -> Result<(), StaError> {
        match self.state {
            StaState::Scanning => {
                if now_ms.saturating_sub(self.channel_dwell_start_ms) >= SCAN_CHANNEL_DWELL_MS {
                    if self.current_scan_channel < 13 {
                        self.current_scan_channel += 1;
                        self.channel_dwell_start_ms = now_ms;
                        sink.on_channel_switch(self.current_scan_channel)?;
                        let seq = self.next_seq();
                        let len = build_probe_req(
                            &mut self.tx_buf,
                            self.sta_mac,
                            Some(self.config.ssid_bytes()),
                            seq,
                        )?;
                        sink.send_mpdu(
                            &self.tx_buf[..len],
                            self.rate_ctrl.mgmt_rate(),
                            false,
                            now_ms,
                        )?;
                    } else {
                        self.finish_scan_sweep(now_ms, sink)?;
                    }
                }
            }
            StaState::AuthWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= AUTH_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                }
            }
            StaState::AssocWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= ASSOC_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                }
            }
            StaState::FourWayWait => {
                if now_ms.saturating_sub(self.state_entered_ms) >= FOUR_WAY_TIMEOUT_MS {
                    self.handle_disconnection(now_ms, sink)?;
                }
            }
            StaState::Connected => {
                if now_ms.saturating_sub(self.last_tx_or_rx_ms) >= KEEPALIVE_INTERVAL_MS {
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
                            }
                            Err(StaError::Hardware(LmacError::TxBusy)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            StaState::Disconnected => {
                if self.reconnect_due_ms != 0 && now_ms >= self.reconnect_due_ms {
                    self.start_scan(now_ms, sink)?;
                }
            }
            StaState::Idle => {}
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
        Ok(())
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

        if let Some(cand) = self.selected_candidate.as_ref() {
            if parsed.addr2 == cand.bssid {
                self.last_rssi = rssi;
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

    pub(crate) fn begin_staged_eth_tx(
        &mut self,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<([u8; 6], u64, u16), StaError> {
        if self.state != StaState::Connected {
            return Err(StaError::NotConnected);
        }
        let bssid = self.bssid().ok_or(StaError::NotConnected)?;
        if self.ptk.is_none() {
            return Err(StaError::NotConnected);
        }
        let pn = self.allocate_ptk_tx_pn(now_ms, sink)?;
        let seq = self.next_seq();
        Ok((bssid, pn, seq))
    }

    fn encode_eth_mpdu_into(
        use_hw_ccmp_tx: bool,
        ptk: Option<&[u8; 16]>,
        sta_mac: &[u8; 6],
        (bssid, pn, seq): ([u8; 6], u64, u16),
        eth_frame: &[u8],
        out_mpdu: &mut [u8],
    ) -> Result<usize, StaError> {
        let tk = ptk.ok_or(StaError::NotConnected)?;
        let len = if use_hw_ccmp_tx {
            eth_to_80211_data_hw_ccmp(out_mpdu, eth_frame, &bssid, sta_mac, seq, 0, pn)?
        } else {
            eth_to_80211_data(out_mpdu, eth_frame, bssid, seq, Some((tk, 0u8, pn)))?
        };
        Ok(len)
    }

    pub(crate) fn encode_staged_eth_mpdu(
        &self,
        eth_len: usize,
        bssid: [u8; 6],
        pn: u64,
        seq: u16,
        out_mpdu: &mut [u8],
    ) -> Result<usize, StaError> {
        if self.ptk.is_none() {
            return Err(StaError::NotConnected);
        }
        let eth_frame = self.tx_buf.get(..eth_len).ok_or(StaError::BufferTooSmall)?;
        Self::encode_eth_mpdu_into(
            self.use_hw_ccmp_tx,
            self.ptk.as_ref(),
            &self.sta_mac,
            (bssid, pn, seq),
            eth_frame,
            out_mpdu,
        )
    }

    pub(crate) fn record_eth_tx_outcome(&mut self, ok: bool, used_fallback: bool, now_ms: u64) {
        if ok {
            if used_fallback {
                self.data_tx_fallback_ok = self.data_tx_fallback_ok.saturating_add(1);
            } else {
                self.data_tx_primary_ok = self.data_tx_primary_ok.saturating_add(1);
            }
            self.rate_ctrl.on_tx_success();
            self.last_tx_or_rx_ms = now_ms;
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
        let (bssid, pn, seq) = self.begin_staged_eth_tx(now_ms, sink)?;
        let tx_crypto = self.data_tx_crypto();
        let len = Self::encode_eth_mpdu_into(
            self.use_hw_ccmp_tx,
            self.ptk.as_ref(),
            &self.sta_mac,
            (bssid, pn, seq),
            eth_frame,
            &mut self.tx_buf,
        )?;
        let mut used_fallback = false;
        let mut res = Ok(());
        let mut idx = 0;
        while idx < STA_DATA_FALLBACK_RATES.len() {
            if idx > 0 {
                // Set 802.11 Retry bit (FC1 bit 3) on fallback retransmission;
                // FC Retry is masked in CCMP AAD so the MIC remains valid.
                if let Some(fc1) = self.tx_buf.get_mut(1) {
                    *fc1 |= 0x08;
                }
                used_fallback = true;
            }
            match sink.send_mpdu_with_crypto(
                &self.tx_buf[..len],
                STA_DATA_FALLBACK_RATES[idx],
                true,
                tx_crypto,
                now_ms,
            ) {
                Ok(()) => {
                    res = Ok(());
                    break;
                }
                Err(e @ StaError::Hardware(LmacError::TxDrainFailed | LmacError::TxBusy)) => {
                    res = Err(e);
                    break;
                }
                Err(e) => {
                    res = Err(e);
                }
            }
            idx += 1;
        }
        if !matches!(res, Err(StaError::Hardware(LmacError::TxBusy))) {
            self.record_eth_tx_outcome(res.is_ok(), used_fallback, now_ms);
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

    fn start_scan(&mut self, now_ms: u64, sink: &mut dyn StaTxSink) -> Result<(), StaError> {
        self.candidate_count = 0;
        self.selected_candidate = None;
        self.reset_crypto_and_keys();
        self.wpa.reset();
        self.current_scan_channel = 1;
        self.channel_dwell_start_ms = now_ms;
        self.state = StaState::Scanning;
        self.state_entered_ms = now_ms;

        sink.on_scan_rx_policy()?;
        sink.on_channel_switch(1)?;

        let seq = self.next_seq();
        let len = build_probe_req(
            &mut self.tx_buf,
            self.sta_mac,
            Some(self.config.ssid_bytes()),
            seq,
        )?;
        sink.send_mpdu(
            &self.tx_buf[..len],
            self.rate_ctrl.mgmt_rate(),
            false,
            now_ms,
        )?;
        self.last_tx_or_rx_ms = now_ms;
        Ok(())
    }

    fn finish_scan_sweep(&mut self, now_ms: u64, sink: &mut dyn StaTxSink) -> Result<(), StaError> {
        if self.candidate_count == 0 {
            self.state = StaState::Disconnected;
            self.reconnect_due_ms = now_ms.saturating_add(self.backoff_ms);
            self.backoff_ms = (self.backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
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

        // Perform fallible PMK derivation, WPA handshake setup, and Auth frame
        // construction BEFORE mutating FSM candidate state or hardware filters.
        if let Err(e) = self.ensure_cached_pmk() {
            let _ = self.handle_disconnection(now_ms, sink);
            return Err(e);
        }

        let (assoc_ie, assoc_ie_len) = match self.wpa.start_connect(
            self.sta_mac,
            candidate.bssid,
            self.config.ssid_bytes(),
            &self.cached_pmk_hex,
            &candidate.ap_ie[..candidate.ap_ie_len],
            candidate.proto,
            WPA_CIPHER_CCMP,
            candidate.group_cipher,
            WPA_KEY_MGMT_PSK,
            0,
            0,
        ) {
            Ok(res) => res,
            Err(e) => {
                self.record_bssid_failure(candidate.bssid);
                let _ = self.handle_disconnection(now_ms, sink);
                return Err(StaError::Handshake(e));
            }
        };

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
        self.assoc_ie = assoc_ie;
        self.assoc_ie_len = assoc_ie_len;
        self.state = StaState::AuthWait;
        self.state_entered_ms = now_ms;
        self.last_tx_or_rx_ms = now_ms;
        Ok(())
    }

    fn handle_mgmt_frame(
        &mut self,
        raw_mpdu: &[u8],
        parsed: &crate::frames_80211::ParsedFrame<'_>,
        rssi: i8,
        now_ms: u64,
        sink: &mut dyn StaTxSink,
    ) -> Result<(), StaError> {
        match parsed.subtype {
            8 | 5 => {
                if self.state == StaState::Scanning {
                    self.record_scan_beacon(raw_mpdu, rssi);
                }
            }
            11 => {
                // Auth Response is unicast-only to our STA MAC.
                if self.state == StaState::AuthWait && parsed.addr1 == self.sta_mac {
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        if parsed.addr2 == bssid {
                            let (seq, status) = parse_auth_resp(raw_mpdu)?;
                            if seq == 2 && status == 0 {
                                let seq = self.next_seq();
                                let len = build_assoc_req(
                                    &mut self.tx_buf,
                                    bssid,
                                    self.sta_mac,
                                    self.config.ssid_bytes(),
                                    &self.assoc_ie[..self.assoc_ie_len],
                                    seq,
                                    10,
                                )?;
                                sink.send_mpdu(
                                    &self.tx_buf[..len],
                                    self.rate_ctrl.mgmt_rate(),
                                    true,
                                    now_ms,
                                )?;
                                self.state = StaState::AssocWait;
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
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        if parsed.addr2 == bssid {
                            let (status, aid) = parse_assoc_resp(raw_mpdu)?;
                            if status == 0 {
                                self.aid = aid;
                                sink.on_associated_bssid(bssid)?;
                                self.state = StaState::FourWayWait;
                                self.state_entered_ms = now_ms;
                                self.last_tx_or_rx_ms = now_ms;
                            } else {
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
                        | StaState::AssocWait
                        | StaState::FourWayWait
                        | StaState::Connected
                ) {
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        if parsed.addr2 == bssid && parse_deauth_or_disassoc(raw_mpdu).is_ok() {
                            self.handle_disconnection(now_ms, sink)?;
                        }
                    }
                }
            }
            // Action/ADDBA Request is unicast-only and valid only when Connected.
            13 if self.state == StaState::Connected && parsed.addr1 == self.sta_mac => {
                if let Ok((dialog_token, tid_param_set, _, _)) = parse_addba_req(raw_mpdu) {
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        if parsed.addr2 == bssid {
                            let seq = self.next_seq();
                            let len = build_addba_decline(
                                &mut self.tx_buf,
                                bssid,
                                self.sta_mac,
                                dialog_token,
                                tid_param_set,
                                seq,
                            )?;
                            let _ = sink.send_mpdu(
                                &self.tx_buf[..len],
                                self.rate_ctrl.mgmt_rate(),
                                true,
                                now_ms,
                            );
                        }
                    }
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

        let Some(channel) = info.channel else {
            return;
        };
        if !(1..=13).contains(&channel) {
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
        if !info.privacy || !info.has_ccmp || !info.has_psk {
            return;
        }

        // Enforce WPA2-RSN only (reject legacy WPA1 downgrade), cap RSN IE to
        // 128 bytes, reject malformed RSN IEs without fallthrough, and require
        // CCMP pairwise + CCMP group + PSK AKM.
        let Some(rie) = info.rsn_ie else {
            return;
        };
        if rie.len() > 128 {
            return;
        }
        let Ok(data) = parse_rsn_ie(rie) else {
            return;
        };
        if (data.pairwise_cipher & WPA_CIPHER_CCMP) == 0
            || (data.key_mgmt & WPA_KEY_MGMT_PSK) == 0
            || data.group_cipher != WPA_CIPHER_CCMP
        {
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
        };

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
            if candidate.score > self.candidates[idx].score {
                self.candidates[idx] = candidate;
            }
        } else if self.candidate_count < MAX_SCAN_CANDIDATES {
            self.candidates[self.candidate_count] = candidate;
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
                self.candidates[min_idx] = candidate;
            }
        }
    }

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

        // Select the GTK slot matching the wire CCMP Key ID (supports GTK
        // rekey overlap); `rx_80211_data_to_eth` re-verifies the key_id
        // returned by `ccmp_decrypt_mpdu` after MIC authentication.
        let is_group = (parsed.addr1[0] & 0x01) != 0;
        let gtk_arg = if parsed.is_protected && is_group {
            if parsed.payload.len() < 8 {
                return Err(StaError::Frame(FrameError::MalformedHeader));
            }
            let wire_key_id = (parsed.payload[3] >> 6) & 0x03;
            self.gtk[usize::from(wire_key_id)]
                .as_ref()
                .map(|k| (wire_key_id, k))
        } else {
            match self.active_gtk_id {
                Some(id) => self.gtk[usize::from(id & 0x03)]
                    .as_ref()
                    .map(|k| (id & 0x03, k)),
                None => None,
            }
        };

        let ctx = RxDataContext {
            ptk: self.ptk.as_ref(),
            gtk: gtk_arg,
            expected_bssid: &bssid,
            sta_mac: &self.sta_mac,
            bss_protected: true,
            hw_ccmp_decrypted,
        };
        let decap = rx_80211_data_decapsulate(raw_mpdu, &mut self.tx_buf, &ctx)?;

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
                let last_pn = match meta.qos_tid {
                    Some(tid) => &mut self.unicast_rx_pn_qos[usize::from(tid & 0x0F)],
                    None => &mut self.unicast_rx_pn_non_qos,
                };
                if meta.pn <= *last_pn {
                    return Err(StaError::ReplayDetected);
                }
                *last_pn = meta.pn;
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
                // IEEE 802.1X controlled-port invariant: drop Ethernet data
                // unless Connected with active PTK and verified CCMP.
                if self.state != StaState::Connected
                    || !parsed.is_protected
                    || ccmp.is_none()
                    || self.ptk.is_none()
                {
                    return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
                }
                self.last_tx_or_rx_ms = now_ms;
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
                Ok(Some(total_eth_len))
            }
        }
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
        if (self.state == StaState::Connected || self.ptk.is_some())
            && (!parsed.is_protected || ccmp.is_none())
        {
            if from_scratch {
                volatile_zeroize(&mut self.tx_buf[..eapol_start + eapol_len]);
            }
            return Err(StaError::Frame(FrameError::UnencryptedPayloadRejected));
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
                let tx_pn = if self.ptk.is_some() {
                    Some(self.allocate_ptk_tx_pn(now_ms, sink)?)
                } else {
                    None
                };
                let tx_key = match (&self.ptk, tx_pn) {
                    (Some(ref tk), Some(pn)) => Some((tk, 0u8, pn)),
                    _ => None,
                };
                let mpdu_len = eth_parts_to_80211_data(
                    &mut self.tx_buf,
                    EthTxHeader {
                        da: bssid,
                        sa: self.sta_mac,
                        ethertype: [0x88, 0x8E],
                    },
                    &txf.data[..txf.len],
                    bssid,
                    seq,
                    tx_key,
                )?;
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
                    && (install.ptk_alg != WIFI_WPA_ALG_CCMP || install.ptk_key_len < 16)
                {
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::Handshake(HandshakeError::BadParam));
                }
                if install.gtk_len > 0
                    && (install.gtk_alg != WIFI_WPA_ALG_CCMP || install.gtk_len < 16)
                {
                    let _ = self.handle_disconnection(now_ms, sink);
                    return Err(StaError::Handshake(HandshakeError::BadParam));
                }

                if install.install_ptk {
                    let mut tk = [0u8; 16];
                    tk.copy_from_slice(&install.ptk_key[..16]);
                    // KRACK guard (CVE-2017-13077): never reset TX/RX PNs when
                    // reinstalling an identical PTK.
                    let same_ptk = match self.ptk {
                        Some(ref existing) => ct_eq(existing, &tk),
                        None => false,
                    };
                    if !same_ptk {
                        if let Some(ref mut old) = self.ptk {
                            volatile_zeroize(old);
                        }
                        self.ptk = Some(tk);
                        self.ptk_tx_pn = 0;
                        self.unicast_rx_pn_qos.fill(0);
                        self.unicast_rx_pn_non_qos = 0;
                    }
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        sink.on_install_ccmp_key(STA_PTK_KEY_SLOT, 0, bssid, &tk)?;
                    }
                    volatile_zeroize(&mut tk);
                }

                if install.gtk_len >= 16 {
                    let idx = usize::from(install.gtk_idx & 0x03);
                    let mut gtk_key = [0u8; 16];
                    gtk_key.copy_from_slice(&install.gtk[..16]);
                    // KRACK guard (CVE-2017-13078): preserve GTK RX PN on
                    // identical GTK reinstall; seed new GTK PN from Key RSC.
                    let same_gtk = match self.gtk[idx] {
                        Some(ref existing) => ct_eq(existing, &gtk_key),
                        None => false,
                    };
                    if !same_gtk {
                        if let Some(ref mut old) = self.gtk[idx] {
                            volatile_zeroize(old);
                        }
                        self.gtk[idx] = Some(gtk_key);
                        self.gtk_rx_pn[idx] = rsc_to_pn(install.gtk_rsc);
                    }
                    self.active_gtk_id = Some(install.gtk_idx & 0x03);
                    let gtk_kid = install.gtk_idx & 0x03;
                    let gtk_slot = match gtk_kid {
                        1 => 0,
                        2 | 0 => 1,
                        _ => 2,
                    };
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        sink.on_install_ccmp_key(gtk_slot, gtk_kid, bssid, &gtk_key)?;
                    }
                    volatile_zeroize(&mut gtk_key);
                }

                if install.notify_auth_done {
                    if self.ptk.is_none() {
                        let _ = self.handle_disconnection(now_ms, sink);
                        return Err(StaError::Handshake(HandshakeError::BadParam));
                    }
                    if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                        self.clear_bssid_failure(bssid);
                    }
                    self.wpa.on_connected();
                    self.state = StaState::Connected;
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
        if matches!(
            self.state,
            StaState::AuthWait | StaState::AssocWait | StaState::FourWayWait
        ) {
            if let Some(bssid) = self.selected_candidate.as_ref().map(|c| c.bssid) {
                self.record_bssid_failure(bssid);
            }
        }
        self.selected_candidate = None;
        self.reset_crypto_and_keys();
        let _ = sink.on_clear_crypto_keys();
        self.wpa.on_disconnected();
        self.state = StaState::Disconnected;
        self.reconnect_due_ms = now_ms.saturating_add(self.backoff_ms);
        self.backoff_ms = (self.backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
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

    fn reset_crypto_and_keys(&mut self) {
        if let Some(ref mut k) = self.ptk {
            volatile_zeroize(k);
        }
        self.ptk = None;
        self.ptk_tx_pn = 0;
        self.unicast_rx_pn_qos.fill(0);
        self.unicast_rx_pn_non_qos = 0;
        for slot in &mut self.gtk {
            if let Some(ref mut k) = slot {
                volatile_zeroize(k);
            }
            *slot = None;
        }
        self.gtk_rx_pn.fill(0);
        self.active_gtk_id = None;
        self.aid = 0;
    }

    fn next_seq(&mut self) -> u16 {
        let s = self.seq_num;
        self.seq_num = (self.seq_num + 1) & 0x0FFF;
        s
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
            if pbkdf2_hmac_sha1(pass, ssid, 4096, &mut pmk).is_err() {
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
        });
        fsm.ptk = Some(tk);
        fsm.gtk[1] = Some(gtk1);
        fsm.gtk[2] = Some(gtk2);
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
            time += 95;
            let _ = fsm.poll_tick(time, &mut sink);
        }
        assert_eq!(fsm.current_scan_channel, 13);

        // Sweep finish with 0 candidates triggers Disconnected + backoff
        time += 95;
        let sweep_res = fsm.poll_tick(time, &mut sink);
        assert_eq!(sweep_res, Err(StaError::NoSuitableAp));
        assert_eq!(fsm.state(), StaState::Disconnected);
        assert_eq!(fsm.backoff_ms, 1000);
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
        fsm.wpa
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
        fsm.state = StaState::Connected;
        fsm.ptk = Some(tk);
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
        });

        let mut eth_frame = [0u8; 24];
        eth_frame[0..6].copy_from_slice(&[0xFF; 6]);
        eth_frame[6..12].copy_from_slice(&sta_mac);
        eth_frame[12..14].copy_from_slice(&[0x08, 0x00]);
        eth_frame[14..24].copy_from_slice(b"DHCP-DISCO");

        // Fallback chain: Rate11mL -> Rate11mS -> Rate6m.
        let mut sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxTimeout)),
            None,
            None,
        ]);
        fsm.transmit_eth(&eth_frame, 4_200, &mut sink)
            .expect("Rate11mL and Rate11mS failures should retry at Rate6m");

        assert_eq!(sink.call_count, 3);
        assert_eq!(sink.calls[0].0, WifiPhyRate::Rate11mL);
        assert_eq!(sink.calls[1].0, WifiPhyRate::Rate11mS);
        assert_eq!(sink.calls[2].0, WifiPhyRate::Rate6m);
        assert_eq!(fsm.data_tx_counts(), (0, 1));

        let len0 = sink.calls[0].1;
        let len1 = sink.calls[1].1;
        let len2 = sink.calls[2].1;
        assert_eq!(len0, len1);
        assert_eq!(len0, len2);
        assert_eq!(sink.calls[0].2[1] & 0x08, 0);
        assert_eq!(sink.calls[1].2[1] & 0x08, 0x08);
        assert_eq!(sink.calls[2].2[1] & 0x08, 0x08);
        assert_eq!(sink.calls[0].2[2..len0], sink.calls[1].2[2..len1]);
        assert_eq!(sink.calls[0].2[2..len0], sink.calls[2].2[2..len2]);
        assert_eq!(fsm.last_tx_or_rx_ms, 4_200);

        let mut plain = [0u8; 128];
        let (pt_len, key_id, pn) = ccmp_decrypt_mpdu(&tk, &sink.calls[2].2[..len2], &mut plain)
            .expect("retried MPDU with Retry bit must preserve valid CCMP MIC");
        assert_eq!(key_id, 0);
        assert_eq!(pn, 1);
        assert_eq!(&plain[6..8], &[0x08, 0x00]);
        assert_eq!(&plain[8..pt_len], b"DHCP-DISCO");

        // Primary Rate11mL success increments data_tx_primary_ok.
        let mut ok_sink = RetryRecordingSink::new([None, None, None, None]);
        fsm.transmit_eth(&eth_frame, 4_250, &mut ok_sink)
            .expect("primary Rate11mL should succeed");
        assert_eq!(ok_sink.call_count, 1);
        assert_eq!(ok_sink.calls[0].0, WifiPhyRate::Rate11mL);
        assert_eq!(fsm.data_tx_counts(), (1, 1));

        // TxDrainFailed on Rate11mL must not retry at Rate11mS or Rate6m.
        let mut drain_sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxDrainFailed)),
            None,
            None,
            None,
        ]);
        let drain_res = fsm.transmit_eth(&eth_frame, 4_300, &mut drain_sink);
        assert_eq!(drain_res, Err(StaError::Hardware(LmacError::TxDrainFailed)));
        assert_eq!(drain_sink.call_count, 1);
        assert_eq!(drain_sink.calls[0].0, WifiPhyRate::Rate11mL);
        assert_eq!(fsm.data_tx_counts(), (1, 1));

        // TxDrainFailed on Rate11mS must not retry at Rate6m.
        let mut drain11s_sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxDrainFailed)),
            None,
            None,
        ]);
        let drain11s_res = fsm.transmit_eth(&eth_frame, 4_400, &mut drain11s_sink);
        assert_eq!(
            drain11s_res,
            Err(StaError::Hardware(LmacError::TxDrainFailed))
        );
        assert_eq!(drain11s_sink.call_count, 2);
        assert_eq!(drain11s_sink.calls[0].0, WifiPhyRate::Rate11mL);
        assert_eq!(drain11s_sink.calls[1].0, WifiPhyRate::Rate11mS);
        assert_eq!(fsm.data_tx_counts(), (1, 1));

        // PERF-040: LmacError::TxBusy backpressure on Rate11mL or Rate11mS must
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
        assert_eq!(busy_sink.calls[0].0, WifiPhyRate::Rate11mL);
        assert_eq!(fsm.data_tx_counts(), (1, 1));
        assert_eq!(fsm.rate_controller().current_data_rate(), rate_before);

        let mut busy11s_sink = RetryRecordingSink::new([
            Some(StaError::Hardware(LmacError::TxTimeout)),
            Some(StaError::Hardware(LmacError::TxBusy)),
            None,
            None,
        ]);
        let busy11s_res = fsm.transmit_eth(&eth_frame, 4_600, &mut busy11s_sink);
        assert_eq!(busy11s_res, Err(StaError::Hardware(LmacError::TxBusy)));
        assert_eq!(busy11s_sink.call_count, 2);
        assert_eq!(busy11s_sink.calls[0].0, WifiPhyRate::Rate11mL);
        assert_eq!(busy11s_sink.calls[1].0, WifiPhyRate::Rate11mS);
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
        fsm.ptk = Some(tk);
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
        assert!(!fsm.hw_ccmp_tx());
        fsm.state = StaState::Connected;
        fsm.ptk = Some([0x55u8; 16]);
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
                WifiPhyRate::Rate11mL,
                0x41,
                60
            )
        );
        assert_eq!(
            sink.calls[1],
            (
                TxCrypto::Hardware { key_slot: 4 },
                WifiPhyRate::Rate11mS,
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
        fsm.ptk = Some([0x42u8; 16]);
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
        assert_eq!(sink.count, 3);
        assert_eq!(
            &sink.rates[..sink.count],
            &[
                WifiPhyRate::Rate11mL,
                WifiPhyRate::Rate11mS,
                WifiPhyRate::Rate6m,
            ]
        );
        assert_eq!(sink.fc1_bytes[0] & 0x08, 0);
        assert_eq!(sink.fc1_bytes[1] & 0x08, 0x08);
        assert_eq!(sink.fc1_bytes[2] & 0x08, 0x08);
        assert_eq!(fsm.data_tx_counts(), (0, 0));
    }
}
