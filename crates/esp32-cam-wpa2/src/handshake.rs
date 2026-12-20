//! Pure-Rust STA WPA2 4-Way & Group Key Handshake State Machine.

use crate::crypto::aes::{aes_unwrap, omac1_aes_128, omac1_aes_128_vector, Aes128Key};
use crate::crypto::ccm::rc4_skip_checked;
use crate::crypto::hash::{
    ct_eq, hmac_md5_vector, hmac_sha1_vector, hmac_sha256_vector, hmac_sha384_vector,
    zeroize_bytes, zeroize_u32s,
};
use crate::ie::{
    gen_wpa_ie, parse_key_data_kdes, parse_wpa_or_rsn_ie, ParsedKeyData, WPA_CIPHER_AES_128_CMAC,
    WPA_CIPHER_AES_GMAC_128, WPA_CIPHER_AES_GMAC_256, WPA_CIPHER_CCMP, WPA_CIPHER_GCMP_256,
    WPA_CIPHER_TKIP, WPA_KEY_MGMT_FT_PSK, WPA_KEY_MGMT_FT_SAE, WPA_KEY_MGMT_IEEE8021X,
    WPA_KEY_MGMT_IEEE8021X_SHA256, WPA_KEY_MGMT_IEEE8021X_SUITE_B_192, WPA_KEY_MGMT_OWE,
    WPA_KEY_MGMT_PSK_SHA256, WPA_KEY_MGMT_SAE, WPA_KEY_MGMT_SAE_PK, WPA_PROTO_RSN, WPA_PROTO_WPA,
};
use crate::kdf::{pbkdf2_hmac_sha1, wpa_pmk_to_ptk, WPA2_PBKDF2_ITERS};

/// TKIP cipher algorithm identifier for driver installation.
pub const WIFI_WPA_ALG_TKIP: i32 = 2;
/// CCMP (AES-128-CCM) cipher algorithm identifier for driver installation.
pub const WIFI_WPA_ALG_CCMP: i32 = 3;
/// GCMP-256 (AES-256-GCM) cipher algorithm identifier for driver installation.
pub const WIFI_WPA_ALG_GCMP_256: i32 = 9;

/// Stack buffer wrapper that always volatile-zeroizes its contents on drop.
struct ZeroizeBuf<const N: usize>([u8; N]);

impl<const N: usize> ZeroizeBuf<N> {
    const fn new() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for ZeroizeBuf<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Pre-expanded CCMP-128 cipher key with cached AES-128 round-key schedule
/// to avoid per-packet [`Aes128Key::new`] key expansion in software fallback paths.
#[derive(Clone)]
pub struct InstalledCipherKey {
    raw: [u8; 16],
    expanded: Aes128Key,
}

impl InstalledCipherKey {
    /// Expands `raw` once and stores both the raw 128-bit key and its schedule.
    #[must_use]
    pub fn new(raw: &[u8; 16]) -> Self {
        Self {
            raw: *raw,
            expanded: Aes128Key::new(raw),
        }
    }

    /// Returns the raw 16-byte CCMP key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.raw
    }

    /// Returns the pre-expanded AES-128 key schedule.
    #[must_use]
    pub const fn expanded(&self) -> &Aes128Key {
        &self.expanded
    }

    /// Constant-time comparison against a raw 16-byte key.
    #[must_use]
    pub fn ct_eq_raw(&self, other: &[u8; 16]) -> bool {
        ct_eq(&self.raw, other)
    }
}

impl Drop for InstalledCipherKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.raw);
    }
}

impl core::fmt::Debug for InstalledCipherKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InstalledCipherKey")
            .field("raw", &"[REDACTED]")
            .finish()
    }
}

/// Handshake processing error classifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    InvalidFrame,
    InvalidKeyInfo,
    ReplayRollback,
    MicMismatch,
    IeMismatch,
    DecryptFailed,
    BadParam,
    NoPmk,
}

/// State of the STA WPA2 state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeState {
    Disconnected,
    Associating,
    FourWayM1Done,
    FourWayM3PendingTx,
    GroupRekeyPendingTx,
    Completed,
}

/// Parameters for atomic hardware key installation.
#[derive(Clone, Eq)]
pub struct PendingKeyInstall {
    pub install_ptk: bool,
    pub ptk_alg: i32,
    pub ptk_key: [u8; 32],
    pub ptk_key_len: usize,
    pub gtk: [u8; 32],
    pub gtk_len: usize,
    pub gtk_alg: i32,
    pub gtk_idx: u8,
    pub gtk_rsc: [u8; 6],
    pub igtk_idx: u16,
    pub igtk_pn: [u8; 6],
    pub igtk: [u8; 32],
    pub igtk_len: usize,
    pub has_igtk: bool,
    pub notify_auth_done: bool,
}

impl PendingKeyInstall {
    pub const fn empty() -> Self {
        Self {
            install_ptk: false,
            ptk_alg: 0,
            ptk_key: [0u8; 32],
            ptk_key_len: 0,
            gtk: [0u8; 32],
            gtk_len: 0,
            gtk_alg: 0,
            gtk_idx: 0,
            gtk_rsc: [0u8; 6],
            igtk_idx: 0,
            igtk_pn: [0u8; 6],
            igtk: [0u8; 32],
            igtk_len: 0,
            has_igtk: false,
            notify_auth_done: false,
        }
    }
}

impl Drop for PendingKeyInstall {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ptk_key);
        zeroize_bytes(&mut self.gtk);
        zeroize_bytes(&mut self.igtk);
    }
}

impl core::fmt::Debug for PendingKeyInstall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingKeyInstall")
            .field("install_ptk", &self.install_ptk)
            .field("ptk_alg", &self.ptk_alg)
            .field("ptk_key", &"[REDACTED]")
            .field("ptk_key_len", &self.ptk_key_len)
            .field("gtk", &"[REDACTED]")
            .field("gtk_len", &self.gtk_len)
            .field("gtk_alg", &self.gtk_alg)
            .field("gtk_idx", &self.gtk_idx)
            .field("gtk_rsc", &self.gtk_rsc)
            .field("igtk_idx", &self.igtk_idx)
            .field("igtk_pn", &self.igtk_pn)
            .field("igtk", &"[REDACTED]")
            .field("igtk_len", &self.igtk_len)
            .field("has_igtk", &self.has_igtk)
            .field("notify_auth_done", &self.notify_auth_done)
            .finish()
    }
}

impl PartialEq for PendingKeyInstall {
    fn eq(&self, other: &Self) -> bool {
        self.install_ptk == other.install_ptk
            && self.ptk_alg == other.ptk_alg
            && self.ptk_key_len == other.ptk_key_len
            && self.gtk_len == other.gtk_len
            && self.gtk_alg == other.gtk_alg
            && self.gtk_idx == other.gtk_idx
            && self.gtk_rsc == other.gtk_rsc
            && self.igtk_idx == other.igtk_idx
            && self.igtk_pn == other.igtk_pn
            && self.igtk_len == other.igtk_len
            && self.has_igtk == other.has_igtk
            && self.notify_auth_done == other.notify_auth_done
            && (ct_eq(&self.ptk_key, &other.ptk_key)
                & ct_eq(&self.gtk, &other.gtk)
                & ct_eq(&self.igtk, &other.igtk))
    }
}

/// EAPOL frame buffer for transmission (excluding 14B Ethernet header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EapolTxFrame {
    pub data: [u8; 384],
    pub len: usize,
}

impl EapolTxFrame {
    pub const fn new() -> Self {
        Self {
            data: [0u8; 384],
            len: 0,
        }
    }
}

impl Default for EapolTxFrame {
    fn default() -> Self {
        Self::new()
    }
}

/// Action to perform upon processing an incoming EAPOL frame.
// Rationale: In #![no_std] bare-metal firmware, EapolTxFrame is stored inline
// without heap allocation; stack frames remain bounded and statically sized.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxEapolAction {
    Ignore,
    SendFrame(EapolTxFrame),
    Deauth(u8),
}

/// Action resulting from an EAPOL transmission completion notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxDoneAction {
    None,
    TxFailed,
    InstallAndComplete(PendingKeyInstall),
}

#[derive(Clone, Eq)]
struct DerivedPtk {
    kck: [u8; 24],
    kck_len: usize,
    kek: [u8; 32],
    kek_len: usize,
    tk: [u8; 32],
    tk_len: usize,
    tx_mic: [u8; 8],
    rx_mic: [u8; 8],
}

impl DerivedPtk {
    const fn zeroed() -> Self {
        Self {
            kck: [0u8; 24],
            kck_len: 0,
            kek: [0u8; 32],
            kek_len: 0,
            tk: [0u8; 32],
            tk_len: 0,
            tx_mic: [0u8; 8],
            rx_mic: [0u8; 8],
        }
    }

    fn zeroize(&mut self) {
        zeroize_bytes(&mut self.kck);
        self.kck_len = 0;
        zeroize_bytes(&mut self.kek);
        self.kek_len = 0;
        zeroize_bytes(&mut self.tk);
        self.tk_len = 0;
        zeroize_bytes(&mut self.tx_mic);
        zeroize_bytes(&mut self.rx_mic);
    }

    fn kck_slice(&self) -> &[u8] {
        let len = self.kck_len.min(self.kck.len());
        &self.kck[..len]
    }

    fn kek_slice(&self) -> &[u8] {
        let len = self.kek_len.min(self.kek.len());
        &self.kek[..len]
    }
}

impl Drop for DerivedPtk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl core::fmt::Debug for DerivedPtk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerivedPtk")
            .field("kck", &"[REDACTED]")
            .field("kek", &"[REDACTED]")
            .field("tk", &"[REDACTED]")
            .finish()
    }
}

impl PartialEq for DerivedPtk {
    fn eq(&self, other: &Self) -> bool {
        self.kck_len == other.kck_len
            && self.kek_len == other.kek_len
            && self.tk_len == other.tk_len
            && (ct_eq(&self.kck, &other.kck)
                & ct_eq(&self.kek, &other.kek)
                & ct_eq(&self.tk, &other.tk)
                & ct_eq(&self.tx_mic, &other.tx_mic)
                & ct_eq(&self.rx_mic, &other.rx_mic))
    }
}

/// Station-side WPA/WPA2 4-Way & Group Key state machine.
pub struct WpaStaStateMachine {
    state: HandshakeState,
    own_addr: [u8; 6],
    bssid: [u8; 6],
    pmk: [u8; 48],
    pmk_len: usize,
    has_pmk: bool,
    proto: i32,
    pairwise_supp: u32,
    group_supp: u32,
    key_mgmt: u32,
    mgmt_group_supp: u32,
    rsn_caps: u16,
    ap_rsn_caps: u16,
    assoc_ie: [u8; 128],
    assoc_ie_len: usize,
    ap_ie: [u8; 128],
    ap_ie_len: usize,
    snonce: [u8; 32],
    snonce_renew: bool,
    tptk_anonce: [u8; 32],
    ptk_anonce: [u8; 32],
    tptk: DerivedPtk,
    tptk_set: bool,
    ptk: DerivedPtk,
    ptk_set: bool,
    ptk_installed: bool,
    installed_ptk: [u8; 32],
    installed_ptk_len: usize,
    gtk_installed: bool,
    installed_gtk: [u8; 32],
    installed_gtk_len: usize,
    installed_gtk_idx: u8,
    igtk_installed: bool,
    installed_igtk: [u8; 32],
    installed_igtk_len: usize,
    installed_igtk_idx: u16,
    replay_counter: [u8; 8],
    replay_set: bool,
    pending_install: Option<PendingKeyInstall>,
    pending_tptk_commit: bool,
}

impl WpaStaStateMachine {
    pub const fn new() -> Self {
        Self {
            state: HandshakeState::Disconnected,
            own_addr: [0u8; 6],
            bssid: [0u8; 6],
            pmk: [0u8; 48],
            pmk_len: 0,
            has_pmk: false,
            proto: 0,
            pairwise_supp: 0,
            group_supp: 0,
            key_mgmt: 0,
            mgmt_group_supp: 0,
            rsn_caps: 0,
            ap_rsn_caps: 0,
            assoc_ie: [0u8; 128],
            assoc_ie_len: 0,
            ap_ie: [0u8; 128],
            ap_ie_len: 0,
            snonce: [0u8; 32],
            snonce_renew: true,
            tptk_anonce: [0u8; 32],
            ptk_anonce: [0u8; 32],
            tptk: DerivedPtk::zeroed(),
            tptk_set: false,
            ptk: DerivedPtk::zeroed(),
            ptk_set: false,
            ptk_installed: false,
            installed_ptk: [0u8; 32],
            installed_ptk_len: 0,
            gtk_installed: false,
            installed_gtk: [0u8; 32],
            installed_gtk_len: 0,
            installed_gtk_idx: 0,
            igtk_installed: false,
            installed_igtk: [0u8; 32],
            installed_igtk_len: 0,
            installed_igtk_idx: 0,
            replay_counter: [0u8; 8],
            replay_set: false,
            pending_install: None,
            pending_tptk_commit: false,
        }
    }

    fn clear_ephemeral_secrets(&mut self) {
        zeroize_bytes(&mut self.snonce);
        zeroize_bytes(&mut self.tptk_anonce);
        zeroize_bytes(&mut self.ptk_anonce);
        self.tptk.zeroize();
        self.tptk_set = false;
        self.pending_tptk_commit = false;
        self.ptk.zeroize();
        self.ptk_set = false;
        zeroize_bytes(&mut self.installed_ptk);
        self.installed_ptk_len = 0;
        self.ptk_installed = false;
        zeroize_bytes(&mut self.installed_gtk);
        self.installed_gtk_len = 0;
        self.installed_gtk_idx = 0;
        self.gtk_installed = false;
        zeroize_bytes(&mut self.installed_igtk);
        self.installed_igtk_len = 0;
        self.installed_igtk_idx = 0;
        self.igtk_installed = false;
        zeroize_bytes(&mut self.replay_counter);
        self.replay_set = false;
        self.pending_install = None;
    }

    pub fn reset(&mut self) {
        self.state = HandshakeState::Disconnected;
        self.assoc_ie_len = 0;
        self.ap_ie_len = 0;
        self.ap_rsn_caps = 0;
        self.snonce_renew = true;
        self.clear_ephemeral_secrets();
        self.clear_pmk();
    }

    /// Returns the active 32-byte PMK if one is installed.
    #[must_use]
    pub fn pmk(&self) -> Option<&[u8; 32]> {
        if self.has_pmk && self.pmk_len >= 32 {
            self.pmk[..32].try_into().ok()
        } else {
            None
        }
    }

    /// Returns the active PMK slice (32 bytes, or 48 bytes for Suite-B-192) if installed.
    #[must_use]
    pub fn pmk_bytes(&self) -> Option<&[u8]> {
        if self.has_pmk && self.pmk_len <= self.pmk.len() {
            Some(&self.pmk[..self.pmk_len])
        } else {
            None
        }
    }

    /// Installs a freshly derived 32-byte PMK (e.g. from OWE ECDH or SAE).
    pub fn set_pmk(&mut self, pmk: &[u8; 32]) {
        zeroize_bytes(&mut self.pmk);
        self.pmk[..32].copy_from_slice(pmk);
        self.pmk_len = 32;
        self.has_pmk = true;
    }

    /// Installs a freshly derived 48-byte PMK (for WPA3-Enterprise Suite-B-192).
    pub fn set_pmk_48(&mut self, pmk: &[u8; 48]) {
        self.pmk.copy_from_slice(pmk);
        self.pmk_len = 48;
        self.has_pmk = true;
    }

    pub fn set_cached_pmk(&mut self, pmk: &[u8; 32]) {
        self.set_pmk(pmk);
    }

    pub fn clear_pmk(&mut self) {
        zeroize_bytes(&mut self.pmk);
        self.pmk_len = 0;
        self.has_pmk = false;
    }

    /// Returns the installed IGTK slice (16 or 32 bytes) if an IGTK has been installed.
    pub fn igtk(&self) -> Option<&[u8]> {
        if self.igtk_installed && self.installed_igtk_len <= self.installed_igtk.len() {
            Some(&self.installed_igtk[..self.installed_igtk_len])
        } else {
            None
        }
    }

    /// Returns the installed IGTK key ID if an IGTK has been installed.
    pub fn igtk_key_id(&self) -> Option<u16> {
        if self.igtk_installed {
            Some(self.installed_igtk_idx)
        } else {
            None
        }
    }

    /// Installs an IGTK (16 or 32 bytes) and its key ID for 802.11w PMF BIP verification.
    pub fn install_igtk(&mut self, key_id: u16, igtk: &[u8]) {
        if igtk.len() != 16 && igtk.len() != 32 {
            return;
        }
        zeroize_bytes(&mut self.installed_igtk);
        self.installed_igtk[..igtk.len()].copy_from_slice(igtk);
        self.installed_igtk_len = igtk.len();
        self.installed_igtk_idx = key_id;
        self.igtk_installed = true;
    }

    pub fn on_connected(&mut self) {
        self.state = HandshakeState::Completed;
        self.snonce_renew = true;
    }

    pub fn on_disconnected(&mut self) {
        self.reset();
    }

    pub fn in_4way_handshake(&self) -> bool {
        matches!(
            self.state,
            HandshakeState::Associating
                | HandshakeState::FourWayM1Done
                | HandshakeState::FourWayM3PendingTx
        )
    }

    fn expected_d_type(&self) -> Result<u8, HandshakeError> {
        match self.proto {
            WPA_PROTO_RSN => Ok(2),
            WPA_PROTO_WPA => Ok(254),
            _ => Err(HandshakeError::BadParam),
        }
    }

    fn expected_kver(&self) -> Result<u16, HandshakeError> {
        if (self.key_mgmt
            & (WPA_KEY_MGMT_SAE
                | WPA_KEY_MGMT_FT_SAE
                | WPA_KEY_MGMT_OWE
                | WPA_KEY_MGMT_SAE_PK
                | WPA_KEY_MGMT_IEEE8021X_SUITE_B_192))
            != 0
        {
            Ok(0)
        } else if (self.key_mgmt
            & (WPA_KEY_MGMT_PSK_SHA256 | WPA_KEY_MGMT_IEEE8021X_SHA256 | WPA_KEY_MGMT_FT_PSK))
            != 0
        {
            Ok(3)
        } else if self.pairwise_supp == WPA_CIPHER_TKIP {
            Ok(1)
        } else {
            Ok(2)
        }
    }

    /// Returns `true` when 802.11w Protected Management Frames are negotiated.
    pub fn pmf_active(&self) -> bool {
        self.proto == WPA_PROTO_RSN
            && ((self.rsn_caps & 0x0040) != 0
                || ((self.rsn_caps & 0x0080) != 0 && (self.ap_rsn_caps & 0x0080) != 0))
    }

    /// Returns `true` when SHA-256 KDF is used for PTK derivation per negotiated AKM.
    pub fn uses_sha256_kdf(&self) -> bool {
        (self.key_mgmt
            & (WPA_KEY_MGMT_PSK_SHA256
                | WPA_KEY_MGMT_IEEE8021X_SHA256
                | WPA_KEY_MGMT_FT_PSK
                | WPA_KEY_MGMT_SAE
                | WPA_KEY_MGMT_FT_SAE
                | WPA_KEY_MGMT_OWE
                | WPA_KEY_MGMT_SAE_PK))
            != 0
    }

    /// Returns `true` when SHA-384 KDF is used for PTK derivation (Suite-B-192).
    #[must_use]
    pub fn uses_sha384_kdf(&self) -> bool {
        (self.key_mgmt & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0
    }

    /// Synchronizes supplicant session state after an 802.11r FT roam completes.
    #[allow(clippy::too_many_arguments)]
    pub fn on_ft_roam_completed(
        &mut self,
        target_bssid: [u8; 6],
        key_mgmt: u32,
        target_rsn_ie: Option<&[u8]>,
        rsn_caps: u16,
        kck: &[u8; 16],
        kek: &[u8; 16],
        tk: &[u8; 16],
        gtk: Option<(u8, &[u8])>,
        igtk: Option<(u16, &[u8])>,
    ) -> Result<(), HandshakeError> {
        let parsed_rsn = match target_rsn_ie {
            Some(rie) => {
                if rie.len() > self.ap_ie.len() {
                    return Err(HandshakeError::BadParam);
                }
                let parsed = parse_wpa_or_rsn_ie(rie).map_err(|_| HandshakeError::BadParam)?;
                Some((rie, parsed))
            }
            None => None,
        };

        self.clear_ephemeral_secrets();
        self.bssid = target_bssid;
        self.proto = WPA_PROTO_RSN;
        self.pairwise_supp = WPA_CIPHER_CCMP;
        if self.group_supp == 0 {
            self.group_supp = WPA_CIPHER_CCMP;
        }
        self.key_mgmt = key_mgmt;
        self.rsn_caps = rsn_caps;
        self.ap_ie.fill(0);
        self.ap_ie_len = 0;
        self.ap_rsn_caps = 0;
        if let Some((rie, parsed)) = parsed_rsn {
            self.ap_ie[..rie.len()].copy_from_slice(rie);
            self.ap_ie_len = rie.len();
            self.ap_rsn_caps = parsed.capabilities;
            if parsed.group_cipher != 0 {
                self.group_supp = parsed.group_cipher;
            }
            if parsed.mgmt_group_cipher != 0 {
                self.mgmt_group_supp = parsed.mgmt_group_cipher;
            }
        }
        self.ptk.kck[..16].copy_from_slice(kck);
        self.ptk.kck_len = 16;
        self.ptk.kek[..16].copy_from_slice(kek);
        self.ptk.kek_len = 16;
        self.ptk.tk[..16].copy_from_slice(tk);
        self.ptk.tk_len = 16;
        self.ptk_set = true;
        self.installed_ptk[..16].copy_from_slice(tk);
        self.installed_ptk_len = 16;
        self.ptk_installed = true;
        if let Some((gtk_idx, gtk_key)) = gtk {
            if !gtk_key.is_empty() && gtk_key.len() <= self.installed_gtk.len() {
                self.installed_gtk[..gtk_key.len()].copy_from_slice(gtk_key);
                self.installed_gtk_len = gtk_key.len();
                self.installed_gtk_idx = gtk_idx & 0x03;
                self.gtk_installed = true;
            }
        }
        if let Some((igtk_idx, igtk_key)) = igtk {
            if igtk_key.len() == 16 || igtk_key.len() == 32 {
                self.installed_igtk[..igtk_key.len()].copy_from_slice(igtk_key);
                self.installed_igtk_len = igtk_key.len();
                self.installed_igtk_idx = igtk_idx;
                self.igtk_installed = true;
            }
        }
        self.snonce_renew = true;
        self.state = HandshakeState::Completed;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_connect(
        &mut self,
        own_addr: [u8; 6],
        bssid: [u8; 6],
        ssid: &[u8],
        passphrase_or_psk: &[u8],
        ap_ie_bytes: &[u8],
        proto: i32,
        pairwise_supp: u32,
        group_supp: u32,
        key_mgmt: u32,
        mgmt_group_supp: u32,
        rsn_caps: u16,
    ) -> Result<([u8; 128], usize), HandshakeError> {
        // Validate AP IE first before spending time on PBKDF2.
        if ap_ie_bytes.is_empty() || ap_ie_bytes.len() > self.ap_ie.len() {
            return Err(HandshakeError::BadParam);
        }
        let ap_parsed = parse_wpa_or_rsn_ie(ap_ie_bytes).map_err(|_| HandshakeError::BadParam)?;
        if ap_parsed.proto != proto {
            return Err(HandshakeError::BadParam);
        }
        let ap_mfpr = (ap_parsed.capabilities & 0x0040) != 0;
        let ap_mfpc = (ap_parsed.capabilities & 0x0080) != 0;
        let sta_mfpr = (rsn_caps & 0x0040) != 0;
        let sta_mfpc = (rsn_caps & 0x0080) != 0;
        if ((ap_mfpr || sta_mfpr) && !ap_mfpc) || (ap_mfpr && !sta_mfpc) {
            return Err(HandshakeError::BadParam);
        }

        // Derive/decode PMK directly into a local zeroizing buffer before committing.
        let mut new_pmk = ZeroizeBuf::<32>::new();
        let has_new_pmk = derive_or_decode_pmk(ssid, passphrase_or_psk, &mut new_pmk.0)?;
        let pmk_opt = if has_new_pmk { Some(&new_pmk.0) } else { None };
        self.start_connect_with_pmk(
            own_addr,
            bssid,
            pmk_opt,
            ap_ie_bytes,
            proto,
            pairwise_supp,
            group_supp,
            key_mgmt,
            mgmt_group_supp,
            rsn_caps,
        )
    }

    /// Starts a connection using an already-derived/decoded PMK (or `None` to
    /// reuse a previously cached PMK), allowing callers holding spinlocks or
    /// interrupt masks to run PBKDF2 outside the critical section.
    #[allow(clippy::too_many_arguments)]
    pub fn start_connect_with_pmk(
        &mut self,
        own_addr: [u8; 6],
        bssid: [u8; 6],
        pmk: Option<&[u8; 32]>,
        ap_ie_bytes: &[u8],
        proto: i32,
        pairwise_supp: u32,
        group_supp: u32,
        key_mgmt: u32,
        mgmt_group_supp: u32,
        rsn_caps: u16,
    ) -> Result<([u8; 128], usize), HandshakeError> {
        // Validate AP IE first: reject empty, oversized, or protocol-mismatched AP IE.
        if ap_ie_bytes.is_empty() || ap_ie_bytes.len() > self.ap_ie.len() {
            return Err(HandshakeError::BadParam);
        }
        let ap_parsed = parse_wpa_or_rsn_ie(ap_ie_bytes).map_err(|_| HandshakeError::BadParam)?;
        if ap_parsed.proto != proto {
            return Err(HandshakeError::BadParam);
        }
        let ap_mfpr = (ap_parsed.capabilities & 0x0040) != 0;
        let ap_mfpc = (ap_parsed.capabilities & 0x0080) != 0;
        let sta_mfpr = (rsn_caps & 0x0040) != 0;
        let sta_mfpc = (rsn_caps & 0x0080) != 0;
        if ((ap_mfpr || sta_mfpr) && !ap_mfpc) || (ap_mfpr && !sta_mfpc) {
            return Err(HandshakeError::BadParam);
        }

        // Validate STA AssocReq IE generation before mutating self.
        let mut abuf = [0u8; 128];
        let alen = gen_wpa_ie(
            proto,
            pairwise_supp,
            group_supp,
            key_mgmt,
            rsn_caps,
            mgmt_group_supp,
            &mut abuf,
        )
        .map_err(|_| HandshakeError::BadParam)?;

        let allows_deferred_pmk = matches!(
            key_mgmt,
            WPA_KEY_MGMT_OWE
                | WPA_KEY_MGMT_IEEE8021X
                | WPA_KEY_MGMT_IEEE8021X_SHA256
                | WPA_KEY_MGMT_IEEE8021X_SUITE_B_192
        );
        if pmk.is_none() && !self.has_pmk && !allows_deferred_pmk {
            return Err(HandshakeError::BadParam);
        }

        // All validation passed; clear stale per-connection state and commit.
        self.clear_ephemeral_secrets();
        if let Some(new_pmk) = pmk {
            self.set_pmk(new_pmk);
        } else if allows_deferred_pmk {
            self.clear_pmk();
        }
        self.ap_ie.fill(0);
        self.ap_ie[..ap_ie_bytes.len()].copy_from_slice(ap_ie_bytes);
        self.ap_ie_len = ap_ie_bytes.len();
        self.ap_rsn_caps = ap_parsed.capabilities;
        self.assoc_ie = abuf;
        self.assoc_ie_len = alen;
        self.own_addr = own_addr;
        self.bssid = bssid;
        self.proto = proto;
        self.pairwise_supp = pairwise_supp;
        self.group_supp = group_supp;
        self.key_mgmt = key_mgmt;
        self.mgmt_group_supp = mgmt_group_supp;
        self.rsn_caps = rsn_caps;
        self.state = HandshakeState::Associating;
        self.snonce_renew = true;
        Ok((abuf, alen))
    }

    pub fn on_rx_eapol(
        &mut self,
        src: &[u8; 6],
        eapol: &[u8],
        snonce_rand: &[u8; 32],
    ) -> Result<RxEapolAction, HandshakeError> {
        if self.state == HandshakeState::Disconnected {
            return Err(HandshakeError::InvalidKeyInfo);
        }
        if src != &self.bssid {
            return Ok(RxEapolAction::Ignore);
        }
        if eapol.len() < 4 || (eapol[0] != 1 && eapol[0] != 2) || eapol[1] != 3 {
            return Err(HandshakeError::InvalidFrame);
        }
        let blen = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
        let mic_len = mic_len_for_akm(self.key_mgmt);
        let min_blen = 79 + mic_len;
        if eapol.len() < 4 + blen || blen < min_blen {
            return Err(HandshakeError::InvalidFrame);
        }
        let frame = &eapol[..4 + blen];
        let d_type = frame[4];
        if d_type != self.expected_d_type()? {
            return Err(HandshakeError::InvalidFrame);
        }
        let ki = u16::from_be_bytes([frame[5], frame[6]]);
        let kver = ki & 0x0007;
        let pair = (ki & 0x0008) != 0;
        let install = (ki & 0x0040) != 0;
        let ack = (ki & 0x0080) != 0;
        let mic = (ki & 0x0100) != 0;
        let sec = (ki & 0x0200) != 0;
        let err_bit = (ki & 0x0400) != 0;
        let req_bit = (ki & 0x0800) != 0;
        let enc = (ki & 0x1000) != 0;
        let smk = (ki & 0x2000) != 0;

        if kver != self.expected_kver()? || err_bit || req_bit || smk {
            return Err(HandshakeError::InvalidKeyInfo);
        }

        let mut rep = [0u8; 8];
        rep.copy_from_slice(&frame[9..17]);
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&frame[17..49]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&frame[49..65]);
        let mut rsc = [0u8; 8];
        rsc.copy_from_slice(&frame[65..73]);
        let mic_end = 81 + mic_len;
        let rx_mic = &frame[81..mic_end];
        let kd_start = mic_end + 2;
        let kdlen = u16::from_be_bytes([frame[mic_end], frame[mic_end + 1]]) as usize;
        if kd_start + kdlen > frame.len() {
            return Err(HandshakeError::InvalidFrame);
        }
        let kd = &frame[kd_start..kd_start + kdlen];
        if self.replay_set && rep <= self.replay_counter {
            return Err(HandshakeError::ReplayRollback);
        }

        if pair && ack && !mic {
            // 4-Way Handshake Message 1 (unauthenticated).
            if install || sec || enc {
                return Err(HandshakeError::InvalidKeyInfo);
            }
            if !self.has_pmk {
                return Err(HandshakeError::NoPmk);
            }
            if self.snonce_renew {
                self.snonce = *snonce_rand;
                self.snonce_renew = false;
            }
            self.tptk_anonce = nonce;
            let sha256 = self.uses_sha256_kdf();
            self.tptk.zeroize();
            self.tptk = derive_ptk_for_akm(
                &self.pmk[..self.pmk_len],
                b"Pairwise key expansion",
                (&self.own_addr, &self.bssid),
                (&self.snonce, &self.tptk_anonce),
                self.key_mgmt,
                sha256,
            )?;
            self.tptk_set = true;
            // Never mutate replay_counter / replay_set on unauthenticated M1.
            let m2_ki = (kver & 0x07) | 0x0108;
            let kl = if d_type == 2 {
                0
            } else if self.pairwise_supp == WPA_CIPHER_TKIP {
                32
            } else {
                0
            };
            let m2 = build_eapol(
                d_type,
                m2_ki,
                self.key_mgmt,
                kl,
                rep,
                self.snonce,
                &self.assoc_ie[..self.assoc_ie_len],
                self.tptk.kck_slice(),
            )?;
            // Never downgrade Completed (or pending TX) on unauthenticated M1.
            if self.state == HandshakeState::Associating {
                self.state = HandshakeState::FourWayM1Done;
            }
            Ok(RxEapolAction::SendFrame(m2))
        } else if pair && ack && mic {
            // 4-Way Handshake Message 3.
            if !install {
                return Err(HandshakeError::InvalidKeyInfo);
            }
            if self.proto == WPA_PROTO_RSN && (!enc || !sec || kd.is_empty()) {
                return Err(HandshakeError::InvalidKeyInfo);
            }
            if !self.tptk_set && !self.ptk_set {
                return Err(HandshakeError::BadParam);
            }
            let tptk_verified = self.tptk_set
                && verify_mic(frame, kver, self.key_mgmt, self.tptk.kck_slice(), rx_mic)?;
            let ptk_verified = !tptk_verified
                && self.ptk_set
                && verify_mic(frame, kver, self.key_mgmt, self.ptk.kck_slice(), rx_mic)?;
            if !tptk_verified && !ptk_verified {
                return Err(HandshakeError::MicMismatch);
            }
            let expected_anonce = if tptk_verified {
                &self.tptk_anonce
            } else {
                &self.ptk_anonce
            };
            if !ct_eq(&nonce, expected_anonce) {
                return Err(HandshakeError::BadParam);
            }
            // KRACK guard: reject M3 in Completed unless a fresh M1 derived
            // a distinct tptk.
            if self.state == HandshakeState::Completed && !tptk_verified {
                return Err(HandshakeError::InvalidKeyInfo);
            }

            let active_kek = if tptk_verified {
                self.tptk.kek_slice()
            } else {
                self.ptk.kek_slice()
            };
            let mut pbuf = ZeroizeBuf::<256>::new();
            let pslice = if enc && !kd.is_empty() {
                let plen = decrypt_kd(kver, active_kek, &iv, kd, &mut pbuf.0)?;
                &pbuf.0[..plen]
            } else {
                kd
            };
            let pk = parse_key_data_kdes(pslice).map_err(|_| HandshakeError::InvalidFrame)?;
            let exp = &self.ap_ie[..self.ap_ie_len];
            let ie_ok = if self.proto == WPA_PROTO_RSN {
                pk.rsn_ie == Some(exp)
            } else {
                pk.wpa_ie == Some(exp)
            };
            if !ie_ok {
                return Err(HandshakeError::IeMismatch);
            }

            let active_ptk = if tptk_verified { &self.tptk } else { &self.ptk };
            let mut pi = PendingKeyInstall::empty();
            pi.install_ptk = true;
            pi.notify_auth_done = true;
            if self.pairwise_supp == WPA_CIPHER_TKIP {
                pi.ptk_alg = WIFI_WPA_ALG_TKIP;
                pi.ptk_key_len = 32;
                pi.ptk_key[..16].copy_from_slice(&active_ptk.tk[..16]);
                pi.ptk_key[16..24].copy_from_slice(&active_ptk.tx_mic);
                pi.ptk_key[24..32].copy_from_slice(&active_ptk.rx_mic);
            } else if self.pairwise_supp == WPA_CIPHER_GCMP_256 {
                if active_ptk.tk_len < 32 {
                    return Err(HandshakeError::BadParam);
                }
                pi.ptk_alg = WIFI_WPA_ALG_GCMP_256;
                pi.ptk_key_len = 32;
                pi.ptk_key[..32].copy_from_slice(&active_ptk.tk[..32]);
            } else {
                pi.ptk_alg = WIFI_WPA_ALG_CCMP;
                pi.ptk_key_len = 16;
                pi.ptk_key[..16].copy_from_slice(&active_ptk.tk[..16]);
            }

            let same_ptk = self.ptk_installed
                && self.installed_ptk_len == pi.ptk_key_len
                && ct_eq(
                    &self.installed_ptk[..pi.ptk_key_len],
                    &pi.ptk_key[..pi.ptk_key_len],
                );
            if self.state == HandshakeState::Completed && same_ptk {
                return Err(HandshakeError::InvalidKeyInfo);
            }
            if same_ptk {
                pi.install_ptk = false;
                zeroize_bytes(&mut pi.ptk_key);
                pi.ptk_key_len = 0;
            }

            if self.proto == WPA_PROTO_RSN {
                populate_gtk(
                    &mut pi,
                    &pk,
                    &rsc,
                    self.group_supp,
                    self.mgmt_group_supp,
                    self.pmf_active(),
                    true,
                )?;
            }
            self.strip_already_installed_group_keys(&mut pi);

            self.replay_counter = rep;
            self.replay_set = true;

            let m4_ki = (kver & 0x07) | 0x0108 | if sec { 0x0200 } else { 0 };
            let m4 = build_eapol(
                d_type,
                m4_ki,
                self.key_mgmt,
                0,
                rep,
                [0u8; 32],
                &[],
                active_ptk.kck_slice(),
            )?;
            if pi.install_ptk || pi.gtk_len > 0 || pi.has_igtk || !self.ptk_installed {
                self.pending_install = Some(pi);
                self.pending_tptk_commit = tptk_verified;
                self.state = HandshakeState::FourWayM3PendingTx;
            }
            Ok(RxEapolAction::SendFrame(m4))
        } else if !pair && ack && mic && sec {
            // Group Key Handshake Message 1.
            if install {
                return Err(HandshakeError::InvalidKeyInfo);
            }
            if !self.ptk_set
                || !matches!(
                    self.state,
                    HandshakeState::Completed | HandshakeState::GroupRekeyPendingTx
                )
            {
                return Err(HandshakeError::BadParam);
            }
            if self.proto == WPA_PROTO_RSN && !enc {
                return Err(HandshakeError::InvalidKeyInfo);
            }
            if kd.is_empty() {
                return Err(HandshakeError::InvalidFrame);
            }
            if !verify_mic(frame, kver, self.key_mgmt, self.ptk.kck_slice(), rx_mic)? {
                return Err(HandshakeError::MicMismatch);
            }
            let mut pbuf = ZeroizeBuf::<256>::new();
            let plen = decrypt_kd(kver, self.ptk.kek_slice(), &iv, kd, &mut pbuf.0)?;
            let pslice = &pbuf.0[..plen];

            let mut pi = PendingKeyInstall::empty();
            pi.notify_auth_done = true;
            if self.proto == WPA_PROTO_RSN {
                let pk = parse_key_data_kdes(pslice).map_err(|_| HandshakeError::InvalidFrame)?;
                populate_gtk(
                    &mut pi,
                    &pk,
                    &rsc,
                    self.group_supp,
                    self.mgmt_group_supp,
                    false,
                    true,
                )?;
            } else {
                populate_wpa1_gtk(&mut pi, pslice, ki, &rsc, self.group_supp)?;
            }
            self.strip_already_installed_group_keys(&mut pi);

            self.replay_counter = rep;
            self.replay_set = true;
            let gm2_ki = (kver & 0x07)
                | 0x0300
                | if self.proto == WPA_PROTO_WPA {
                    ki & 0x30
                } else {
                    0
                };
            let gm2 = build_eapol(
                d_type,
                gm2_ki,
                self.key_mgmt,
                0,
                rep,
                [0u8; 32],
                &[],
                self.ptk.kck_slice(),
            )?;
            if pi.gtk_len > 0 || pi.has_igtk {
                self.pending_install = Some(pi);
                self.state = HandshakeState::GroupRekeyPendingTx;
            } else {
                self.pending_install = None;
                self.state = HandshakeState::Completed;
            }
            Ok(RxEapolAction::SendFrame(gm2))
        } else {
            Err(HandshakeError::InvalidKeyInfo)
        }
    }

    fn strip_already_installed_group_keys(&self, pi: &mut PendingKeyInstall) {
        if pi.gtk_len > 0
            && self.gtk_installed
            && self.installed_gtk_idx == pi.gtk_idx
            && self.installed_gtk_len == pi.gtk_len
            && ct_eq(&self.installed_gtk[..pi.gtk_len], &pi.gtk[..pi.gtk_len])
        {
            zeroize_bytes(&mut pi.gtk);
            pi.gtk_len = 0;
        }
        if pi.has_igtk
            && self.igtk_installed
            && self.installed_igtk_idx == pi.igtk_idx
            && self.installed_igtk_len == pi.igtk_len
            && ct_eq(&self.installed_igtk[..pi.igtk_len], &pi.igtk[..pi.igtk_len])
        {
            zeroize_bytes(&mut pi.igtk);
            pi.igtk_len = 0;
            pi.has_igtk = false;
        }
    }

    pub fn on_eapol_tx_complete(&mut self, tx_failure: bool) -> TxDoneAction {
        if !matches!(
            self.state,
            HandshakeState::FourWayM3PendingTx | HandshakeState::GroupRekeyPendingTx
        ) {
            return TxDoneAction::None;
        }
        if tx_failure {
            self.pending_install = None;
            self.pending_tptk_commit = false;
            self.state = match self.state {
                HandshakeState::FourWayM3PendingTx => {
                    if self.ptk_installed {
                        HandshakeState::Completed
                    } else {
                        HandshakeState::FourWayM1Done
                    }
                }
                HandshakeState::GroupRekeyPendingTx => HandshakeState::Completed,
                other => other,
            };
            TxDoneAction::TxFailed
        } else if let Some(pi) = self.pending_install.take() {
            if self.pending_tptk_commit {
                core::mem::swap(&mut self.ptk, &mut self.tptk);
                self.ptk_set = true;
                self.ptk_anonce = self.tptk_anonce;
                self.tptk.zeroize();
                self.tptk_set = false;
                zeroize_bytes(&mut self.tptk_anonce);
                self.pending_tptk_commit = false;
            }
            if pi.install_ptk {
                self.installed_ptk.copy_from_slice(&pi.ptk_key);
                self.installed_ptk_len = pi.ptk_key_len;
                self.ptk_installed = true;
            }
            if pi.gtk_len > 0 {
                self.installed_gtk.copy_from_slice(&pi.gtk);
                self.installed_gtk_len = pi.gtk_len;
                self.installed_gtk_idx = pi.gtk_idx;
                self.gtk_installed = true;
            }
            if pi.has_igtk {
                self.installed_igtk.copy_from_slice(&pi.igtk);
                self.installed_igtk_len = pi.igtk_len;
                self.installed_igtk_idx = pi.igtk_idx;
                self.igtk_installed = true;
            }
            self.state = HandshakeState::Completed;
            self.snonce_renew = true;
            TxDoneAction::InstallAndComplete(pi)
        } else {
            self.state = HandshakeState::Completed;
            TxDoneAction::None
        }
    }
}

impl Drop for WpaStaStateMachine {
    fn drop(&mut self) {
        self.clear_pmk();
        self.clear_ephemeral_secrets();
    }
}

impl Default for WpaStaStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

fn sha384_prf(key: &[u8], label: &[u8], data: &[u8], buf: &mut [u8]) -> Result<(), HandshakeError> {
    let buf_bits = buf
        .len()
        .checked_mul(8)
        .and_then(|bits| u16::try_from(bits).ok())
        .ok_or(HandshakeError::BadParam)?;
    let len_bytes = buf_bits.to_le_bytes();
    let mut counter = 1u16;
    let mut pos = 0usize;

    while pos < buf.len() {
        let c_bytes = counter.to_le_bytes();
        let mut hash = hmac_sha384_vector(key, &[&c_bytes, label, data, &len_bytes]);
        let chunk = (buf.len() - pos).min(48);
        buf[pos..pos + chunk].copy_from_slice(&hash[..chunk]);
        zeroize_bytes(&mut hash);
        pos += chunk;
        if pos < buf.len() {
            counter = counter.checked_add(1).ok_or(HandshakeError::BadParam)?;
        }
    }
    Ok(())
}

fn derive_ptk_for_akm(
    pmk: &[u8],
    label: &[u8],
    (addr1, addr2): (&[u8; 6], &[u8; 6]),
    (nonce1, nonce2): (&[u8; 32], &[u8; 32]),
    key_mgmt: u32,
    use_sha256: bool,
) -> Result<DerivedPtk, HandshakeError> {
    if (key_mgmt & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0 {
        if pmk.len() != 48 {
            return Err(HandshakeError::NoPmk);
        }
        let (min_addr, max_addr) = if addr1 < addr2 {
            (addr1, addr2)
        } else {
            (addr2, addr1)
        };
        let (min_nonce, max_nonce) = if nonce1 < nonce2 {
            (nonce1, nonce2)
        } else {
            (nonce2, nonce1)
        };
        let mut data = ZeroizeBuf::<76>::new();
        data.0[0..6].copy_from_slice(min_addr);
        data.0[6..12].copy_from_slice(max_addr);
        data.0[12..44].copy_from_slice(min_nonce);
        data.0[44..76].copy_from_slice(max_nonce);

        let mut ptk_buf = ZeroizeBuf::<88>::new();
        sha384_prf(pmk, label, &data.0, &mut ptk_buf.0)?;

        let mut ptk = DerivedPtk::zeroed();
        ptk.kck.copy_from_slice(&ptk_buf.0[0..24]);
        ptk.kck_len = 24;
        ptk.kek.copy_from_slice(&ptk_buf.0[24..56]);
        ptk.kek_len = 32;
        ptk.tk.copy_from_slice(&ptk_buf.0[56..88]);
        ptk.tk_len = 32;
        Ok(ptk)
    } else {
        let pmk32: &[u8; 32] = pmk.try_into().map_err(|_| HandshakeError::NoPmk)?;
        let derived = wpa_pmk_to_ptk(pmk32, label, addr1, addr2, nonce1, nonce2, use_sha256);
        let mut ptk = DerivedPtk::zeroed();
        ptk.kck[..16].copy_from_slice(&derived.kck);
        ptk.kck_len = 16;
        ptk.kek[..16].copy_from_slice(&derived.kek);
        ptk.kek_len = 16;
        ptk.tk[..16].copy_from_slice(&derived.tk);
        ptk.tk_len = 16;
        ptk.tx_mic = derived.tx_mic;
        ptk.rx_mic = derived.rx_mic;
        Ok(ptk)
    }
}

const fn mic_len_for_akm(key_mgmt: u32) -> usize {
    if (key_mgmt & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0 {
        24
    } else {
        16
    }
}

fn compute_mic(
    kver: u16,
    key_mgmt: u32,
    kck: &[u8],
    frame: &[u8],
    out: &mut [u8],
) -> Result<usize, HandshakeError> {
    let mic_len = mic_len_for_akm(key_mgmt);
    if out.len() < mic_len {
        return Err(HandshakeError::BadParam);
    }
    match kver {
        0 => {
            if (key_mgmt & WPA_KEY_MGMT_IEEE8021X_SUITE_B_192) != 0 {
                let mut full = ZeroizeBuf::<48>::new();
                full.0 = hmac_sha384_vector(kck, &[frame]);
                out[..24].copy_from_slice(&full.0[..24]);
                Ok(24)
            } else if (key_mgmt & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE | WPA_KEY_MGMT_SAE_PK))
                != 0
            {
                let kck16: &[u8; 16] = kck.try_into().map_err(|_| HandshakeError::BadParam)?;
                out[..16].copy_from_slice(&omac1_aes_128(kck16, frame));
                Ok(16)
            } else {
                let mut full = ZeroizeBuf::<32>::new();
                full.0 = hmac_sha256_vector(kck, &[frame]);
                out[..16].copy_from_slice(&full.0[..16]);
                Ok(16)
            }
        }
        1 => {
            out[..16].copy_from_slice(&hmac_md5_vector(kck, &[frame]));
            Ok(16)
        }
        2 => {
            let mut full = ZeroizeBuf::<20>::new();
            full.0 = hmac_sha1_vector(kck, &[frame]);
            out[..16].copy_from_slice(&full.0[..16]);
            Ok(16)
        }
        3 => {
            let kck16: &[u8; 16] = kck.try_into().map_err(|_| HandshakeError::BadParam)?;
            out[..16].copy_from_slice(&omac1_aes_128(kck16, frame));
            Ok(16)
        }
        _ => Err(HandshakeError::InvalidKeyInfo),
    }
}

fn verify_mic(
    f: &[u8],
    kv: u16,
    key_mgmt: u32,
    kck: &[u8],
    rx: &[u8],
) -> Result<bool, HandshakeError> {
    let mic_len = mic_len_for_akm(key_mgmt);
    let mut z = ZeroizeBuf::<384>::new();
    if rx.len() != mic_len || f.len() > z.0.len() || 81 + mic_len > f.len() {
        return Err(HandshakeError::InvalidFrame);
    }
    z.0[..f.len()].copy_from_slice(f);
    z.0[81..81 + mic_len].fill(0);
    let mut expected = ZeroizeBuf::<24>::new();
    let _ = compute_mic(
        kv,
        key_mgmt,
        kck,
        &z.0[..f.len()],
        &mut expected.0[..mic_len],
    )?;
    Ok(ct_eq(&expected.0[..mic_len], rx))
}

#[allow(clippy::too_many_arguments)]
fn build_eapol(
    desc: u8,
    ki: u16,
    key_mgmt: u32,
    kl: u16,
    rep: [u8; 8],
    nonce: [u8; 32],
    kd: &[u8],
    kck: &[u8],
) -> Result<EapolTxFrame, HandshakeError> {
    let mic_len = mic_len_for_akm(key_mgmt);
    let blen = 79 + mic_len + kd.len();
    let total = 4 + blen;
    if total > 384 {
        return Err(HandshakeError::BadParam);
    }
    let mut tx = EapolTxFrame::new();
    tx.len = total;
    tx.data[0] = 1;
    tx.data[1] = 3;
    let (bl, ki_b, kl_b, kd_b) = (
        (blen as u16).to_be_bytes(),
        ki.to_be_bytes(),
        kl.to_be_bytes(),
        (kd.len() as u16).to_be_bytes(),
    );
    tx.data[2..4].copy_from_slice(&bl);
    tx.data[4] = desc;
    tx.data[5..7].copy_from_slice(&ki_b);
    tx.data[7..9].copy_from_slice(&kl_b);
    tx.data[9..17].copy_from_slice(&rep);
    tx.data[17..49].copy_from_slice(&nonce);
    let mic_end = 81 + mic_len;
    let kd_start = mic_end + 2;
    tx.data[mic_end..kd_start].copy_from_slice(&kd_b);
    if !kd.is_empty() {
        tx.data[kd_start..total].copy_from_slice(kd);
    }
    let mut mic = ZeroizeBuf::<24>::new();
    let _ = compute_mic(
        ki & 0x07,
        key_mgmt,
        kck,
        &tx.data[..total],
        &mut mic.0[..mic_len],
    )?;
    tx.data[81..mic_end].copy_from_slice(&mic.0[..mic_len]);
    Ok(tx)
}

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const AES_RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

struct Aes256DecKey {
    rk: [u32; 60],
}

impl Drop for Aes256DecKey {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.rk);
    }
}

impl Aes256DecKey {
    fn new(key: &[u8; 32]) -> Self {
        let mut rk = [0u32; 60];
        for i in 0..8 {
            rk[i] =
                u32::from_be_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        }
        for i in 8..60 {
            let mut t = rk[i - 1];
            if i % 8 == 0 {
                t = t.rotate_left(8);
                let b = t.to_be_bytes();
                t = u32::from_be_bytes([
                    AES_SBOX[usize::from(b[0])],
                    AES_SBOX[usize::from(b[1])],
                    AES_SBOX[usize::from(b[2])],
                    AES_SBOX[usize::from(b[3])],
                ]) ^ (u32::from(AES_RCON[(i / 8) - 1]) << 24);
            } else if i % 8 == 4 {
                let b = t.to_be_bytes();
                t = u32::from_be_bytes([
                    AES_SBOX[usize::from(b[0])],
                    AES_SBOX[usize::from(b[1])],
                    AES_SBOX[usize::from(b[2])],
                    AES_SBOX[usize::from(b[3])],
                ]);
            }
            rk[i] = rk[i - 8] ^ t;
        }
        Self { rk }
    }

    fn decrypt_block(&self, block: &[u8; 16], out: &mut [u8; 16]) {
        let mut s = *block;
        let add_rk = |state: &mut [u8; 16], round: usize| {
            let base = round * 4;
            for c in 0..4 {
                let k = self.rk[base + c].to_be_bytes();
                state[c * 4] ^= k[0];
                state[c * 4 + 1] ^= k[1];
                state[c * 4 + 2] ^= k[2];
                state[c * 4 + 3] ^= k[3];
            }
        };
        add_rk(&mut s, 14);
        for rnd in (1..14).rev() {
            s = [
                s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12],
                s[9], s[6], s[3],
            ];
            for b in s.iter_mut() {
                *b = AES_INV_SBOX[usize::from(*b)];
            }
            add_rk(&mut s, rnd);
            for c in 0..4 {
                let idx = c * 4;
                let (s0, s1, s2, s3) = (s[idx], s[idx + 1], s[idx + 2], s[idx + 3]);
                s[idx] =
                    gf256_mul(s0, 14) ^ gf256_mul(s1, 11) ^ gf256_mul(s2, 13) ^ gf256_mul(s3, 9);
                s[idx + 1] =
                    gf256_mul(s0, 9) ^ gf256_mul(s1, 14) ^ gf256_mul(s2, 11) ^ gf256_mul(s3, 13);
                s[idx + 2] =
                    gf256_mul(s0, 13) ^ gf256_mul(s1, 9) ^ gf256_mul(s2, 14) ^ gf256_mul(s3, 11);
                s[idx + 3] =
                    gf256_mul(s0, 11) ^ gf256_mul(s1, 13) ^ gf256_mul(s2, 9) ^ gf256_mul(s3, 14);
            }
        }
        s = [
            s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12],
            s[9], s[6], s[3],
        ];
        for b in s.iter_mut() {
            *b = AES_INV_SBOX[usize::from(*b)];
        }
        add_rk(&mut s, 0);
        *out = s;
        zeroize_bytes(&mut s);
    }
}

fn aes256_unwrap(
    kek: &[u8; 32],
    cipher: &[u8],
    plain_out: &mut [u8],
) -> Result<(), HandshakeError> {
    if !cipher.len().is_multiple_of(8) || cipher.len() < 16 || plain_out.len() != cipher.len() - 8 {
        return Err(HandshakeError::DecryptFailed);
    }
    let n = (cipher.len() / 8) - 1;
    let key_sched = Aes256DecKey::new(kek);
    let mut a = [0u8; 8];
    a.copy_from_slice(&cipher[..8]);
    plain_out.copy_from_slice(&cipher[8..]);
    let mut block = [0u8; 16];
    let mut dec = [0u8; 16];
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = (n * j + i) as u64;
            let a_val = u64::from_be_bytes(a) ^ t;
            block[..8].copy_from_slice(&a_val.to_be_bytes());
            block[8..].copy_from_slice(&plain_out[(i - 1) * 8..i * 8]);
            key_sched.decrypt_block(&block, &mut dec);
            a.copy_from_slice(&dec[..8]);
            plain_out[(i - 1) * 8..i * 8].copy_from_slice(&dec[8..16]);
        }
    }
    let valid = ct_eq(&a, &[0xa6; 8]);
    zeroize_bytes(&mut a);
    zeroize_bytes(&mut block);
    zeroize_bytes(&mut dec);
    if !valid {
        zeroize_bytes(plain_out);
        return Err(HandshakeError::DecryptFailed);
    }
    Ok(())
}

fn decrypt_kd(
    kv: u16,
    kek: &[u8],
    iv: &[u8; 16],
    kd: &[u8],
    out: &mut [u8; 256],
) -> Result<usize, HandshakeError> {
    if kv == 0 || kv == 2 || kv == 3 {
        if kd.len() < 16 || !kd.len().is_multiple_of(8) || kd.len() - 8 > out.len() {
            return Err(HandshakeError::DecryptFailed);
        }
        let l = kd.len() - 8;
        if kek.len() == 32 {
            let kek32: &[u8; 32] = kek.try_into().map_err(|_| HandshakeError::BadParam)?;
            aes256_unwrap(kek32, kd, &mut out[..l])?;
        } else if kek.len() == 16 {
            let kek16: &[u8; 16] = kek.try_into().map_err(|_| HandshakeError::BadParam)?;
            if aes_unwrap(kek16, kd, &mut out[..l]).is_err() {
                zeroize_bytes(&mut out[..l]);
                return Err(HandshakeError::DecryptFailed);
            }
        } else {
            return Err(HandshakeError::BadParam);
        }
        Ok(l)
    } else if kv == 1 {
        if kd.is_empty() || kd.len() > out.len() || kek.len() != 16 {
            return Err(HandshakeError::DecryptFailed);
        }
        let mut rc4_k = ZeroizeBuf::<32>::new();
        rc4_k.0[..16].copy_from_slice(iv);
        rc4_k.0[16..32].copy_from_slice(kek);
        out[..kd.len()].copy_from_slice(kd);
        if rc4_skip_checked(&rc4_k.0, 256, &mut out[..kd.len()]).is_err() {
            zeroize_bytes(&mut out[..kd.len()]);
            return Err(HandshakeError::DecryptFailed);
        }
        Ok(kd.len())
    } else {
        Err(HandshakeError::InvalidKeyInfo)
    }
}

fn expected_gtk_len_and_alg(group_supp: u32) -> (usize, i32) {
    if group_supp == WPA_CIPHER_TKIP {
        (32, WIFI_WPA_ALG_TKIP)
    } else if group_supp == WPA_CIPHER_GCMP_256 {
        (32, WIFI_WPA_ALG_GCMP_256)
    } else {
        (16, WIFI_WPA_ALG_CCMP)
    }
}

fn expected_igtk_len(mgmt_group_supp: u32) -> Result<usize, HandshakeError> {
    match mgmt_group_supp {
        WPA_CIPHER_AES_128_CMAC | WPA_CIPHER_AES_GMAC_128 => Ok(16),
        WPA_CIPHER_AES_GMAC_256 => Ok(32),
        _ => Err(HandshakeError::BadParam),
    }
}

fn swap_tkip_mic_halves(key: &mut [u8; 32]) {
    let mut mic_tx = ZeroizeBuf::<8>::new();
    mic_tx.0.copy_from_slice(&key[16..24]);
    key.copy_within(24..32, 16);
    key[24..32].copy_from_slice(&mic_tx.0);
}

fn populate_wpa1_gtk(
    pi: &mut PendingKeyInstall,
    gtk: &[u8],
    ki: u16,
    rsc: &[u8; 8],
    group_supp: u32,
) -> Result<(), HandshakeError> {
    let (exp_len, alg) = expected_gtk_len_and_alg(group_supp);
    if gtk.len() != exp_len {
        return Err(HandshakeError::BadParam);
    }
    pi.gtk[..exp_len].copy_from_slice(gtk);
    if exp_len == 32 {
        swap_tkip_mic_halves(&mut pi.gtk);
    }
    pi.gtk_len = exp_len;
    pi.gtk_idx = ((ki & 0x30) >> 4) as u8;
    pi.gtk_alg = alg;
    pi.gtk_rsc.copy_from_slice(&rsc[..6]);
    Ok(())
}

fn populate_gtk(
    pi: &mut PendingKeyInstall,
    pk: &ParsedKeyData,
    rsc: &[u8; 8],
    group_supp: u32,
    mgmt_group_supp: u32,
    require_igtk: bool,
    require_gtk: bool,
) -> Result<(), HandshakeError> {
    let (exp_gtk_len, gtk_alg) = expected_gtk_len_and_alg(group_supp);
    match pk.gtk {
        Some(gtk) => {
            if gtk.len() != exp_gtk_len {
                return Err(HandshakeError::BadParam);
            }
            pi.gtk[..exp_gtk_len].copy_from_slice(gtk);
            if gtk_alg == WIFI_WPA_ALG_TKIP {
                swap_tkip_mic_halves(&mut pi.gtk);
            }
            pi.gtk_len = exp_gtk_len;
            pi.gtk_idx = pk.gtk_key_id;
            pi.gtk_alg = gtk_alg;
            pi.gtk_rsc.copy_from_slice(&rsc[..6]);
        }
        None if require_gtk => return Err(HandshakeError::InvalidFrame),
        None => {}
    }

    match pk.igtk {
        Some(igtk) => {
            let exp_igtk_len = expected_igtk_len(mgmt_group_supp)?;
            if igtk.len() != exp_igtk_len {
                return Err(HandshakeError::BadParam);
            }
            pi.igtk[..exp_igtk_len].copy_from_slice(igtk);
            pi.igtk_len = exp_igtk_len;
            pi.igtk_idx = pk.igtk_key_id;
            pi.igtk_pn = pk.igtk_ipn;
            pi.has_igtk = true;
        }
        None if require_igtk => return Err(HandshakeError::InvalidFrame),
        None => {}
    }
    Ok(())
}

/// Derives a 32-byte PMK via PBKDF2-HMAC-SHA1 (8..=63 byte passphrase) or
/// decodes a 64-hex-digit PSK directly into `out`, zeroizing `out` on error.
///
/// Returns `Ok(true)` if a new PMK was written into `out`, or `Ok(false)` if
/// `passphrase_or_psk` is empty (signaling cached-PMK reuse).
pub fn derive_or_decode_pmk(
    ssid: &[u8],
    passphrase_or_psk: &[u8],
    out: &mut [u8; 32],
) -> Result<bool, HandshakeError> {
    if decode_hex_pmk(passphrase_or_psk, out) {
        Ok(true)
    } else if (8..=63).contains(&passphrase_or_psk.len()) {
        if pbkdf2_hmac_sha1(passphrase_or_psk, ssid, WPA2_PBKDF2_ITERS, out).is_err() {
            zeroize_bytes(out);
            return Err(HandshakeError::BadParam);
        }
        Ok(true)
    } else if passphrase_or_psk.is_empty() {
        Ok(false)
    } else {
        zeroize_bytes(out);
        Err(HandshakeError::BadParam)
    }
}

fn decode_hex_pmk(hex: &[u8], out: &mut [u8; 32]) -> bool {
    if hex.len() != 64 {
        return false;
    }
    for (i, byte) in out.iter_mut().enumerate() {
        let Some(hi) = hex_val(hex[i * 2]) else {
            zeroize_bytes(out);
            return false;
        };
        let Some(lo) = hex_val(hex[i * 2 + 1]) else {
            zeroize_bytes(out);
            return false;
        };
        *byte = (hi << 4) | lo;
    }
    true
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Verifies an IEEE 802.11w BIP-CMAC-128 Management MIC Information Element (MMIE).
///
/// Computes AES-128-CMAC (RFC 4493 / IEEE 802.11w Section 12.6.1.3) over the
/// 20-byte BIP AAD (`masked_fc || a1 || a2 || a3`) followed by `mgmt_body_with_mmie`
/// with the trailing 8-byte MIC field zeroed, and compares against the MMIE MIC
/// in constant time.
pub fn verify_bip_cmac_mmie(
    igtk: &[u8; 16],
    fc: [u8; 2],
    a1: [u8; 6],
    a2: [u8; 6],
    a3: [u8; 6],
    mgmt_body_with_mmie: &[u8],
) -> bool {
    const MMIE_ID: u8 = 76;
    const MMIE_PAYLOAD_LEN: usize = 16;
    const MMIE_TOTAL_LEN: usize = 2 + MMIE_PAYLOAD_LEN;
    const MMIE_MIC_LEN: usize = 8;

    if mgmt_body_with_mmie.len() < MMIE_TOTAL_LEN {
        return false;
    }
    let mmie_start = mgmt_body_with_mmie.len() - MMIE_TOTAL_LEN;
    let mmie = &mgmt_body_with_mmie[mmie_start..];
    if mmie[0] != MMIE_ID || mmie[1] as usize != MMIE_PAYLOAD_LEN {
        return false;
    }

    // IEEE 802.11-2020 Section 12.5.4.4.3: mask Retry (bit 11), PwrMgt (bit 12), MoreData (bit 13).
    let masked_fc = [fc[0], fc[1] & !(0x08 | 0x10 | 0x20)];
    let mic_offset = mgmt_body_with_mmie.len() - MMIE_MIC_LEN;
    let zero_mic = [0u8; MMIE_MIC_LEN];

    let computed = omac1_aes_128_vector(
        igtk,
        &[
            &masked_fc,
            &a1,
            &a2,
            &a3,
            &mgmt_body_with_mmie[..mic_offset],
            &zero_mic,
        ],
    );
    ct_eq(
        &computed[..MMIE_MIC_LEN],
        &mgmt_body_with_mmie[mic_offset..],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aes::aes_wrap;
    use crate::ie::{WPA_CIPHER_AES_128_CMAC, WPA_CIPHER_CCMP, WPA_KEY_MGMT_PSK};

    const BSSID: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const STA: [u8; 6] = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

    const AP_RSN_CCMP_IE: [u8; 22] = [
        0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
    ];

    fn test_passphrase() -> &'static [u8] {
        #[cfg(miri)]
        {
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }
        #[cfg(not(miri))]
        {
            b"12345678"
        }
    }

    fn setup_sm() -> WpaStaStateMachine {
        let mut sm = WpaStaStateMachine::new();
        let _ = sm
            .start_connect(
                STA,
                BSSID,
                b"test_ssid",
                test_passphrase(),
                &AP_RSN_CCMP_IE,
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                0,
                0,
            )
            .expect("start_connect should succeed");
        sm
    }

    fn make_frame_with_kd(
        d_type: u8,
        ki: u16,
        rep: [u8; 8],
        nonce: [u8; 32],
        iv: [u8; 16],
        kd: &[u8],
        kck: Option<&[u8; 16]>,
    ) -> ([u8; 256], usize) {
        let total = 99 + kd.len();
        let mut f = [0u8; 256];
        f[0] = 2;
        f[1] = 3;
        f[2..4].copy_from_slice(&((total - 4) as u16).to_be_bytes());
        f[4] = d_type;
        f[5..7].copy_from_slice(&ki.to_be_bytes());
        f[9..17].copy_from_slice(&rep);
        f[17..49].copy_from_slice(&nonce);
        f[49..65].copy_from_slice(&iv);
        f[97..99].copy_from_slice(&(kd.len() as u16).to_be_bytes());
        f[99..total].copy_from_slice(kd);
        if let Some(k) = kck {
            let mut mic = [0u8; 16];
            let _ = compute_mic(ki & 0x07, WPA_KEY_MGMT_SAE, k, &f[..total], &mut mic)
                .expect("compute_mic should succeed");
            f[81..97].copy_from_slice(&mic);
        }
        (f, total)
    }

    fn make_rsn_m3(
        rep: [u8; 8],
        anonce: [u8; 32],
        ap_ie: &[u8],
        gtk: &[u8; 16],
        gtk_id: u8,
        ptk: &DerivedPtk,
    ) -> ([u8; 256], usize) {
        let mut plain = [0u8; 48];
        plain[..ap_ie.len()].copy_from_slice(ap_ie);
        let off = ap_ie.len();
        plain[off] = 0xDD;
        plain[off + 1] = 22;
        plain[off + 2..off + 5].copy_from_slice(&[0x00, 0x0F, 0xAC]);
        plain[off + 5] = 0x01;
        plain[off + 6] = gtk_id & 0x03;
        plain[off + 7] = 0x00;
        plain[off + 8..off + 24].copy_from_slice(gtk);
        plain[off + 24] = 0xDD;
        let mut wrapped = [0u8; 56];
        let kek16: &[u8; 16] = ptk.kek[..16].try_into().expect("16B KEK");
        let kck16: &[u8; 16] = ptk.kck[..16].try_into().expect("16B KCK");
        aes_wrap(kek16, &plain, &mut wrapped).expect("aes_wrap M3");
        make_frame_with_kd(2, 0x13ca, rep, anonce, [0u8; 16], &wrapped, Some(kck16))
    }

    fn make_rsn_gm1(
        rep: [u8; 8],
        gtk: &[u8; 16],
        gtk_id: u8,
        ptk: &DerivedPtk,
    ) -> ([u8; 256], usize) {
        let mut plain = [0u8; 24];
        plain[0] = 0xDD;
        plain[1] = 22;
        plain[2..5].copy_from_slice(&[0x00, 0x0F, 0xAC]);
        plain[5] = 0x01;
        plain[6] = gtk_id & 0x03;
        plain[7] = 0x00;
        plain[8..24].copy_from_slice(gtk);
        let mut wrapped = [0u8; 32];
        let kek16: &[u8; 16] = ptk.kek[..16].try_into().expect("16B KEK");
        let kck16: &[u8; 16] = ptk.kck[..16].try_into().expect("16B KCK");
        aes_wrap(kek16, &plain, &mut wrapped).expect("aes_wrap GM1");
        make_frame_with_kd(2, 0x1382, rep, [0u8; 32], [0u8; 16], &wrapped, Some(kck16))
    }

    #[test]
    fn test_full_m1_m4_handshake() {
        let mut sm = setup_sm();
        assert_eq!(sm.state, HandshakeState::Associating);
        let anonce = [0x11u8; 32];
        let (m1, m1_len) = make_frame_with_kd(
            2,
            0x008a,
            [0, 0, 0, 0, 0, 0, 0, 1],
            anonce,
            [0; 16],
            &[],
            None,
        );
        assert!(matches!(
            sm.on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22u8; 32])
                .expect("M1 rx should succeed"),
            RxEapolAction::SendFrame(_)
        ));
        assert_eq!(sm.state, HandshakeState::FourWayM1Done);
        let gtk = [0x99u8; 16];
        let (m3, m3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            anonce,
            &AP_RSN_CCMP_IE,
            &gtk,
            1,
            &sm.tptk,
        );
        assert!(matches!(
            sm.on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33u8; 32])
                .expect("M3 rx should succeed"),
            RxEapolAction::SendFrame(_)
        ));
        assert_eq!(sm.state, HandshakeState::FourWayM3PendingTx);
        let tx = sm.on_eapol_tx_complete(false);
        assert!(matches!(
            tx,
            TxDoneAction::InstallAndComplete(p) if p.install_ptk && p.gtk_len == 16
        ));
        assert_eq!(sm.state, HandshakeState::Completed);
    }

    #[test]
    fn test_decode_hex_pmk_writes_in_place_and_zeroizes_on_error() {
        let mut out = [0xAAu8; 32];
        let valid_hex = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(decode_hex_pmk(valid_hex, &mut out));
        assert_eq!(out[0], 0x01);
        assert_eq!(out[31], 0xef);

        // Invalid hex digit halfway through MUST return false and zeroize `out`.
        let mut bad_hex = *valid_hex;
        bad_hex[40] = b'Z';
        assert!(!decode_hex_pmk(&bad_hex, &mut out));
        assert_eq!(out, [0u8; 32]);
    }

    #[test]
    fn test_krack_m3_and_group_m1_reinstallation_blocked() {
        let mut sm = setup_sm();
        let anonce = [0x11u8; 32];
        let (m1, m1_len) = make_frame_with_kd(
            2,
            0x008a,
            [0, 0, 0, 0, 0, 0, 0, 1],
            anonce,
            [0; 16],
            &[],
            None,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22u8; 32])
            .expect("M1");
        let gtk1 = [0xAAu8; 16];
        let ptk_copy = sm.tptk.clone();
        let (m3, m3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            anonce,
            &AP_RSN_CCMP_IE,
            &gtk1,
            1,
            &ptk_copy,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33u8; 32])
            .expect("M3");
        let tx = sm.on_eapol_tx_complete(false);
        assert!(matches!(tx, TxDoneAction::InstallAndComplete(_)));
        assert_eq!(sm.state, HandshakeState::Completed);

        // KRACK CVE-2017-13077: Retransmitted M3 with incremented replay
        // counter in Completed MUST be rejected.
        let (m3_re, m3_re_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 3],
            anonce,
            &AP_RSN_CCMP_IE,
            &gtk1,
            1,
            &ptk_copy,
        );
        assert_eq!(
            sm.on_rx_eapol(&BSSID, &m3_re[..m3_re_len], &[0x44u8; 32]),
            Err(HandshakeError::InvalidKeyInfo)
        );

        // KRACK CVE-2017-13078: Group M1 retransmitting the same installed GTK
        // must NOT reinstall it.
        let (gm1_same, gm1_same_len) = make_rsn_gm1([0, 0, 0, 0, 0, 0, 0, 4], &gtk1, 1, &ptk_copy);
        assert!(matches!(
            sm.on_rx_eapol(&BSSID, &gm1_same[..gm1_same_len], &[0; 32])
                .expect("GM1 same GTK sends GM2"),
            RxEapolAction::SendFrame(_)
        ));
        assert_eq!(sm.on_eapol_tx_complete(false), TxDoneAction::None);

        // A genuinely new GTK MUST be installed.
        let gtk2 = [0xBBu8; 16];
        let (gm1_new, gm1_new_len) = make_rsn_gm1([0, 0, 0, 0, 0, 0, 0, 5], &gtk2, 2, &ptk_copy);
        assert!(matches!(
            sm.on_rx_eapol(&BSSID, &gm1_new[..gm1_new_len], &[0; 32])
                .expect("GM1 new GTK"),
            RxEapolAction::SendFrame(_)
        ));
        let tx_gtk = sm.on_eapol_tx_complete(false);
        assert!(matches!(
            tx_gtk,
            TxDoneAction::InstallAndComplete(p)
                if !p.install_ptk && p.gtk_len == 16 && p.gtk_idx == 2
        ));
    }

    #[test]
    fn test_unauthenticated_m1_cannot_poison_replay_or_downgrade_completed() {
        // EAPOL in Disconnected must be rejected.
        let mut disconn = WpaStaStateMachine::new();
        let (m1_disc, m1_disc_len) = make_frame_with_kd(
            2,
            0x008a,
            [0, 0, 0, 0, 0, 0, 0, 1],
            [0x11; 32],
            [0; 16],
            &[],
            None,
        );
        assert_eq!(
            disconn.on_rx_eapol(&BSSID, &m1_disc[..m1_disc_len], &[0x22; 32]),
            Err(HandshakeError::InvalidKeyInfo)
        );

        let mut sm = setup_sm();
        // Spoofed M1 with max replay counter [0xFF; 8] must NOT poison replay_counter.
        let (spoof_m1, spoof_len) =
            make_frame_with_kd(2, 0x008a, [0xFF; 8], [0x55; 32], [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &spoof_m1[..spoof_len], &[0x22; 32])
            .expect("M1 processed");
        assert!(!sm.replay_set);

        // Legitimate M1 (rep=1) and M3 (rep=2) still succeed!
        let anonce = [0x11u8; 32];
        let (m1, m1_len) = make_frame_with_kd(
            2,
            0x008a,
            [0, 0, 0, 0, 0, 0, 0, 1],
            anonce,
            [0; 16],
            &[],
            None,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22; 32])
            .expect("legit M1 after spoof");
        let ptk_copy = sm.tptk.clone();
        let (m3, m3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            anonce,
            &AP_RSN_CCMP_IE,
            &[0x77; 16],
            1,
            &ptk_copy,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33; 32])
            .expect("legit M3");
        let _ = sm.on_eapol_tx_complete(false);
        assert_eq!(sm.state, HandshakeState::Completed);

        // Spoofed M1 in Completed must NOT downgrade state or poison replay.
        let (spoof2, spoof2_len) =
            make_frame_with_kd(2, 0x008a, [0xFF; 8], [0x66; 32], [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &spoof2[..spoof2_len], &[0x88; 32])
            .expect("M1 in completed");
        assert_eq!(sm.state, HandshakeState::Completed);
        assert!(!sm.in_4way_handshake());
        assert_eq!(sm.replay_counter, [0, 0, 0, 0, 0, 0, 0, 2]);
    }

    #[test]
    fn test_replay_rollback_rejected_after_authenticated_m3() {
        let mut sm = setup_sm();
        let an = [0x11u8; 32];
        let (m1, m1_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 5], an, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22u8; 32])
            .expect("M1");
        let ptk_copy = sm.tptk.clone();
        let (m3, m3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 6],
            an,
            &AP_RSN_CCMP_IE,
            &[0x44; 16],
            1,
            &ptk_copy,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33u8; 32])
            .expect("M3");
        let (old, old_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 5], an, [0; 16], &[], None);
        assert_eq!(
            sm.on_rx_eapol(&BSSID, &old[..old_len], &[0x33u8; 32])
                .expect_err("old replay frame should fail"),
            HandshakeError::ReplayRollback
        );
    }

    #[test]
    fn test_kver_dtype_downgrade_and_plaintext_rsn_m3_and_empty_ap_ie_rejected() {
        // Empty AP IE must be rejected in start_connect (C2-016).
        let mut empty_ie_sm = WpaStaStateMachine::new();
        assert_eq!(
            empty_ie_sm.start_connect(
                STA,
                BSSID,
                b"test_ssid",
                test_passphrase(),
                &[],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                0,
                0,
            ),
            Err(HandshakeError::BadParam)
        );
        assert!(!empty_ie_sm.has_pmk);

        let mut sm = setup_sm();
        let an = [0x11u8; 32];
        // Downgrade to kver=1 on CCMP/RSN must fail.
        let (bad_kver, len1) =
            make_frame_with_kd(2, 0x0089, [0, 0, 0, 0, 0, 0, 0, 1], an, [0; 16], &[], None);
        assert_eq!(
            sm.on_rx_eapol(&BSSID, &bad_kver[..len1], &[0x22; 32]),
            Err(HandshakeError::InvalidKeyInfo)
        );
        // Wrong d_type (254 WPA1 on RSN) must fail.
        let (bad_dt, len2) = make_frame_with_kd(
            254,
            0x008a,
            [0, 0, 0, 0, 0, 0, 0, 1],
            an,
            [0; 16],
            &[],
            None,
        );
        assert_eq!(
            sm.on_rx_eapol(&BSSID, &bad_dt[..len2], &[0x22; 32]),
            Err(HandshakeError::InvalidFrame)
        );
        // Error/Request/SMK bits must fail.
        let (bad_err, len3) =
            make_frame_with_kd(2, 0x048a, [0, 0, 0, 0, 0, 0, 0, 1], an, [0; 16], &[], None);
        assert_eq!(
            sm.on_rx_eapol(&BSSID, &bad_err[..len3], &[0x22; 32]),
            Err(HandshakeError::InvalidKeyInfo)
        );

        // Legit M1 then plaintext RSN M3 (missing enc/sec) must be rejected.
        let (m1, m1_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 1], an, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22; 32])
            .expect("M1");
        let tptk_kck16: [u8; 16] = sm.tptk.kck[..16].try_into().expect("16B KCK");
        let (plain_m3, pm3_len) = make_frame_with_kd(
            2,
            0x01ca,
            [0, 0, 0, 0, 0, 0, 0, 2],
            an,
            [0; 16],
            &AP_RSN_CCMP_IE,
            Some(&tptk_kck16),
        );
        assert_eq!(
            sm.on_rx_eapol(&BSSID, &plain_m3[..pm3_len], &[0x33; 32]),
            Err(HandshakeError::InvalidKeyInfo)
        );
    }

    #[test]
    fn test_m3_dual_key_fallback_preserves_ptk_after_spoofed_m1() {
        let mut sm = setup_sm();
        let an1 = [0x11u8; 32];
        let (m1, m1_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 1], an1, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22; 32])
            .expect("M1");
        let real_ptk = sm.tptk.clone();
        let (m3_1, m3_1_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            an1,
            &AP_RSN_CCMP_IE,
            &[0x33; 16],
            1,
            &real_ptk,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3_1[..m3_1_len], &[0x33; 32])
            .expect("M3 #1");
        // M4 TX fails -> state transitions back to FourWayM1Done, tptk is not yet committed to ptk.
        assert_eq!(sm.on_eapol_tx_complete(true), TxDoneAction::TxFailed);
        assert_eq!(sm.state, HandshakeState::FourWayM1Done);
        assert!(!sm.ptk_set);
        assert_eq!(sm.tptk, real_ptk);

        // If AP retransmits M3 after M4 TX failure, tptk still verifies it and commits on TX success.
        let (m3_2, m3_2_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 4],
            an1,
            &AP_RSN_CCMP_IE,
            &[0x33; 16],
            1,
            &real_ptk,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3_2[..m3_2_len], &[0x55; 32])
            .expect("retransmitted M3 verified via self.tptk");
        let tx = sm.on_eapol_tx_complete(false);
        assert_eq!(sm.ptk, real_ptk);
        assert!(matches!(
            tx,
            TxDoneAction::InstallAndComplete(p) if p.install_ptk && p.ptk_key[..16] == real_ptk.tk[..16]
        ));
    }

    #[test]
    fn test_rekey_m4_tx_failure_preserves_old_ptk() {
        let mut sm = setup_sm();
        let an1 = [0x11u8; 32];
        let (m1_1, m1_1_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 1], an1, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1_1[..m1_1_len], &[0x22; 32])
            .expect("initial M1");
        let old_ptk = sm.tptk.clone();
        let (m3_1, m3_1_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            an1,
            &AP_RSN_CCMP_IE,
            &[0x33; 16],
            1,
            &old_ptk,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3_1[..m3_1_len], &[0x33; 32])
            .expect("initial M3");
        assert!(matches!(
            sm.on_eapol_tx_complete(false),
            TxDoneAction::InstallAndComplete(_)
        ));
        assert_eq!(sm.state, HandshakeState::Completed);
        assert_eq!(sm.ptk, old_ptk);

        // Start PTK rekey with new ANonce.
        let an2 = [0x44u8; 32];
        let (m1_2, m1_2_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 3], an2, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1_2[..m1_2_len], &[0x55; 32])
            .expect("rekey M1");
        let new_ptk = sm.tptk.clone();
        assert_ne!(new_ptk, old_ptk);

        let (m3_2, m3_2_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 4],
            an2,
            &AP_RSN_CCMP_IE,
            &[0x66; 16],
            2,
            &new_ptk,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3_2[..m3_2_len], &[0x55; 32])
            .expect("rekey M3");
        // Old PTK must still be preserved until M4 TX succeeds.
        assert_eq!(sm.ptk, old_ptk);

        // M4 TX fails -> state returns to Completed, old_ptk is preserved.
        assert_eq!(sm.on_eapol_tx_complete(true), TxDoneAction::TxFailed);
        assert_eq!(sm.state, HandshakeState::Completed);
        assert_eq!(sm.ptk, old_ptk);

        // Subsequent rekey M3 + M4 TX success commits new_ptk.
        let (m3_3, m3_3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 5],
            an2,
            &AP_RSN_CCMP_IE,
            &[0x66; 16],
            2,
            &new_ptk,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3_3[..m3_3_len], &[0x55; 32])
            .expect("rekey M3 retry");
        assert!(matches!(
            sm.on_eapol_tx_complete(false),
            TxDoneAction::InstallAndComplete(p) if p.install_ptk && p.ptk_key[..16] == new_ptk.tk[..16]
        ));
        assert_eq!(sm.ptk, new_ptk);
    }

    #[test]
    fn test_wpa1_group_m1_decrypts_and_swaps_tkip_mic() {
        let mut wpa_ie = [0u8; 32];
        let wpa_len = gen_wpa_ie(
            WPA_PROTO_WPA,
            WPA_CIPHER_TKIP,
            WPA_CIPHER_TKIP,
            WPA_KEY_MGMT_PSK,
            0,
            0,
            &mut wpa_ie,
        )
        .expect("gen WPA IE");
        let mut sm = WpaStaStateMachine::new();
        let _ = sm
            .start_connect(
                STA,
                BSSID,
                b"test_ssid",
                test_passphrase(),
                &wpa_ie[..wpa_len],
                WPA_PROTO_WPA,
                WPA_CIPHER_TKIP,
                WPA_CIPHER_TKIP,
                WPA_KEY_MGMT_PSK,
                0,
                0,
            )
            .expect("WPA1 start_connect");

        let anonce = [0x11u8; 32];
        // WPA1 M1 (d_type=254, kver=1, pair=1, ack=1)
        let (m1, m1_len) = make_frame_with_kd(
            254,
            0x0089,
            [0, 0, 0, 0, 0, 0, 0, 1],
            anonce,
            [0; 16],
            &[],
            None,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22; 32])
            .expect("WPA1 M1");
        let ptk_copy = sm.tptk.clone();

        // WPA1 M3 (d_type=254, kver=1, pair=1, install=1, ack=1, mic=1)
        let ptk_kck16: [u8; 16] = ptk_copy.kck[..16].try_into().expect("16B KCK");
        let (m3, m3_len) = make_frame_with_kd(
            254,
            0x01c9,
            [0, 0, 0, 0, 0, 0, 0, 2],
            anonce,
            [0; 16],
            &wpa_ie[..wpa_len],
            Some(&ptk_kck16),
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33; 32])
            .expect("WPA1 M3");
        let _ = sm.on_eapol_tx_complete(false);
        assert_eq!(sm.state, HandshakeState::Completed);

        // WPA1 Group M1: enc=0, kver=1 (RC4 with IV||KEK), key_idx=1 (0x10).
        let mut raw_gtk = [0u8; 32];
        for (i, b) in raw_gtk.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x10);
        }
        let iv = [0xA5u8; 16];
        let mut rc4_k = [0u8; 32];
        rc4_k[..16].copy_from_slice(&iv);
        rc4_k[16..32].copy_from_slice(&ptk_copy.kek[..16]);
        let mut enc_gtk = raw_gtk;
        rc4_skip_checked(&rc4_k, 256, &mut enc_gtk).expect("RC4 encrypt GTK");
        assert_ne!(enc_gtk, raw_gtk);

        let (gm1, gm1_len) = make_frame_with_kd(
            254,
            0x0391,
            [0, 0, 0, 0, 0, 0, 0, 3],
            [0; 32],
            iv,
            &enc_gtk,
            Some(&ptk_kck16),
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &gm1[..gm1_len], &[0; 32])
            .expect("WPA1 GM1");
        let tx = sm.on_eapol_tx_complete(false);
        match tx {
            TxDoneAction::InstallAndComplete(pi) => {
                assert_eq!(pi.gtk_len, 32);
                assert_eq!(pi.gtk_alg, WIFI_WPA_ALG_TKIP);
                assert_eq!(pi.gtk_idx, 1);
                assert_eq!(&pi.gtk[..16], &raw_gtk[..16]);
                assert_eq!(&pi.gtk[16..24], &raw_gtk[24..32]);
                assert_eq!(&pi.gtk[24..32], &raw_gtk[16..24]);
            }
            other => panic!("expected InstallAndComplete, got {other:?}"),
        }
    }

    #[test]
    fn test_wrong_m3_mic_rejected() {
        let mut sm = setup_sm();
        let an = [0x11u8; 32];
        let (m1, m1_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 1], an, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22u8; 32])
            .expect("M1 rx should succeed");
        let (mut m3, m3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            an,
            &AP_RSN_CCMP_IE,
            &[0x12; 16],
            1,
            &sm.tptk,
        );
        m3[81] ^= 0xff;
        assert_eq!(
            sm.on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33u8; 32])
                .expect_err("M3 with corrupted mic should fail"),
            HandshakeError::MicMismatch
        );
    }

    #[test]
    fn test_tx_failure_blocks_key_install_and_recovers_state() {
        let mut sm = setup_sm();
        let an = [0x11u8; 32];
        let (m1, m1_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 1], an, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22u8; 32])
            .expect("M1 rx should succeed");
        let (m3, m3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            an,
            &AP_RSN_CCMP_IE,
            &[0x55; 16],
            1,
            &sm.tptk,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33u8; 32])
            .expect("M3 rx should succeed");
        assert_eq!(sm.on_eapol_tx_complete(true), TxDoneAction::TxFailed);
        assert!(sm.pending_install.is_none());
        assert_eq!(sm.state, HandshakeState::FourWayM1Done);
        assert_eq!(sm.on_eapol_tx_complete(false), TxDoneAction::None);
    }

    #[test]
    fn test_group_key_rekey() {
        let mut sm = setup_sm();
        let an = [0x11u8; 32];
        let (m1, m1_len) =
            make_frame_with_kd(2, 0x008a, [0, 0, 0, 0, 0, 0, 0, 1], an, [0; 16], &[], None);
        let _ = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22u8; 32])
            .expect("M1 rx should succeed");
        let ptk_copy = sm.tptk.clone();
        let (m3, m3_len) = make_rsn_m3(
            [0, 0, 0, 0, 0, 0, 0, 2],
            an,
            &AP_RSN_CCMP_IE,
            &[0x11; 16],
            1,
            &ptk_copy,
        );
        let _ = sm
            .on_rx_eapol(&BSSID, &m3[..m3_len], &[0x33u8; 32])
            .expect("M3 rx should succeed");
        let _ = sm.on_eapol_tx_complete(false);
        let (gm1, gm1_len) = make_rsn_gm1([0, 0, 0, 0, 0, 0, 0, 3], &[0x22; 16], 2, &ptk_copy);
        assert!(matches!(
            sm.on_rx_eapol(&BSSID, &gm1[..gm1_len], &[0u8; 32])
                .expect("GM1 rx should succeed"),
            RxEapolAction::SendFrame(_)
        ));
        assert_eq!(sm.state, HandshakeState::GroupRekeyPendingTx);
        let tx = sm.on_eapol_tx_complete(false);
        assert!(matches!(
            tx,
            TxDoneAction::InstallAndComplete(p) if !p.install_ptk && p.gtk_idx == 2
        ));
        assert_eq!(sm.state, HandshakeState::Completed);
    }

    #[test]
    fn test_start_connect_non_pmf_ccmp_22_byte_rsn_ie() {
        let mut sm = WpaStaStateMachine::new();
        let (ie, len) = sm
            .start_connect(
                STA,
                BSSID,
                b"test_ssid",
                test_passphrase(),
                &AP_RSN_CCMP_IE,
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                0,
                0,
            )
            .expect("start_connect non-PMF should succeed");

        assert_eq!(len, 22);
        assert_eq!(&ie[..len], &AP_RSN_CCMP_IE);
    }

    #[test]
    fn test_start_connect_pmf_optional_and_required_28_byte_rsn_ie() {
        let mut sm = WpaStaStateMachine::new();
        let (ie_opt, len_opt) = sm
            .start_connect(
                STA,
                BSSID,
                b"test_ssid",
                test_passphrase(),
                &AP_RSN_CCMP_IE,
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                WPA_CIPHER_AES_128_CMAC,
                0x0080,
            )
            .expect("start_connect PMF optional should succeed");
        assert_eq!(len_opt, 28);
        assert_eq!(&ie_opt[20..22], &[0x80, 0x00]);
        assert_eq!(&ie_opt[22..24], &[0x00, 0x00]);
        assert_eq!(&ie_opt[24..28], &[0x00, 0x0f, 0xac, 0x06]);

        let mut ap_rsn_mfpc = AP_RSN_CCMP_IE;
        ap_rsn_mfpc[20] = 0x80;
        let (ie_req, len_req) = sm
            .start_connect(
                STA,
                BSSID,
                b"test_ssid",
                test_passphrase(),
                &ap_rsn_mfpc,
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                WPA_CIPHER_AES_128_CMAC,
                0x00c0,
            )
            .expect("start_connect PMF required should succeed");
        assert_eq!(len_req, 28);
        assert_eq!(&ie_req[20..22], &[0xc0, 0x00]);
        assert_eq!(&ie_req[22..24], &[0x00, 0x00]);
        assert_eq!(&ie_req[24..28], &[0x00, 0x0f, 0xac, 0x06]);
    }

    #[test]
    fn test_m1_ver2_emits_m2_ver1_with_valid_mic() {
        let mut sm = setup_sm();
        let anonce = [0x11u8; 32];
        let (m1, m1_len) = make_frame_with_kd(
            2,
            0x008a,
            [0, 0, 0, 0, 0, 0, 0, 1],
            anonce,
            [0; 16],
            &[],
            None,
        );
        assert_eq!(m1[0], 2);
        let action = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &[0x22u8; 32])
            .expect("M1 rx should succeed");
        let m2 = match action {
            RxEapolAction::SendFrame(f) => f,
            _ => panic!("expected SendFrame"),
        };
        assert_eq!(m2.data[0], 1);
        let mut m2_mic = [0u8; 16];
        m2_mic.copy_from_slice(&m2.data[81..97]);
        assert_eq!(
            verify_mic(
                &m2.data[..m2.len],
                2,
                WPA_KEY_MGMT_PSK,
                &sm.tptk.kck,
                &m2_mic
            ),
            Ok(true)
        );
    }

    #[test]
    fn test_populate_gtk_tkip_swaps_mic_halves_ccmp_unchanged_and_redacted_debug() {
        let rsc = [1, 2, 3, 4, 5, 6, 0, 0];

        let mut tkip_gtk = [0u8; 32];
        for (i, b) in tkip_gtk.iter_mut().enumerate() {
            *b = i as u8;
        }
        let pk_tkip = ParsedKeyData {
            gtk: Some(&tkip_gtk),
            gtk_key_id: 1,
            ..ParsedKeyData::default()
        };
        let mut pi_tkip = PendingKeyInstall::empty();
        populate_gtk(
            &mut pi_tkip,
            &pk_tkip,
            &rsc,
            WPA_CIPHER_TKIP,
            0,
            false,
            true,
        )
        .expect("TKIP GTK");
        assert_eq!(pi_tkip.gtk_len, 32);
        assert_eq!(pi_tkip.gtk_alg, 2);
        assert_eq!(pi_tkip.gtk_idx, 1);
        assert_eq!(&pi_tkip.gtk[..16], &tkip_gtk[..16]);
        assert_eq!(&pi_tkip.gtk[16..24], &tkip_gtk[24..32]);
        assert_eq!(&pi_tkip.gtk[24..32], &tkip_gtk[16..24]);

        // Redacted Debug must not expose raw keys.
        let dbg = format!("{pi_tkip:?}");
        assert!(dbg.contains("[REDACTED]"));

        // Mismatched GTK length must be rejected.
        let mut pi_bad = PendingKeyInstall::empty();
        assert_eq!(
            populate_gtk(&mut pi_bad, &pk_tkip, &rsc, WPA_CIPHER_CCMP, 0, false, true),
            Err(HandshakeError::BadParam)
        );

        let ccmp_gtk = [0x55u8; 16];
        let pk_ccmp = ParsedKeyData {
            gtk: Some(&ccmp_gtk),
            gtk_key_id: 2,
            ..ParsedKeyData::default()
        };
        let mut pi_ccmp = PendingKeyInstall::empty();
        populate_gtk(
            &mut pi_ccmp,
            &pk_ccmp,
            &rsc,
            WPA_CIPHER_CCMP,
            0,
            false,
            true,
        )
        .expect("CCMP GTK");
        assert_eq!(pi_ccmp.gtk_len, 16);
        assert_eq!(pi_ccmp.gtk_alg, 3);
        assert_eq!(pi_ccmp.gtk_idx, 2);
        assert_eq!(&pi_ccmp.gtk[..16], &ccmp_gtk);

        // PMF required without IGTK must be rejected.
        let mut pi_pmf = PendingKeyInstall::empty();
        assert_eq!(
            populate_gtk(
                &mut pi_pmf,
                &pk_ccmp,
                &rsc,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_AES_128_CMAC,
                true,
                true,
            ),
            Err(HandshakeError::InvalidFrame)
        );
    }

    #[test]
    fn test_bip_cmac_mmie_verify_and_igtk_accessors() {
        let mut sm = WpaStaStateMachine::new();
        assert!(sm.igtk().is_none());
        assert!(sm.igtk_key_id().is_none());

        let igtk = [0x42u8; 16];
        sm.install_igtk(4, &igtk);
        assert_eq!(sm.igtk(), Some(igtk.as_slice()));
        assert_eq!(sm.igtk_key_id(), Some(4));

        // 32-byte IGTK (BIP-GMAC-256) must not be truncated to 16 bytes.
        let igtk_256 = [0x9Au8; 32];
        sm.install_igtk(5, &igtk_256);
        assert_eq!(sm.igtk(), Some(igtk_256.as_slice()));
        assert_eq!(sm.igtk_key_id(), Some(5));
        sm.install_igtk(4, &igtk);
        assert_eq!(sm.igtk(), Some(igtk.as_slice()));

        // Broadcast Deauth management frame (Type=0, Subtype=0xC -> 0xC0)
        let fc = [0xC0, 0x00];
        let a1 = [0xFF; 6];
        let a2 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let a3 = a2;

        // 2-byte reason code (0x0007) + 18-byte MMIE (ID=76, Len=16, KeyID=4, IPN=1..6, MIC=8B)
        let mut body = [0u8; 20];
        body[0..2].copy_from_slice(&7u16.to_le_bytes());
        body[2] = 76;
        body[3] = 16;
        body[4..6].copy_from_slice(&4u16.to_le_bytes());
        body[6..12].copy_from_slice(&[1, 0, 0, 0, 0, 0]);
        let tag = omac1_aes_128_vector(&igtk, &[&fc, &a1, &a2, &a3, &body[..12], &[0u8; 8]]);
        body[12..20].copy_from_slice(&tag[..8]);

        assert!(verify_bip_cmac_mmie(&igtk, fc, a1, a2, a3, &body));
        // Retry/PwrMgt/MoreData bits in FC must be masked and still verify.
        assert!(verify_bip_cmac_mmie(
            &igtk,
            [fc[0], fc[1] | 0x38],
            a1,
            a2,
            a3,
            &body
        ));

        // Tampered reason code must be rejected.
        let mut tampered_body = body;
        tampered_body[0] ^= 0x01;
        assert!(!verify_bip_cmac_mmie(&igtk, fc, a1, a2, a3, &tampered_body));

        // Tampered MIC must be rejected.
        let mut tampered_mic = body;
        tampered_mic[19] ^= 0x80;
        assert!(!verify_bip_cmac_mmie(&igtk, fc, a1, a2, a3, &tampered_mic));

        // Wrong MMIE ID or truncated body must be rejected.
        let mut bad_id = body;
        bad_id[2] = 75;
        assert!(!verify_bip_cmac_mmie(&igtk, fc, a1, a2, a3, &bad_id));
        assert!(!verify_bip_cmac_mmie(&igtk, fc, a1, a2, a3, &body[..17]));
    }

    #[test]
    fn test_sae_cmac_mic_and_akm2_mfpr_sha1_hostap_known_answer_vectors() {
        let aa = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
        let spa = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];
        let mut snonce = [0u8; 32];
        let mut anonce = [0u8; 32];
        for i in 0..32 {
            snonce[i] = i as u8;
            anonce[i] = (0xa0 + i) as u8;
        }

        // 1. SEC-005: SAE (AKM 8) PTK (SHA-256 KDF) + AES-128-CMAC EAPOL-Key MIC vector.
        let sae_pmk: [u8; 32] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        let sae_ptk = wpa_pmk_to_ptk(
            &sae_pmk,
            b"Pairwise key expansion",
            &aa,
            &spa,
            &snonce,
            &anonce,
            true,
        );
        assert_eq!(
            sae_ptk.kck,
            [
                0xec, 0x93, 0x5a, 0xb5, 0xbd, 0x05, 0x73, 0x4f, 0xd2, 0x1c, 0xaa, 0x1b, 0x7e, 0x68,
                0xd1, 0x1f
            ]
        );
        assert_eq!(
            sae_ptk.kek,
            [
                0x7a, 0x96, 0x94, 0xd1, 0x3c, 0xa3, 0x7f, 0xce, 0xad, 0xdb, 0xfa, 0x4c, 0xaa, 0x7d,
                0x83, 0x33
            ]
        );
        assert_eq!(
            sae_ptk.tk,
            [
                0x17, 0xb5, 0x26, 0xb0, 0x8c, 0x6e, 0xc1, 0xf2, 0x36, 0x06, 0x3f, 0x73, 0xbb, 0x47,
                0xab, 0xcd
            ]
        );

        let sae_rsne: [u8; 22] = [
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0, 0x00,
        ];
        let mut sae_frame = [0u8; 121];
        sae_frame[0] = 2;
        sae_frame[1] = 3;
        sae_frame[2..4].copy_from_slice(&117u16.to_be_bytes());
        sae_frame[4] = 2;
        sae_frame[5..7].copy_from_slice(&0x0108u16.to_be_bytes());
        sae_frame[7..9].copy_from_slice(&16u16.to_be_bytes());
        sae_frame[16] = 1;
        sae_frame[17..49].copy_from_slice(&snonce);
        sae_frame[97..99].copy_from_slice(&22u16.to_be_bytes());
        sae_frame[99..121].copy_from_slice(&sae_rsne);

        let mut sae_mic = [0u8; 16];
        let _ = compute_mic(0, WPA_KEY_MGMT_SAE, &sae_ptk.kck, &sae_frame, &mut sae_mic)
            .expect("sae cmac mic");
        assert_eq!(
            sae_mic,
            [
                0x61, 0xd0, 0x81, 0xec, 0x5c, 0x08, 0xb1, 0x9d, 0xdf, 0x17, 0x32, 0xf5, 0x22, 0xfd,
                0xe4, 0x12
            ]
        );
        let mut owe_mic = [0u8; 16];
        let _ = compute_mic(0, WPA_KEY_MGMT_OWE, &sae_ptk.kck, &sae_frame, &mut owe_mic)
            .expect("owe hmac mic");
        assert_ne!(owe_mic, sae_mic, "OWE kver=0 must keep HMAC-SHA256-128");

        // 2. LOGIC-003: AKM 2 (WPA_KEY_MGMT_PSK) with MFPR=1 (0x00C0) MUST use SHA-1 PRF & kver=2.
        let mut sm = WpaStaStateMachine::new();
        let mut ap_ie = [0u8; 40];
        let ap_ie_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_PSK,
            0x0080,
            WPA_CIPHER_AES_128_CMAC,
            &mut ap_ie,
        )
        .expect("gen rsn ie");
        let pmk2: [u8; 32] = [
            0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
            0x1e, 0x0f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff,
        ];
        let _ = sm
            .start_connect_with_pmk(
                spa,
                aa,
                Some(&pmk2),
                &ap_ie[..ap_ie_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                WPA_CIPHER_AES_128_CMAC,
                0x00C0, // MFPR | MFPC
            )
            .expect("start connect akm2 mfpr");
        assert!(sm.pmf_active());
        assert!(!sm.uses_sha256_kdf(), "AKM 2 must not force SHA-256 KDF");
        assert_eq!(sm.expected_kver(), Ok(2));

        let psk_ptk = wpa_pmk_to_ptk(
            &pmk2,
            b"Pairwise key expansion",
            &aa,
            &spa,
            &snonce,
            &anonce,
            false,
        );
        assert_eq!(
            psk_ptk.kck,
            [
                0x3d, 0xe0, 0x35, 0x3b, 0xf8, 0xae, 0x42, 0x3f, 0xd1, 0xcf, 0x67, 0x89, 0x13, 0x3f,
                0x76, 0xa3
            ]
        );
        let psk_rsne: [u8; 22] = [
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
        ];
        let mut psk_frame = sae_frame;
        psk_frame[5..7].copy_from_slice(&0x010au16.to_be_bytes());
        psk_frame[99..121].copy_from_slice(&psk_rsne);
        let mut psk_mic = [0u8; 16];
        let _ = compute_mic(2, WPA_KEY_MGMT_PSK, &psk_ptk.kck, &psk_frame, &mut psk_mic)
            .expect("akm2 sha1 mic");
        assert_eq!(
            psk_mic,
            [
                0x2e, 0x9c, 0xf6, 0xc2, 0x5d, 0x76, 0x03, 0x17, 0x22, 0x03, 0xe3, 0x65, 0x4d, 0xfb,
                0xc5, 0x69
            ]
        );
    }

    #[test]
    fn test_ft_roam_preserves_krack_gtk_and_igtk_install_state() {
        let mut sm = WpaStaStateMachine::new();
        let gtk = [0x66u8; 16];
        let igtk = [0x77u8; 16];
        sm.on_ft_roam_completed(
            [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02],
            WPA_KEY_MGMT_FT_PSK,
            None,
            0x00C0,
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 16],
            Some((1, &gtk)),
            Some((4, &igtk)),
        )
        .expect("ft roam with valid params");
        assert!(sm.gtk_installed);
        assert_eq!(sm.installed_gtk_idx, 1);
        assert_eq!(&sm.installed_gtk[..16], &gtk);
        assert!(sm.igtk_installed);
        assert_eq!(sm.igtk_key_id(), Some(4));
        assert_eq!(sm.igtk(), Some(&igtk[..]));

        let mut pi = PendingKeyInstall::empty();
        pi.gtk[..16].copy_from_slice(&gtk);
        pi.gtk_len = 16;
        pi.gtk_idx = 1;
        pi.has_igtk = true;
        pi.igtk[..16].copy_from_slice(&igtk);
        pi.igtk_len = 16;
        pi.igtk_idx = 4;
        sm.strip_already_installed_group_keys(&mut pi);
        assert_eq!(pi.gtk_len, 0, "reinstalled FT GTK must be stripped");
        assert!(!pi.has_igtk, "reinstalled FT IGTK must be stripped");
    }

    #[test]
    fn test_logic_023_start_connect_with_pmk_validates_ap_rsn_caps_pmf_policy() {
        let own_addr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let pmk = [0x55u8; 32];

        let build_ap_rsn = |ap_caps: u16, mgmt_cipher: u32| -> ([u8; 64], usize) {
            let mut buf = [0u8; 64];
            let len = gen_wpa_ie(
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                ap_caps,
                mgmt_cipher,
                &mut buf,
            )
            .expect("ap rsn");
            (buf, len)
        };

        // 1. Illegal AP MFPR=1 && MFPC=0 (0x0040) must be rejected.
        let mut sm = WpaStaStateMachine::new();
        let (ap_ie, ap_len) = build_ap_rsn(0x0040, 0);
        assert_eq!(
            sm.start_connect_with_pmk(
                own_addr,
                bssid,
                Some(&pmk),
                &ap_ie[..ap_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                WPA_CIPHER_AES_128_CMAC,
                0x0080,
            ),
            Err(HandshakeError::BadParam)
        );

        // 2. AP MFPC=0 (0x0000) when STA requires PMF (0x00C0) must be rejected.
        let (ap_ie, ap_len) = build_ap_rsn(0x0000, 0);
        assert_eq!(
            sm.start_connect_with_pmk(
                own_addr,
                bssid,
                Some(&pmk),
                &ap_ie[..ap_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                WPA_CIPHER_AES_128_CMAC,
                0x00C0,
            ),
            Err(HandshakeError::BadParam)
        );

        // 3. AP MFPR=1 (0x00C0) when STA disables PMF (0x0000) must be rejected.
        let (ap_ie, ap_len) = build_ap_rsn(0x00C0, WPA_CIPHER_AES_128_CMAC);
        assert_eq!(
            sm.start_connect_with_pmk(
                own_addr,
                bssid,
                Some(&pmk),
                &ap_ie[..ap_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                0,
                0x0000,
            ),
            Err(HandshakeError::BadParam)
        );

        // 4. Compatible AP MFPC=1, MFPR=1 (0x00C0) with STA requiring PMF (0x00C0) succeeds.
        assert!(sm
            .start_connect_with_pmk(
                own_addr,
                bssid,
                Some(&pmk),
                &ap_ie[..ap_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                WPA_CIPHER_AES_128_CMAC,
                0x00C0,
            )
            .is_ok());
    }

    #[test]
    fn test_logic_024_reset_clears_and_zeroizes_pmk() {
        let mut sm = WpaStaStateMachine::new();
        let pmk = [0x5Au8; 32];
        sm.set_pmk(&pmk);
        assert_eq!(sm.pmk(), Some(&pmk));

        sm.reset();
        assert!(sm.pmk().is_none());
        assert!(!sm.has_pmk);
        assert_eq!(sm.pmk, [0u8; 48]);

        sm.set_cached_pmk(&pmk);
        assert_eq!(sm.pmk(), Some(&pmk));
        sm.on_disconnected();
        assert!(sm.pmk().is_none());
        assert!(!sm.has_pmk);
        assert_eq!(sm.pmk, [0u8; 48]);
    }

    fn test_aes256_wrap(kek: &[u8; 32], plain: &[u8]) -> [u8; 256] {
        use crate::crypto::Aes256Key;
        let n = plain.len() / 8;
        let cipher = Aes256Key::new(kek);
        let mut out = [0u8; 256];
        let mut a = [0xa6u8; 8];
        out[8..8 + plain.len()].copy_from_slice(plain);
        for j in 0..6 {
            for i in 1..=n {
                let mut block = [0u8; 16];
                block[..8].copy_from_slice(&a);
                block[8..].copy_from_slice(&out[i * 8..(i + 1) * 8]);
                let mut enc = [0u8; 16];
                cipher.encrypt_block(&block, &mut enc);
                let t = (n * j + i) as u64;
                let a_val = u64::from_be_bytes(enc[..8].try_into().unwrap_or([0; 8])) ^ t;
                a = a_val.to_be_bytes();
                out[i * 8..(i + 1) * 8].copy_from_slice(&enc[8..16]);
            }
        }
        out[..8].copy_from_slice(&a);
        out
    }

    #[test]
    fn test_logic_025_suite_b_192_4way_handshake_sha384_gcmp256_bip_gmac256() {
        let mut ap_ie = [0u8; 64];
        let ap_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_GCMP_256,
            WPA_CIPHER_GCMP_256,
            WPA_KEY_MGMT_IEEE8021X_SUITE_B_192,
            0x00C0,
            WPA_CIPHER_AES_GMAC_256,
            &mut ap_ie,
        )
        .expect("Suite-B-192 AP RSN IE");

        let mut sm = WpaStaStateMachine::new();
        let (_assoc_ie, _assoc_len) = sm
            .start_connect_with_pmk(
                STA,
                BSSID,
                None,
                &ap_ie[..ap_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_GCMP_256,
                WPA_CIPHER_GCMP_256,
                WPA_KEY_MGMT_IEEE8021X_SUITE_B_192,
                WPA_CIPHER_AES_GMAC_256,
                0x00C0,
            )
            .expect("Suite-B-192 start_connect_with_pmk");
        assert!(sm.uses_sha384_kdf());
        assert!(!sm.uses_sha256_kdf());

        let pmk48 = [0x4Bu8; 48];
        sm.set_pmk_48(&pmk48);
        assert_eq!(sm.pmk_bytes(), Some(&pmk48[..]));

        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let rep1 = [0, 0, 0, 0, 0, 0, 0, 1];
        let mut m1 = [0u8; 107];
        m1[0] = 2;
        m1[1] = 3;
        m1[2..4].copy_from_slice(&103u16.to_be_bytes());
        m1[4] = 2;
        m1[5..7].copy_from_slice(&0x0088u16.to_be_bytes());
        m1[9..17].copy_from_slice(&rep1);
        m1[17..49].copy_from_slice(&anonce);
        let m1_len = 107;
        let m2_act = sm
            .on_rx_eapol(&BSSID, &m1[..m1_len], &snonce)
            .expect("Suite-B-192 M1");
        let RxEapolAction::SendFrame(m2) = m2_act else {
            panic!("expected M2 SendFrame");
        };

        let derived = derive_ptk_for_akm(
            &pmk48,
            b"Pairwise key expansion",
            (&STA, &BSSID),
            (&snonce, &anonce),
            WPA_KEY_MGMT_IEEE8021X_SUITE_B_192,
            false,
        )
        .expect("SHA-384 PTK derivation");
        assert_eq!(derived.kck_len, 24);
        assert_eq!(derived.kek_len, 32);
        assert_eq!(derived.tk_len, 32);

        let mut rx_mic = [0u8; 24];
        rx_mic.copy_from_slice(&m2.data[81..105]);
        assert!(
            verify_mic(
                &m2.data[..m2.len],
                0,
                WPA_KEY_MGMT_IEEE8021X_SUITE_B_192,
                derived.kck_slice(),
                &rx_mic
            )
            .expect("verify M2 MIC"),
            "M2 MIC must validate with 24-byte KCK and HMAC-SHA-384-192"
        );

        // Build M3 with RSN IE + non-uniform 32B GTK + 32B IGTK wrapped with 32B KEK (AES-256 Key Wrap).
        let mut gtk32 = [0u8; 32];
        let mut igtk32 = [0u8; 32];
        for i in 0..32 {
            gtk32[i] = (i as u8).wrapping_add(0x40);
            igtk32[i] = (i as u8).wrapping_add(0x80);
        }
        let mut kd_plain = [0u8; 160];
        let mut pos = 0usize;
        kd_plain[pos..pos + ap_len].copy_from_slice(&ap_ie[..ap_len]);
        pos += ap_len;
        // GTK KDE: dd <len=38> 00 0f ac 01 <key_id=1, tx=0> 00 <gtk32>
        kd_plain[pos..pos + 8].copy_from_slice(&[0xdd, 38, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]);
        kd_plain[pos + 8..pos + 40].copy_from_slice(&gtk32);
        pos += 40;
        // IGTK KDE: dd <len=44> 00 0f ac 09 <key_id=4 LE> <ipn=6B> <igtk32>
        kd_plain[pos..pos + 14].copy_from_slice(&[
            0xdd, 44, 0x00, 0x0f, 0xac, 0x09, 0x04, 0x00, 1, 0, 0, 0, 0, 0,
        ]);
        kd_plain[pos + 14..pos + 46].copy_from_slice(&igtk32);
        pos += 46;
        let rem = pos % 8;
        if rem != 0 {
            kd_plain[pos] = 0xdd;
            pos += 8 - rem;
        }
        let kek32: &[u8; 32] = derived.kek_slice().try_into().expect("32B KEK");
        let wrapped = test_aes256_wrap(kek32, &kd_plain[..pos]);
        let wrapped_len = pos + 8;

        let rep2 = [0, 0, 0, 0, 0, 0, 0, 2];
        let mut m3_buf = [0u8; 256];
        let m3_total = 107 + wrapped_len;
        m3_buf[0] = 2;
        m3_buf[1] = 3;
        m3_buf[2..4].copy_from_slice(&((m3_total - 4) as u16).to_be_bytes());
        m3_buf[4] = 2;
        m3_buf[5..7].copy_from_slice(&0x13C8u16.to_be_bytes());
        m3_buf[9..17].copy_from_slice(&rep2);
        m3_buf[17..49].copy_from_slice(&anonce);
        m3_buf[105..107].copy_from_slice(&(wrapped_len as u16).to_be_bytes());
        m3_buf[107..m3_total].copy_from_slice(&wrapped[..wrapped_len]);
        let mut m3_mic = [0u8; 24];
        let _ = compute_mic(
            0,
            WPA_KEY_MGMT_IEEE8021X_SUITE_B_192,
            derived.kck_slice(),
            &m3_buf[..m3_total],
            &mut m3_mic,
        )
        .expect("M3 MIC");
        m3_buf[81..105].copy_from_slice(&m3_mic);

        let m4_act = sm
            .on_rx_eapol(&BSSID, &m3_buf[..m3_total], &snonce)
            .expect("Suite-B-192 M3");
        assert!(matches!(m4_act, RxEapolAction::SendFrame(_)));

        let TxDoneAction::InstallAndComplete(pi) = sm.on_eapol_tx_complete(false) else {
            panic!("expected InstallAndComplete");
        };
        assert_eq!(pi.ptk_alg, WIFI_WPA_ALG_GCMP_256);
        assert_eq!(pi.ptk_key_len, 32);
        assert_eq!(pi.ptk_key, derived.tk);
        assert_eq!(pi.gtk_alg, WIFI_WPA_ALG_GCMP_256);
        assert_eq!(pi.gtk_len, 32);
        assert_eq!(pi.gtk, gtk32);
        assert!(pi.has_igtk);
        assert_eq!(pi.igtk_len, 32);
        assert_eq!(pi.igtk, igtk32);
    }

    #[test]
    fn test_logic_145_on_ft_roam_completed_zero_fills_ap_ie_and_resets_caps() {
        let mut sm = WpaStaStateMachine::new();
        sm.ap_ie.fill(0xAA);
        sm.ap_ie_len = sm.ap_ie.len();

        let mut rsn_buf = [0u8; 64];
        let rsn_len = gen_wpa_ie(
            WPA_PROTO_RSN,
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            WPA_KEY_MGMT_FT_PSK,
            0x0080,
            WPA_CIPHER_AES_128_CMAC,
            &mut rsn_buf,
        )
        .expect("generate FT RSN IE");
        let rsn_ie = &rsn_buf[..rsn_len];

        sm.on_ft_roam_completed(
            [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02],
            WPA_KEY_MGMT_FT_PSK,
            Some(rsn_ie),
            0x00C0,
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 16],
            None,
            None,
        )
        .expect("FT roam with valid RSN IE must succeed");

        assert_eq!(sm.ap_ie_len, rsn_len);
        assert_eq!(&sm.ap_ie[..rsn_len], rsn_ie);
        assert!(
            sm.ap_ie[rsn_len..].iter().all(|&b| b == 0),
            "ap_ie tail must be zero-filled"
        );
        assert_eq!(sm.ap_rsn_caps, 0x0080);

        sm.on_ft_roam_completed(
            [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x03],
            WPA_KEY_MGMT_FT_PSK,
            None,
            0x00C0,
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 16],
            None,
            None,
        )
        .expect("FT roam without RSN IE must succeed");

        assert_eq!(sm.ap_ie_len, 0);
        assert!(
            sm.ap_ie.iter().all(|&b| b == 0),
            "ap_ie must be zeroed when target_rsn_ie is None"
        );
        assert_eq!(
            sm.ap_rsn_caps, 0,
            "ap_rsn_caps must initialize to 0 when target_rsn_ie is None"
        );
    }

    #[test]
    fn test_logic_145_on_ft_roam_completed_rejects_oversized_and_unparseable_rsn_ie() {
        let mut sm = WpaStaStateMachine::new();
        let initial_bssid = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
        sm.bssid = initial_bssid;
        sm.state = HandshakeState::Completed;

        let oversized = [0x30u8; 256];
        let err_oversized = sm.on_ft_roam_completed(
            [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x04],
            WPA_KEY_MGMT_FT_PSK,
            Some(&oversized),
            0x0080,
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 16],
            None,
            None,
        );
        assert_eq!(err_oversized, Err(HandshakeError::BadParam));
        assert_eq!(sm.bssid, initial_bssid);

        let unparsable = [0x30u8, 0x01, 0x00];
        let err_unparseable = sm.on_ft_roam_completed(
            [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x05],
            WPA_KEY_MGMT_FT_PSK,
            Some(&unparsable),
            0x0080,
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 16],
            None,
            None,
        );
        assert_eq!(err_unparseable, Err(HandshakeError::BadParam));
        assert_eq!(sm.bssid, initial_bssid);

        let err_empty = sm.on_ft_roam_completed(
            [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x06],
            WPA_KEY_MGMT_FT_PSK,
            Some(&[]),
            0x0080,
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 16],
            None,
            None,
        );
        assert_eq!(err_empty, Err(HandshakeError::BadParam));
        assert_eq!(sm.bssid, initial_bssid);
    }
}
